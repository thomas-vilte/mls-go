package treesync

import (
	"crypto/ecdh"
	"crypto/rand"
	"reflect"
	"testing"

	"github.com/thomas-vilte/mls-go/ciphersuite"
	"github.com/thomas-vilte/mls-go/internal/tls"
)

// testParentKey returns the bytes of a fresh P-256 HPKE public key.
func testParentKey(t *testing.T) []byte {
	t.Helper()
	k, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k.PublicKey().Bytes()
}

// writeParentNodeBody writes the fields of a ParentNode: encryption_key, parent_hash, unmerged_leaves.
func writeParentNodeBody(w *tls.Writer, key []byte, unmerged ...uint32) {
	w.WriteVLBytes(key)
	w.WriteVLBytes(nil)
	u := tls.NewWriter()
	for _, l := range unmerged {
		u.WriteUint32(l)
	}
	w.WriteVLBytes(u.Bytes())
}

// extensionTreeWithParent builds a ratchet_tree extension whose node 0 is blank and node 1 is a parent.
func extensionTreeWithParent(key []byte, unmerged ...uint32) []byte {
	nodes := tls.NewWriter()
	nodes.WriteUint8(0) // node 0: blank leaf
	nodes.WriteUint8(1) // node 1: present parent
	nodes.WriteUint8(nodeTypeParent)
	writeParentNodeBody(nodes, key, unmerged...)
	return rfcExtensionBytes(nodes.Bytes())
}

// internalTreeWithParent builds the MarshalTree encoding of a 2-leaf tree whose parent has the given
// unmerged_leaves.
func internalTreeWithParent(key []byte, unmerged ...uint32) []byte {
	w := tls.NewWriter()
	w.WriteUint32(2)
	w.WriteUint8(nodeTypeEmpty)
	w.WriteUint8(nodeTypeParent)
	writeParentNodeBody(w, key, unmerged...)
	w.WriteUint8(nodeTypeEmpty)
	return w.Bytes()
}

// TestTreeDecodersRefuseANodeTypeThatDoesNotMatchItsPosition checks that both tree decoders refuse a parent node at
// a leaf position and a leaf node at a parent position (RFC 9420 §12.4.3.3, Appendix C), and that the extension
// decoder refuses a non-blank parent with an empty encryption_key (§7.1). A parent at a leaf position used to
// become a non-blank leaf with no LeafNode, which hashes like a blank leaf.
func TestTreeDecodersRefuseANodeTypeThatDoesNotMatchItsPosition(t *testing.T) {
	cs := ciphersuite.MLS128DHKEMP256
	key := testParentKey(t)

	nodes := tls.NewWriter()
	nodes.WriteUint8(1)
	nodes.WriteUint8(nodeTypeParent) // parent at node 0, a leaf position
	writeParentNodeBody(nodes, key)
	if _, err := UnmarshalTreeFromExtension(rfcExtensionBytes(nodes.Bytes()), cs); err == nil {
		t.Error("UnmarshalTreeFromExtension accepted a parent node at leaf position 0")
	}

	w := tls.NewWriter()
	w.WriteUint32(1)
	w.WriteUint8(nodeTypeParent)
	writeParentNodeBody(w, key)
	if _, err := UnmarshalTree(w.Bytes(), cs); err == nil {
		t.Error("UnmarshalTree accepted a parent node at leaf position 0")
	}

	w = tls.NewWriter()
	w.WriteUint32(2)
	w.WriteUint8(nodeTypeEmpty)
	w.WriteUint8(nodeTypeLeaf) // leaf at node 1, a parent position
	w.WriteVLBytes(nil)
	w.WriteUint8(nodeTypeEmpty)
	if _, err := UnmarshalTree(w.Bytes(), cs); err == nil {
		t.Error("UnmarshalTree accepted a leaf node at parent position 1")
	}

	if _, err := UnmarshalTreeFromExtension(extensionTreeWithParent(nil), cs); err == nil {
		t.Error("UnmarshalTreeFromExtension accepted a non-blank parent with an empty encryption_key")
	}
	if _, err := UnmarshalTreeFromExtension(extensionTreeWithParent(key), cs); err != nil {
		t.Errorf("control: UnmarshalTreeFromExtension refused a parent at position 1 with a key: %v", err)
	}
}

// TestTreeDecodersRefuseUnmergedLeavesThatAreNotIncreasing checks that both tree decoders refuse unmerged_leaves out
// of order or with a repeated entry, and accept an increasing list (RFC 9420 §7.1). The tree hash covers the
// stored order, so a list that is not canonical hashed differently once MarshalTree sorted it.
func TestTreeDecodersRefuseUnmergedLeavesThatAreNotIncreasing(t *testing.T) {
	cs := ciphersuite.MLS128DHKEMP256
	key := testParentKey(t)
	for _, ul := range [][]uint32{{1, 0}, {1, 1}} {
		if _, err := UnmarshalTreeFromExtension(extensionTreeWithParent(key, ul...), cs); err == nil {
			t.Errorf("UnmarshalTreeFromExtension accepted unmerged_leaves %v", ul)
		}
		if _, err := UnmarshalTree(internalTreeWithParent(key, ul...), cs); err == nil {
			t.Errorf("UnmarshalTree accepted unmerged_leaves %v", ul)
		}
	}
	if _, err := UnmarshalTreeFromExtension(extensionTreeWithParent(key, 0, 1), cs); err != nil {
		t.Errorf("control: UnmarshalTreeFromExtension refused unmerged_leaves [0 1]: %v", err)
	}
	if _, err := UnmarshalTree(internalTreeWithParent(key, 0, 1), cs); err != nil {
		t.Errorf("control: UnmarshalTree refused unmerged_leaves [0 1]: %v", err)
	}
}

// TestUnmarshalTreeFromExtensionExtendsAnEvenLengthList checks that a ratchet_tree extension whose node list has
// even length is extended to the right with a blank leaf (RFC 9420 §12.4.3.3). A list of even length used to give
// NumLeaves = len/2 with one node too many.
func TestUnmarshalTreeFromExtensionExtendsAnEvenLengthList(t *testing.T) {
	tree, err := UnmarshalTreeFromExtension(extensionTreeWithParent(testParentKey(t)), ciphersuite.MLS128DHKEMP256)
	if err != nil {
		t.Fatal(err)
	}
	if err := tree.Validate(); err != nil {
		t.Fatalf("decoded tree: %v (NumLeaves=%d, nodes=%d)", err, tree.NumLeaves, len(tree.Nodes))
	}
	if tree.NumLeaves != 2 || len(tree.Nodes) != 3 {
		t.Fatalf("NumLeaves=%d with %d nodes, want 2 leaves and 3 nodes", tree.NumLeaves, len(tree.Nodes))
	}
}

// TestAddLeafKeepsUnmergedLeavesSortedAndSkipsBlankNodes checks that AddLeaf inserts the new leaf into the
// unmerged_leaves of the non-blank nodes of its direct path in increasing order (RFC 9420 §7.1), and leaves blank
// nodes alone (§7.7). AddLeaf used to append, so reusing a blank leaf with a lower index left the list out of
// order, and the tree hash and resolution followed that order.
func TestAddLeafKeepsUnmergedLeavesSortedAndSkipsBlankNodes(t *testing.T) {
	tree := NewRatchetTree(4, ciphersuite.MLS128DHKEMP256)
	for _, i := range []LeafIndex{0, 2, 3} {
		if err := tree.SetLeaf(i, LeafNodeData{EncryptionKey: []byte{byte(i) + 1}}); err != nil {
			t.Fatal(err)
		}
	}
	k, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	root := tree.Root()
	// Spare capacity, so an insert that shifted in place would write into the array the clone below shares.
	tree.Nodes[root] = Node{State: NodeStatePresent, EncryptionKey: k.PublicKey(), UnmergedLeaves: append(make([]LeafIndex, 0, 4), 3)}
	before := tree.Clone()

	if idx, _ := tree.AddLeaf(LeafNodeData{EncryptionKey: []byte{9}}); idx != 1 {
		t.Fatalf("AddLeaf used leaf %d, want 1", idx)
	}
	if got := tree.Nodes[root].UnmergedLeaves; !reflect.DeepEqual(got, []LeafIndex{1, 3}) {
		t.Errorf("root unmerged_leaves=%v, want [1 3]", got)
	}
	if got := tree.Nodes[1].UnmergedLeaves; len(got) != 0 {
		t.Errorf("blank node 1 got unmerged_leaves %v", got)
	}
	// RatchetTree.Clone shares the unmerged_leaves arrays, so the insert must not write through them.
	if got := before.Nodes[root].UnmergedLeaves; !reflect.DeepEqual(got, []LeafIndex{3}) {
		t.Errorf("clone taken before AddLeaf now has root unmerged_leaves %v, want [3]", got)
	}

	// Adding a leaf that is already listed does not repeat it.
	tree.addToUnmergedLeaves(3)
	if got := tree.Nodes[root].UnmergedLeaves; !reflect.DeepEqual(got, []LeafIndex{1, 3}) {
		t.Errorf("root unmerged_leaves after adding leaf 3 again=%v, want [1 3]", got)
	}
}

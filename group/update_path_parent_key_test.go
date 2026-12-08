package group

import (
	"crypto/ecdh"
	"crypto/rand"
	"errors"
	"strings"
	"testing"

	"github.com/thomas-vilte/mls-go/ciphersuite"
	"github.com/thomas-vilte/mls-go/treesync"
)

// TestUpdatePathKeysMustBeUniqueAmongOtherParents checks that parent keys outside the direct path
// are compared with the UpdatePath keys, while the direct path can hold those same keys.
func TestUpdatePathKeysMustBeUniqueAmongOtherParents(t *testing.T) {
	tree := treesync.NewRatchetTree(4)
	path := tree.DirectPath(0)
	for _, i := range []treesync.NodeIndex{1, 3, 5} {
		key, err := ecdh.P256().GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tree.Nodes[i] = treesync.Node{State: treesync.NodeStatePresent, EncryptionKey: key.PublicKey()}
	}
	pathKeys := map[string]bool{
		string(tree.Nodes[1].EncryptionKey.Bytes()): true,
		string(tree.Nodes[3].EncryptionKey.Bytes()): true,
	}
	if err := validateUpdatePathParentKeys(tree, path, pathKeys); err != nil {
		t.Fatalf("keys held by the sender's direct path: %v", err)
	}

	pathKeys[string(tree.Nodes[5].EncryptionKey.Bytes())] = true
	if err := validateUpdatePathParentKeys(tree, path, pathKeys); !errors.Is(err, ErrInvalidProposal) {
		t.Fatalf("key held by a parent outside the direct path: got %v, want ErrInvalidProposal", err)
	}
	tree.Nodes[5].State = treesync.NodeStateBlank
	if err := validateUpdatePathParentKeys(tree, path, pathKeys); err != nil {
		t.Fatalf("blank parent: %v", err)
	}
	tree.Nodes[5] = treesync.Node{State: treesync.NodeStatePresent}
	if err := validateUpdatePathParentKeys(tree, path, pathKeys); err != nil {
		t.Fatalf("parent without a key: %v", err)
	}
}

// randomBytes32 returns 32 random bytes.
func randomBytes32(t *testing.T) []byte {
	t.Helper()
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}

// TestUpdatePathKeyMustNotRepeatAParentNodeKey checks that a receiver refuses an UpdatePath that copies the
// key of a parent node outside the sender's direct path. RFC 9420 §12.4.2 requires that no public key of an
// UpdatePath appear in any node of the new tree; only the leaves were compared, and a key copied into a level
// below the receiver cannot be caught through the derivation of the path secrets.
func TestUpdatePathKeyMustNotRepeatAParentNodeKey(t *testing.T) {
	alice := newTestUser(t, "alice")
	gid, err := NewGroupIDRandom()
	if err != nil {
		t.Fatal(err)
	}
	g, err := NewGroup(gid, ciphersuite.MLS128DHKEMP256, alice.kp, alice.priv)
	if err != nil {
		t.Fatalf("NewGroup: %v", err)
	}
	for _, n := range []string{"bob", "carol", "dave"} {
		if _, err := g.AddMember(newTestUser(t, n).kp); err != nil {
			t.Fatalf("AddMember(%s): %v", n, err)
		}
	}
	// Two commits of alice: the second one sets the keys of nodes 1 and 3, her direct path.
	for i := 0; i < 2; i++ {
		sc, err := g.Commit(alice.sigPriv, alice.sigPub, nil)
		if err != nil {
			t.Fatalf("Commit: %v", err)
		}
		if err := g.MergeCommit(sc); err != nil {
			t.Fatalf("MergeCommit: %v", err)
		}
	}
	if g.ratchetTree.Nodes[1].State != treesync.NodeStatePresent || g.ratchetTree.Nodes[1].EncryptionKey == nil {
		t.Fatal("precondition: parent node 1 is blank")
	}
	cs := g.cipherSuite

	// decryptPath builds a commit path of leaf 2 whose node 5 carries key and whose node 3 carries a key
	// derived from a chosen path secret, encrypts the secrets as a committer would, and has alice
	// (leaf 0, above node 5) process it.
	decryptPath := func(key []byte) error {
		tree := g.ratchetTree.Clone().ExpandToPowerOf2()
		ld := *tree.GetLeaf(2).LeafData
		leafPriv, err := ciphersuite.DeriveKeyPair(cs, randomBytes32(t))
		if err != nil {
			t.Fatal(err)
		}
		ld.EncryptionKey = leafPriv.PublicKey().Bytes()
		ps := randomBytes32(t)
		ns, err := ciphersuite.NewSecretForCS(cs, ps).DeriveSecret(cs, "node")
		if err != nil {
			t.Fatal(err)
		}
		n3priv, err := ciphersuite.DeriveKeyPair(cs, ns.AsSlice())
		if err != nil {
			t.Fatal(err)
		}
		path := &UpdatePath{LeafNode: &ld, Nodes: []UpdatePathNode{
			{EncryptionKey: key},
			{EncryptionKey: n3priv.PublicKey().Bytes()},
		}}
		prov := buildProvisionalTree(tree, 2, path, cs)
		gc := g.provisionalGroupContextBytesFromTree(prov, nil)
		ct, err := ciphersuite.EncryptWithLabel(prov.GetLeaf(3).LeafData.EncryptionKey, "UpdatePathNode", gc, randomBytes32(t), cs)
		if err != nil {
			t.Fatal(err)
		}
		path.Nodes[0].EncryptedPathSecrets = []ciphersuite.HPKECiphertext{*ct}
		for _, r := range prov.ResolutionWithExclusions(1, map[treesync.LeafIndex]bool{}) {
			var pub []byte
			if treesync.IsLeaf(r) {
				pub = prov.Nodes[r].LeafData.EncryptionKey
			} else {
				pub = prov.Nodes[r].EncryptionKey.Bytes()
			}
			ct, err := ciphersuite.EncryptWithLabel(pub, "UpdatePathNode", gc, ps, cs)
			if err != nil {
				t.Fatal(err)
			}
			path.Nodes[1].EncryptedPathSecrets = append(path.Nodes[1].EncryptedPathSecrets, *ct)
		}
		_, err = g.decryptPathSecret(prov, 2, path, g.myLeafEncryptionKey, gc, map[treesync.LeafIndex]bool{}, map[treesync.NodeIndex][]byte{})
		return err
	}

	// Control: a copy of a leaf key was already refused.
	if err := decryptPath(g.ratchetTree.GetLeaf(1).LeafData.EncryptionKey); err == nil || !strings.Contains(err.Error(), "leaf key") {
		t.Fatalf("control: copy of leaf 1's key: err=%v, want the leaf uniqueness error", err)
	}
	if err := decryptPath(g.ratchetTree.Nodes[1].EncryptionKey.Bytes()); !errors.Is(err, ErrInvalidProposal) {
		t.Errorf("copy of parent node 1's key: err=%v, want ErrInvalidProposal", err)
	}
}

package group

import (
	"crypto/ecdh"
	"crypto/rand"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/thomas-vilte/mls-go/ciphersuite"
	"github.com/thomas-vilte/mls-go/treesync"
)

// TestValidateJoinedTreeRejectsMissingContentAndSharedParentKeys checks that validateJoinedRatchetTree refuses a
// non-blank leaf without a LeafNode and a non-blank parent without an encryption_key, or with one that a leaf or
// another parent also uses (RFC 9420 §12.4.3.1).
func TestValidateJoinedTreeRejectsMissingContentAndSharedParentKeys(t *testing.T) {
	g, _ := newSingleMemberGroup(t, "alice")
	leaf := *g.ratchetTree.GetLeaf(0)
	leafKey, err := ecdh.P256().NewPublicKey(leaf.LeafData.EncryptionKey)
	if err != nil {
		t.Fatalf("NewPublicKey: %v", err)
	}
	parentKey, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	for _, tc := range []struct {
		name  string
		nodes map[treesync.NodeIndex]treesync.Node
		want  error
	}{
		{
			name:  "present leaf without leaf data",
			nodes: map[treesync.NodeIndex]treesync.Node{2: {State: treesync.NodeStatePresent}},
			want:  ErrLeafNodeInvalid,
		},
		{
			name:  "present parent without a key",
			nodes: map[treesync.NodeIndex]treesync.Node{1: {State: treesync.NodeStatePresent}},
			want:  ErrParentNodeInvalid,
		},
		{
			name: "parent shares a leaf key",
			nodes: map[treesync.NodeIndex]treesync.Node{
				1: {State: treesync.NodeStatePresent, EncryptionKey: leafKey},
			},
			want: ErrParentNodeInvalid,
		},
		{
			name: "two parents share a key",
			nodes: map[treesync.NodeIndex]treesync.Node{
				1: {State: treesync.NodeStatePresent, EncryptionKey: parentKey.PublicKey()},
				3: {State: treesync.NodeStatePresent, EncryptionKey: parentKey.PublicKey()},
			},
			want: ErrParentNodeInvalid,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tree := treesync.NewRatchetTree(4, g.cipherSuite)
			tree.Nodes[0] = leaf
			for idx, node := range tc.nodes {
				tree.Nodes[idx] = node
			}
			gc := g.groupContext.Clone()
			gc.TreeHash = tree.TreeHash()
			if err := validateJoinedRatchetTree(tree, gc, g.cipherSuite); !errors.Is(err, tc.want) {
				t.Fatalf("validateJoinedRatchetTree: got %v, want %v", err, tc.want)
			}
		})
	}
}

// TestValidateJoinedTreeChecksUnmergedLeafReferences checks that validateJoinedRatchetTree refuses unmerged_leaves
// entries that point outside the subtree, to a blank leaf, or past a non-blank intermediate node that does not
// list them, and lists that are not strictly increasing (RFC 9420 §7.1, §12.4.3.1).
func TestValidateJoinedTreeChecksUnmergedLeafReferences(t *testing.T) {
	g, priv := newSingleMemberGroup(t, "alice")
	for _, name := range []string{"bob", "carol", "dave"} {
		if _, err := g.AddMember(newTestUser(t, name).kp); err != nil {
			t.Fatalf("AddMember(%s): %v", name, err)
		}
	}
	advanceEpoch(t, g, priv)
	advanceEpoch(t, g, priv)
	t.Run("leaf missing at a present intermediate node", func(t *testing.T) {
		// Alice filled nodes 1 and 3, and the root's unmerged_leaves do not enter the parent hashes of
		// her chain, so only the intermediate node check refuses this tree.
		tree := g.ratchetTree.Clone()
		tree.Nodes[tree.Root()].UnmergedLeaves = []treesync.LeafIndex{0}
		gc := g.groupContext.Clone()
		gc.TreeHash = tree.TreeHash()
		if err := validateJoinedRatchetTree(tree, gc, g.cipherSuite); !errors.Is(err, ErrUnmergedLeavesInvalid) || !strings.Contains(err.Error(), "intermediate node") {
			t.Fatalf("validateJoinedRatchetTree with a leaf missing at node 1: got %v, want the intermediate node error", err)
		}
	})

	t.Run("leaf outside its subtree", func(t *testing.T) {
		tree := g.ratchetTree.Clone()
		if tree.Nodes[1].State != treesync.NodeStatePresent {
			t.Fatal("the control tree needs a present parent at node 1")
		}
		tree.Nodes[1].UnmergedLeaves = []treesync.LeafIndex{2}
		gc := g.groupContext.Clone()
		gc.TreeHash = tree.TreeHash()
		if err := validateJoinedRatchetTree(tree, gc, g.cipherSuite); !errors.Is(err, ErrUnmergedLeavesInvalid) || !strings.Contains(err.Error(), "is not a descendant") {
			t.Fatalf("validateJoinedRatchetTree with a leaf from another subtree: got %v, want the non-descendant leaf error", err)
		}
	})

	for _, leaf := range []LeafNodeIndex{1, 2} {
		if _, err := g.RemoveMember(leaf); err != nil {
			t.Fatalf("RemoveMember(%d): %v", leaf, err)
		}
	}
	advanceEpoch(t, g, priv)

	tree := g.ratchetTree.Clone()
	for _, name := range []string{"erin", "frank"} {
		tree.AddLeaf(*keyPackageLeafToTreeSync(newTestUser(t, name).kp.LeafNode))
	}
	root := &tree.Nodes[tree.Root()]
	if !slices.Equal(root.UnmergedLeaves, []treesync.LeafIndex{1, 2}) {
		t.Fatalf("unmerged leaves of the control tree = %v, want [1 2]", root.UnmergedLeaves)
	}
	gc := g.groupContext.Clone()
	gc.TreeHash = tree.TreeHash()
	if err := validateJoinedRatchetTree(tree, gc, g.cipherSuite); err != nil {
		t.Fatalf("validateJoinedRatchetTree for the control tree: %v", err)
	}

	t.Run("blank listed leaf", func(t *testing.T) {
		treeWithBlankLeaf := tree.Clone()
		treeWithBlankLeaf.BlankNode(treesync.LeafIndexToNodeIndex(1))
		contextWithBlankLeaf := gc.Clone()
		contextWithBlankLeaf.TreeHash = treeWithBlankLeaf.TreeHash()
		if err := validateJoinedRatchetTree(treeWithBlankLeaf, contextWithBlankLeaf, g.cipherSuite); !errors.Is(err, ErrUnmergedLeavesInvalid) || !strings.Contains(err.Error(), "references a blank or missing leaf") {
			t.Fatalf("validateJoinedRatchetTree with a blank listed leaf: got %v, want the blank or missing leaf error", err)
		}
	})

	for _, unmerged := range [][]treesync.LeafIndex{{2, 1}, {2, 2}} {
		root.UnmergedLeaves = unmerged
		gc.TreeHash = tree.TreeHash()
		if err := validateJoinedRatchetTree(tree, gc, g.cipherSuite); !errors.Is(err, ErrUnmergedLeavesInvalid) || !strings.Contains(err.Error(), "strictly increasing") {
			t.Fatalf("validateJoinedRatchetTree for unmerged_leaves %v: got %v, want the strictly increasing error", unmerged, err)
		}
	}
}

// TestUnmergedLeafMustAppearAtEachPresentIntermediateNode checks that checkIntermediateUnmerged skips a blank
// intermediate node and requires a non-blank one to list the leaf.
func TestUnmergedLeafMustAppearAtEachPresentIntermediateNode(t *testing.T) {
	tree := treesync.NewRatchetTree(4, ciphersuite.MLS128DHKEMP256)
	root := tree.Root()
	const leaf treesync.LeafIndex = 2
	const intermediate treesync.NodeIndex = 5

	if err := checkIntermediateUnmerged(tree, root, leaf); err != nil {
		t.Fatalf("blank intermediate node: %v", err)
	}
	tree.Nodes[intermediate].State = treesync.NodeStatePresent
	if err := checkIntermediateUnmerged(tree, root, leaf); !errors.Is(err, ErrUnmergedLeavesInvalid) {
		t.Fatalf("present intermediate node without leaf: got %v, want ErrUnmergedLeavesInvalid", err)
	}
	tree.Nodes[intermediate].UnmergedLeaves = []treesync.LeafIndex{leaf}
	if err := checkIntermediateUnmerged(tree, root, leaf); err != nil {
		t.Fatalf("present intermediate node listing the leaf: %v", err)
	}
}

package treesync

import (
	"crypto/ecdh"
	"crypto/rand"
	"testing"
)

// newBlankParentTree builds a four-leaf tree with three members (leaf 3 is empty) and present parents 1, 3
// and 5. This is the tree after leaf 2 commits with an UpdatePath when its sibling is empty: node 5 is not on
// its filtered direct path. If directParentPresent is false, node 5, the direct parent of leaf 2, is blank.
func newBlankParentTree(t *testing.T, directParentPresent bool) *RatchetTree {
	t.Helper()
	tree := NewRatchetTree(4)
	for i, id := range []string{"a", "b", "c"} {
		if err := tree.SetLeaf(LeafIndex(i), testLeaf(t, id)); err != nil {
			t.Fatalf("SetLeaf(%d): %v", i, err)
		}
	}
	for _, idx := range []NodeIndex{1, 3, 5} {
		priv, err := ecdh.P256().GenerateKey(rand.Reader)
		if err != nil {
			t.Fatalf("ecdh GenerateKey: %v", err)
		}
		tree.Nodes[idx].State = NodeStatePresent
		tree.Nodes[idx].EncryptionKey = priv.PublicKey()
		tree.Nodes[idx].ParentHash = []byte{}
	}
	if !directParentPresent {
		tree.BlankNode(5)
	}
	return tree
}

// rootParentHashFor computes the parent hash that the root gives to a node under it on the right, with
// sibling as the copath child whose tree hash is used.
func rootParentHashFor(tree *RatchetTree, siblingHash []byte) []byte {
	root := tree.Root()
	var rootKey []byte
	if k := tree.Nodes[root].EncryptionKey; k != nil {
		rootKey = k.Bytes()
	}
	return ComputeParentHash(rootKey, tree.Nodes[root].ParentHash, siblingHash, tree.hashFunc())
}

// TestVerifyParentHashesChecksLeafWhenDirectParentIsBlank checks that when the direct parent of a leaf is
// blank, VerifyParentHashes checks the leaf's parent_hash against the next non-blank ancestor (RFC 9420
// §7.9.2). It used to skip the link and accept any parent_hash.
func TestVerifyParentHashesChecksLeafWhenDirectParentIsBlank(t *testing.T) {
	tree := newBlankParentTree(t, false)
	if path := tree.DirectPath(2); len(path) != 3 || path[1] != 5 {
		t.Fatalf("test setup: DirectPath(2) = %v, want [4 5 3]", path)
	}
	leaf := tree.Nodes[4].LeafData

	// The root's parent hash for the leaf uses S = node 1, the root's child on the copath side.
	leaf.ParentHash = rootParentHashFor(tree, tree.HashNode(1))
	if err := tree.VerifyParentHashes(2); err != nil {
		t.Fatalf("the correct parent hash was rejected: %v", err)
	}

	leaf.ParentHash = []byte("not a parent hash")
	if err := tree.VerifyParentHashes(2); err == nil {
		t.Fatal("an arbitrary parent hash was accepted with a blank direct parent")
	}

	// A plausible but wrong value: the hash computed with the leaf's own sibling (node 6) instead of node 1.
	leaf.ParentHash = rootParentHashFor(tree, tree.HashNode(tree.GetSibling(4)))
	if err := tree.VerifyParentHashes(2); err == nil {
		t.Fatal("a parent hash computed with the wrong sibling was accepted with a blank direct parent")
	}
}

// TestVerifyParentHashesUsesOriginalSiblingTreeHash checks that the sibling's tree hash excludes the leaves
// in the ancestor's unmerged_leaves (original_sibling_tree_hash, RFC 9420 §7.9.2). A member added after the
// ancestor's parent hash was computed does not change it.
func TestVerifyParentHashesUsesOriginalSiblingTreeHash(t *testing.T) {
	tree := newBlankParentTree(t, false)
	root := tree.Root()
	tree.Nodes[root].UnmergedLeaves = []LeafIndex{1}
	leaf := tree.Nodes[4].LeafData

	leaf.ParentHash = rootParentHashFor(tree, tree.originalSiblingTreeHash(1, []LeafIndex{1}))
	if err := tree.VerifyParentHashes(2); err != nil {
		t.Fatalf("the parent hash over the original sibling tree was rejected: %v", err)
	}

	leaf.ParentHash = rootParentHashFor(tree, tree.HashNode(1))
	if err := tree.VerifyParentHashes(2); err == nil {
		t.Fatal("a parent hash over the current sibling tree, including an unmerged leaf, was accepted")
	}
}

// TestVerifyParentHashesWithPresentDirectParent checks the usual case: with every parent present, a valid
// chain is accepted and an arbitrary leaf parent hash is rejected.
func TestVerifyParentHashesWithPresentDirectParent(t *testing.T) {
	tree := newBlankParentTree(t, true)
	setParentHashChain(t, tree, 2)
	if err := tree.VerifyParentHashes(2); err != nil {
		t.Fatalf("a valid chain was rejected: %v", err)
	}
	tree.Nodes[4].LeafData.ParentHash = []byte("not a parent hash")
	if err := tree.VerifyParentHashes(2); err == nil {
		t.Fatal("an arbitrary parent hash was accepted with a present direct parent")
	}
}

// TestVerifyParentHashesSkipsBlankLeaf checks that a blank leaf has no parent hash to verify, so its path is
// not checked.
func TestVerifyParentHashesSkipsBlankLeaf(t *testing.T) {
	tree := newBlankParentTree(t, false)
	if err := tree.VerifyParentHashes(3); err != nil {
		t.Fatalf("VerifyParentHashes on a blank leaf: %v", err)
	}
}

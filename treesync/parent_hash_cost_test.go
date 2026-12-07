package treesync

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"fmt"
	"testing"

	"github.com/thomas-vilte/mls-go/ciphersuite"
	"github.com/thomas-vilte/mls-go/credentials"
)

// newParentHashCostTree builds a tree with numLeaves leaves, all present with random parent hashes, so
// every chain breaks at its first non-blank ancestor. The root is non-blank, and with unmerged it
// lists leaf 0, which forces the original_sibling_tree_hash path that excludes leaves.
func newParentHashCostTree(t testing.TB, numLeaves uint32, unmerged bool) *RatchetTree {
	t.Helper()
	tree := NewRatchetTree(numLeaves, ciphersuite.MLS128DHKEMP256)
	for i := uint32(0); i < numLeaves; i++ {
		ld := LeafNodeData{
			Credential:      credentials.NewBasicCredential([]byte(fmt.Sprintf("m%d", i))),
			SignatureKeyRaw: parentHashCostRandom(t, 65),
			EncryptionKey:   parentHashCostRandom(t, 65),
			Capabilities:    &LeafNodeCapabilities{ProtocolVersions: []uint16{1}, CipherSuites: []uint16{2}, Credentials: []uint16{1}},
			Lifetime:        &LeafNodeLifetime{NotAfter: ^uint64(0)},
			LeafNodeSource:  1,
			ParentHash:      parentHashCostRandom(t, 32),
			Signature:       make([]byte, 64),
		}
		if err := tree.SetLeaf(LeafIndex(i), ld); err != nil {
			t.Fatal(err)
		}
	}
	root := tree.Root()
	tree.Nodes[root] = Node{State: NodeStatePresent, EncryptionKey: parentHashCostKey(t)}
	if unmerged {
		tree.Nodes[root].UnmergedLeaves = []LeafIndex{0}
	}
	return tree
}

func parentHashCostRandom(t testing.TB, n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}

func parentHashCostKey(t testing.TB) *ecdh.PublicKey {
	k, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k.PublicKey()
}

// cloneSiblingHash is the reference original_sibling_tree_hash computation that
// originalSiblingTreeHash replaced: clone the tree, blank the excluded leaves, drop them from every
// unmerged_leaves list and hash the sibling.
func cloneSiblingHash(t *RatchetTree, sib NodeIndex, unmerged []LeafIndex) []byte {
	if len(unmerged) == 0 {
		return t.HashNode(sib)
	}
	excluded := map[LeafIndex]bool{}
	mod := t.Clone()
	for _, l := range unmerged {
		excluded[l] = true
		mod.BlankNode(LeafIndexToNodeIndex(l))
	}
	for i := range mod.Nodes {
		var kept []LeafIndex
		for _, l := range mod.Nodes[i].UnmergedLeaves {
			if !excluded[l] {
				kept = append(kept, l)
			}
		}
		mod.Nodes[i].UnmergedLeaves = kept
	}
	return mod.HashNode(sib)
}

// TestOriginalSiblingTreeHashMatchesTheCloneComputation checks that original_sibling_tree_hash,
// computed without cloning the tree, gives the value of the clone computation for every child of
// every parent of a tree with nested unmerged_leaves.
func TestOriginalSiblingTreeHashMatchesTheCloneComputation(t *testing.T) {
	tree := newParentHashCostTree(t, 8, false)
	tree.Nodes[3] = Node{State: NodeStatePresent, EncryptionKey: parentHashCostKey(t), ParentHash: parentHashCostRandom(t, 32), UnmergedLeaves: []LeafIndex{1, 3}}
	tree.Nodes[1] = Node{State: NodeStatePresent, EncryptionKey: parentHashCostKey(t), UnmergedLeaves: []LeafIndex{1}}
	tree.Nodes[11] = Node{State: NodeStatePresent, EncryptionKey: parentHashCostKey(t), UnmergedLeaves: []LeafIndex{6}}
	tree.Nodes[7].UnmergedLeaves = []LeafIndex{1, 3, 6}
	tree.Nodes[12] = Node{State: NodeStateBlank}

	for p := range tree.Nodes {
		parent := NodeIndex(p)
		if IsLeaf(parent) {
			continue
		}
		left, _ := tree.LeftChild(parent)
		right, _ := tree.RightChild(parent)
		for _, sib := range []NodeIndex{left, right} {
			unmerged := tree.Nodes[parent].UnmergedLeaves
			want := cloneSiblingHash(tree, sib, unmerged)
			if got := tree.originalSiblingTreeHash(sib, unmerged); !bytes.Equal(got, want) {
				t.Errorf("parent %d sibling %d: hash differs from the clone computation", parent, sib)
			}
		}
	}
}

// TestVerifyAllParentHashesBoundsAllocationsOnASmallTree checks that VerifyAllParentHashes accepts a
// valid 16-leaf tree, with and without unmerged_leaves, with at most 1536 allocations. The clone-based
// computation needed about 2000, and the count does not depend on timing.
func TestVerifyAllParentHashesBoundsAllocationsOnASmallTree(t *testing.T) {
	const numLeaves = 16
	const maxAllocations = 1536
	for _, unmerged := range []bool{false, true} {
		t.Run(fmt.Sprintf("unmerged=%t", unmerged), func(t *testing.T) {
			tree := newParentHashCostTree(t, numLeaves, unmerged)
			for i := uint32(0); i < numLeaves; i++ {
				tree.GetLeaf(LeafIndex(i)).LeafData.ParentHash = nil
			}
			root := &tree.Nodes[tree.Root()]
			sibling, _ := tree.RightChild(tree.Root())
			siblingHash := cloneSiblingHash(tree, sibling, root.UnmergedLeaves)
			tree.GetLeaf(0).LeafData.ParentHash = ComputeParentHash(
				root.EncryptionKey.Bytes(), root.ParentHash, siblingHash, tree.hashFunc(),
			)

			allocations := testing.AllocsPerRun(3, func() {
				if err := tree.VerifyAllParentHashes(); err != nil {
					t.Fatalf("VerifyAllParentHashes: %v", err)
				}
			})
			if allocations > maxAllocations {
				t.Errorf("VerifyAllParentHashes made %.0f allocations for %d leaves, want at most %d",
					allocations, numLeaves, maxAllocations)
			}
		})
	}
}

// TestHashNodeOutsideTheTreeIsNil checks that HashNode gives no hash for a node index past the end
// of the tree and a hash for the last node.
func TestHashNodeOutsideTheTreeIsNil(t *testing.T) {
	tree := newParentHashCostTree(t, 4, false)
	if got := tree.HashNode(NodeIndex(len(tree.Nodes))); got != nil {
		t.Errorf("HashNode past the end of the tree = %x, want nil", got)
	}
	if got := tree.HashNode(NodeIndex(len(tree.Nodes) - 1)); len(got) == 0 {
		t.Error("HashNode of the last node returned no hash")
	}
}

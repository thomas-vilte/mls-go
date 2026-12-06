package group

import (
	"bytes"
	"fmt"
	"slices"

	"github.com/thomas-vilte/mls-go/ciphersuite"
	"github.com/thomas-vilte/mls-go/treesync"
)

// validateJoinedRatchetTree performs the integrity checks a joiner MUST run on
// a ratchet tree received via GroupInfo, per RFC 9420 §12.4.3.1 (Welcome join)
// and §12.4.3.2 (External Commit join), which both delegate to the same
// "verify the integrity of the ratchet tree" checklist:
//
//   - tree_hash matches the GroupContext's tree_hash.
//   - every non-blank leaf carries a LeafNode, and every non-blank parent an
//     encryption_key.
//   - every non-blank LeafNode is structurally valid (RFC §7.3), and no two of them
//     share an encryption_key (RFC §7.3: unique among the members of the group).
//   - the encryption_key of a parent node appears in no other node of the tree.
//   - every non-blank parent node is parent-hash valid (RFC §7.9.2), checked
//     across the whole tree since a fresh joiner has no prior verified state
//     to lean on (unlike processing a Commit, where only the committer's
//     direct path needs checking).
//   - unmerged_leaves is strictly increasing (RFC §7.1), and every entry references a
//     non-blank descendant leaf that every non-blank node between the leaf and the
//     parent also lists.
func validateJoinedRatchetTree(tree *treesync.RatchetTree, groupContext *GroupContext, cs ciphersuite.CipherSuite) error {
	computedTreeHash := tree.TreeHash()
	if !bytes.Equal(computedTreeHash, groupContext.TreeHash) {
		return fmt.Errorf("ratchet tree hash mismatch: computed=%x want=%x: %w",
			computedTreeHash, groupContext.TreeHash, ErrTreeHashMismatch)
	}

	groupID := groupContext.GroupID.AsSlice()
	// RFC 9420 §7.3: encryption_key must be unique among the leaves. Keys are compared by
	// value, so a joiner never ends up with two leaves that could be its own.
	seenEncKeys := make(map[string]treesync.LeafIndex)
	for i := treesync.LeafIndex(0); i < treesync.LeafIndex(tree.NumLeaves); i++ {
		leaf := tree.GetLeaf(i)
		if leaf == nil || leaf.State != treesync.NodeStatePresent {
			continue
		}
		// A non-blank leaf without a LeafNode hashes like a blank one, so the tree hash does not
		// catch it, but it shifts AddLeaf and the filtered direct paths away from the other
		// members' view.
		if leaf.LeafData == nil {
			return fmt.Errorf("leaf %d in ratchet tree is non-blank but has no LeafNode: %w", i, ErrLeafNodeInvalid)
		}
		if err := treesync.ValidateLeafNodeStructureWithContext(
			leaf.LeafData, cs, groupID, uint32(i),
		); err != nil {
			return fmt.Errorf("invalid leaf node at index %d in ratchet tree: %w", i, ErrLeafNodeInvalid)
		}
		encKey := string(leaf.LeafData.EncryptionKey)
		if first, dup := seenEncKeys[encKey]; dup {
			return fmt.Errorf("leaves %d and %d share encryption_key in ratchet tree: %w: %w",
				first, i, ErrLeafNodeInvalid, ErrDuplicateLeafEncryptionKey)
		}
		seenEncKeys[encKey] = i
	}

	// RFC 9420 §12.4.3.1: the encryption key of a parent node does not appear in any other node of
	// the tree. Leaf keys are in seenEncKeys already.
	seenParentKeys := make(map[string]int, len(tree.Nodes)/2)
	for nodeIdx := range tree.Nodes {
		node := &tree.Nodes[nodeIdx]
		if node.State != treesync.NodeStatePresent || treesync.IsLeaf(treesync.NodeIndex(nodeIdx)) {
			continue
		}
		if node.EncryptionKey == nil {
			return fmt.Errorf("parent node %d in ratchet tree is non-blank but has no encryption_key: %w",
				nodeIdx, ErrParentNodeInvalid)
		}
		key := string(node.EncryptionKey.Bytes())
		if leafIdx, dup := seenEncKeys[key]; dup {
			return fmt.Errorf("parent node %d shares its encryption_key with leaf %d: %w",
				nodeIdx, leafIdx, ErrParentNodeInvalid)
		}
		if first, dup := seenParentKeys[key]; dup {
			return fmt.Errorf("parent nodes %d and %d share encryption_key: %w", first, nodeIdx, ErrParentNodeInvalid)
		}
		seenParentKeys[key] = nodeIdx
	}

	if err := tree.VerifyAllParentHashes(); err != nil {
		return fmt.Errorf("parent hash verification failed: %w", err)
	}

	for nodeIdx := range tree.Nodes {
		node := &tree.Nodes[nodeIdx]
		if node.State != treesync.NodeStatePresent || treesync.IsLeaf(treesync.NodeIndex(nodeIdx)) {
			continue
		}
		for k, unmergedLeafIdx := range node.UnmergedLeaves {
			// RFC 9420 §7.1: unmerged_leaves MUST be sorted in increasing order. The tree hash covers
			// the stored order, and MarshalTree sorts, so a list out of order or with a repeated entry
			// would change the tree hash after a state round trip.
			if k > 0 && unmergedLeafIdx <= node.UnmergedLeaves[k-1] {
				return fmt.Errorf("unmerged_leaves of node %d is not strictly increasing: %w",
					nodeIdx, ErrUnmergedLeavesInvalid)
			}
			leafNode := tree.GetLeaf(unmergedLeafIdx)
			if leafNode == nil || leafNode.State != treesync.NodeStatePresent {
				return fmt.Errorf("unmerged_leaves entry %d in node %d references a blank or missing leaf: %w",
					unmergedLeafIdx, nodeIdx, ErrUnmergedLeavesInvalid)
			}
			if !tree.SubtreeContainsLeaf(treesync.NodeIndex(nodeIdx), unmergedLeafIdx) {
				return fmt.Errorf("unmerged_leaves entry %d in node %d is not a descendant of that node: %w",
					unmergedLeafIdx, nodeIdx, ErrUnmergedLeavesInvalid)
			}
			if err := checkIntermediateUnmerged(tree, treesync.NodeIndex(nodeIdx), unmergedLeafIdx); err != nil {
				return err
			}
		}
	}

	return nil
}

// checkIntermediateUnmerged enforces RFC 9420 §12.4.3.1: every non-blank intermediate node between
// an unmerged leaf and the parent that lists it also has an entry for the leaf in its
// unmerged_leaves. The leaf is known to be a descendant of parent.
func checkIntermediateUnmerged(tree *treesync.RatchetTree, parent treesync.NodeIndex, leaf treesync.LeafIndex) error {
	path, err := tree.DirectPathChecked(leaf)
	if err != nil {
		return fmt.Errorf("unmerged_leaves entry %d in node %d: %w", leaf, parent, ErrUnmergedLeavesInvalid)
	}
	for _, nodeIdx := range path[1:] {
		if nodeIdx == parent {
			return nil
		}
		node := &tree.Nodes[nodeIdx]
		if node.State != treesync.NodeStatePresent {
			continue
		}
		listed := slices.Contains(node.UnmergedLeaves, leaf)
		if !listed {
			return fmt.Errorf("leaf %d is unmerged at node %d but not at intermediate node %d: %w",
				leaf, parent, nodeIdx, ErrUnmergedLeavesInvalid)
		}
	}
	return nil
}

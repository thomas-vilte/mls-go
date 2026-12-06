package treesync

import (
	"crypto/ecdh"
	"fmt"
	"slices"

	"github.com/thomas-vilte/mls-go/ciphersuite"
	"github.com/thomas-vilte/mls-go/internal/tls"
)

const (
	nodeTypeEmpty  uint8 = 0
	nodeTypeLeaf   uint8 = 1
	nodeTypeParent uint8 = 2
)

// MarshalTree serializes the complete RatchetTree for transport
// (ratchet_tree extension in GroupInfo, RFC §12.4.3.3).
func (t *RatchetTree) MarshalTree() []byte {
	w := tls.NewWriter()
	w.WriteUint32(t.NumLeaves)

	for i := range t.Nodes {
		node := &t.Nodes[i]

		if node.State == NodeStateEmpty || node.State == NodeStateBlank {
			w.WriteUint8(nodeTypeEmpty)
			continue
		}

		if IsLeaf(NodeIndex(i)) {
			w.WriteUint8(nodeTypeLeaf)
			if node.LeafData != nil {
				w.WriteVLBytes(node.LeafData.Marshal())
			} else {
				w.WriteVLBytes([]byte{})
			}
		} else {
			w.WriteUint8(nodeTypeParent)
			if node.EncryptionKey != nil {
				w.WriteVLBytes(node.EncryptionKey.Bytes())
			} else {
				w.WriteVLBytes([]byte{})
			}
			w.WriteVLBytes(node.ParentHash)

			// RFC §7.1: unmerged_leaves MUST be sorted in increasing order.
			sortedUnmerged := make([]LeafIndex, len(node.UnmergedLeaves))
			copy(sortedUnmerged, node.UnmergedLeaves)
			slices.Sort(sortedUnmerged)
			unmergedBuf := tls.NewWriter()
			for _, li := range sortedUnmerged {
				unmergedBuf.WriteUint32(uint32(li))
			}
			w.WriteVLBytes(unmergedBuf.Bytes())
		}
	}

	return w.Bytes()
}

// unmarshalPublicKey parses an HPKE public key for the given cipher suite (RFC 9420 §7.1).
// Uses cs.Curve() to avoid hardcoding X25519/P-256 selection.
func unmarshalPublicKey(data []byte, cs ciphersuite.CipherSuite) (*ecdh.PublicKey, error) {
	curve := cs.Curve()
	if curve == nil {
		return nil, fmt.Errorf("unsupported cipher suite for key parsing: %d", cs)
	}
	return curve.NewPublicKey(data)
}

// checkNodeType rejects a node whose type does not match its position in the array (RFC 9420
// §12.4.3.3, Appendix C): leaves sit at even indices and parents at odd ones. A parent-typed node
// at a leaf position would otherwise become a Present leaf with no LeafNode.
func checkNodeType(nodeType uint8, idx int) error {
	if nodeType == nodeTypeLeaf && !IsLeaf(NodeIndex(idx)) {
		return fmt.Errorf("leaf node at parent position %d", idx)
	}
	if nodeType == nodeTypeParent && !IsParent(NodeIndex(idx)) {
		return fmt.Errorf("parent node at leaf position %d", idx)
	}
	return nil
}

// checkUnmergedLeavesOrder enforces RFC 9420 §7.1: unmerged_leaves MUST be sorted in increasing
// order. Equal entries are rejected too. The tree hash covers the stored order, so a list that is
// not canonical would hash differently once MarshalTree sorts it.
func checkUnmergedLeavesOrder(leaves []LeafIndex) error {
	for i := 1; i < len(leaves); i++ {
		if leaves[i] <= leaves[i-1] {
			return fmt.Errorf("unmerged_leaves not strictly increasing: %d after %d", leaves[i], leaves[i-1])
		}
	}
	return nil
}

// MarshalTreeRFC serializes the RatchetTree in RFC 9420 §12.4.3.3 format.
//
// Format: VL(byte_count) || optional<Node>*
// Each node is encoded as: 0x00 (absent) or 0x01 || nodeType(u8) || nodeData.
//
// Per RFC 9420 §7.4.1 the rightmost node in the serialized array MUST be
// non-blank (minimal encoding). The internal tree may be padded to power-of-2
// leaves for correct parent/child indexing, so we find the rightmost non-blank
// leaf and serialize only 2*(leafIdx+1)-1 nodes.
func (t *RatchetTree) MarshalTreeRFC() []byte {
	// Find rightmost non-blank leaf to determine minimal node count.
	minimalNodes := len(t.Nodes)
	for minimalNodes > 1 {
		lastNodeIdx := minimalNodes - 1
		if !IsLeaf(NodeIndex(lastNodeIdx)) {
			// Should not happen (leaves are at even indices), but be safe.
			break
		}
		node := &t.Nodes[lastNodeIdx]
		if node.State != NodeStateEmpty && node.State != NodeStateBlank {
			break
		}
		// Last node is blank; shrink by 2 (remove rightmost leaf + its parent).
		minimalNodes -= 2
	}

	nodesBuf := tls.NewWriter()
	for i := 0; i < minimalNodes; i++ {
		node := &t.Nodes[i]
		if node.State == NodeStateEmpty || node.State == NodeStateBlank {
			nodesBuf.WriteUint8(0) // absent
			continue
		}
		nodesBuf.WriteUint8(1) // present
		if IsLeaf(NodeIndex(i)) {
			nodesBuf.WriteUint8(nodeTypeLeaf)
			if node.LeafData != nil {
				nodesBuf.WriteRaw(node.LeafData.Marshal())
			}
		} else {
			nodesBuf.WriteUint8(nodeTypeParent)
			if node.EncryptionKey != nil {
				nodesBuf.WriteVLBytes(node.EncryptionKey.Bytes())
			} else {
				nodesBuf.WriteVLBytes([]byte{})
			}
			nodesBuf.WriteVLBytes(node.ParentHash)
			sortedUnmerged := make([]LeafIndex, len(node.UnmergedLeaves))
			copy(sortedUnmerged, node.UnmergedLeaves)
			slices.Sort(sortedUnmerged)
			unmergedBuf := tls.NewWriter()
			for _, li := range sortedUnmerged {
				unmergedBuf.WriteUint32(uint32(li))
			}
			nodesBuf.WriteVLBytes(unmergedBuf.Bytes())
		}
	}
	w := tls.NewWriter()
	w.WriteVLBytes(nodesBuf.Bytes())
	return w.Bytes()
}

// UnmarshalTree deserializes a RatchetTree from TLS format.
func UnmarshalTree(data []byte, cs ciphersuite.CipherSuite) (*RatchetTree, error) {
	r := tls.NewReader(data)

	numLeaves, err := r.ReadUint32()
	if err != nil {
		return nil, fmt.Errorf("reading num_leaves: %w", err)
	}
	if numLeaves == 0 {
		return nil, fmt.Errorf("num_leaves must be > 0")
	}

	// Every node occupies at least one byte on the wire (nodeTypeEmpty is a single
	// byte), so the node count implied by num_leaves cannot exceed the bytes that
	// remain. Check this before reserving memory: num_leaves = 1<<30 implies 2^31-1
	// nodes, which a 4-byte input could otherwise force into a ~144 GiB allocation.
	nodeCount := uint64(numLeaves)*2 - 1
	if nodeCount > uint64(r.Remaining()) {
		return nil, fmt.Errorf("num_leaves %d implies %d nodes but only %d bytes remain", numLeaves, nodeCount, r.Remaining())
	}
	expectedNodes := int(nodeCount)

	// Check the layout of every node before the node slice is sized. A body that is not a sequence
	// of well-formed nodes is rejected here without allocating a Node. The reader is rewound
	// afterwards, and the nodes are decoded below.
	start := r.Position()
	if err := skipTreeNodes(r, expectedNodes); err != nil {
		return nil, err
	}
	r.SetPosition(start)
	nodes := make([]Node, expectedNodes)

	for i := range expectedNodes {
		nodeType, err := r.ReadUint8()
		if err != nil {
			return nil, fmt.Errorf("reading node type at index %d: %w", i, err)
		}
		if err := checkNodeType(nodeType, i); err != nil {
			return nil, err
		}

		switch nodeType {
		case nodeTypeEmpty:
			nodes[i] = Node{State: NodeStateEmpty}

		case nodeTypeLeaf:
			leafBytes, err := r.ReadVLBytes()
			if err != nil {
				return nil, fmt.Errorf("reading leaf data at index %d: %w", i, err)
			}
			if len(leafBytes) == 0 {
				nodes[i] = Node{State: NodeStatePresent}
			} else {
				ld, err := UnmarshalLeafNodeData(leafBytes)
				if err != nil {
					return nil, fmt.Errorf("unmarshaling leaf at index %d: %w", i, err)
				}
				nodes[i] = Node{State: NodeStatePresent, LeafData: ld}
			}

		case nodeTypeParent:
			encKeyBytes, err := r.ReadVLBytes()
			if err != nil {
				return nil, fmt.Errorf("reading enc_key at index %d: %w", i, err)
			}
			parentHash, err := r.ReadVLBytes()
			if err != nil {
				return nil, fmt.Errorf("reading parent_hash at index %d: %w", i, err)
			}
			unmergedData, err := r.ReadVLBytes()
			if err != nil {
				return nil, fmt.Errorf("reading unmerged_leaves at index %d: %w", i, err)
			}

			var encKey *ecdh.PublicKey
			if len(encKeyBytes) > 0 {
				encKey, err = unmarshalPublicKey(encKeyBytes, cs)
				if err != nil {
					return nil, fmt.Errorf("parsing enc_key at index %d: %w", i, err)
				}
			}

			// unmerged_leaves<V> is a list of uint32 leaf indices. A trailing partial entry is an error,
			// not a shorter list.
			unmergedR := tls.NewReader(unmergedData)
			var unmergedLeaves []LeafIndex
			for unmergedR.Remaining() > 0 {
				li, err := unmergedR.ReadUint32()
				if err != nil {
					return nil, fmt.Errorf("reading unmerged_leaves at index %d: %w", i, err)
				}
				unmergedLeaves = append(unmergedLeaves, LeafIndex(li))
			}
			if err := checkUnmergedLeavesOrder(unmergedLeaves); err != nil {
				return nil, fmt.Errorf("reading unmerged_leaves at index %d: %w", i, err)
			}

			nodes[i] = Node{
				State:          NodeStatePresent,
				EncryptionKey:  encKey,
				ParentHash:     parentHash,
				UnmergedLeaves: unmergedLeaves,
			}

		default:
			return nil, fmt.Errorf("unknown node type %d at index %d", nodeType, i)
		}
	}

	return &RatchetTree{
		Nodes:     nodes,
		NumLeaves: numLeaves,
		cs:        cs,
	}, nil
}

// skipTreeNodes checks that the next count nodes have the layout that UnmarshalTree reads, without
// decoding them or allocating. Keys and leaf data are decoded afterwards by UnmarshalTree, which
// reports the same errors for the same layout.
func skipTreeNodes(r *tls.Reader, count int) error {
	for i := range count {
		nodeType, err := r.ReadUint8()
		if err != nil {
			return fmt.Errorf("reading node type at index %d: %w", i, err)
		}

		switch nodeType {
		case nodeTypeEmpty: // the type byte is the whole node.
		case nodeTypeLeaf:
			if _, err := skipVLBytes(r); err != nil {
				return fmt.Errorf("reading leaf data at index %d: %w", i, err)
			}
		case nodeTypeParent:
			if _, err := skipVLBytes(r); err != nil {
				return fmt.Errorf("reading enc_key at index %d: %w", i, err)
			}
			if _, err := skipVLBytes(r); err != nil {
				return fmt.Errorf("reading parent_hash at index %d: %w", i, err)
			}
			unmergedLen, err := skipVLBytes(r)
			if err != nil {
				return fmt.Errorf("reading unmerged_leaves at index %d: %w", i, err)
			}
			// A trailing partial uint32 is an error, not a shorter list.
			if unmergedLen%4 != 0 {
				return fmt.Errorf("reading unmerged_leaves at index %d: %w", i, tls.ErrBufferUnderrun)
			}
		default:
			return fmt.Errorf("unknown node type %d at index %d", nodeType, i)
		}
	}
	return nil
}

// skipVLBytes advances r past one variable-length field and returns its length. Unlike
// ReadVLBytes it does not copy the field, and it reports a field longer than the input with the
// same error text.
func skipVLBytes(r *tls.Reader) (int, error) {
	n, err := r.ReadMLSVarint()
	if err != nil {
		return 0, err
	}
	if uint64(n) > uint64(r.Remaining()) {
		return 0, fmt.Errorf("buffer underrun: need %d bytes, have %d", n, r.Remaining())
	}
	r.Skip(int(n))
	return int(n), nil
}

// UnmarshalTreeFromExtension parses the RFC 9420 ratchet_tree extension wire format.
// Format: nodes<V>, each node encoded as presence(u8) [node_type(u8) fields...].
func UnmarshalTreeFromExtension(data []byte, cs ciphersuite.CipherSuite) (*RatchetTree, error) {
	r := tls.NewReader(data)
	nodesData, err := r.ReadVLBytes()
	if err != nil {
		return UnmarshalTree(data, cs)
	}
	if r.Remaining() != 0 {
		return UnmarshalTree(data, cs)
	}

	nodeReader := tls.NewReader(nodesData)
	nodes := make([]Node, 0)
	// Blank nodes are only counted in pendingBlanks. They are stored when a present
	// node follows them. A run of blank nodes at the end of the vector is always
	// rejected below, so it is never materialized: 1 MiB of zero bytes used to
	// allocate about 392 MB before the rejection.
	pendingBlanks := 0
	for nodeReader.Remaining() > 0 {
		present, err := nodeReader.ReadUint8()
		if err != nil {
			return nil, fmt.Errorf("reading node presence: %w", err)
		}
		if present == 0 {
			pendingBlanks++
			continue
		}
		for ; pendingBlanks > 0; pendingBlanks-- {
			nodes = append(nodes, Node{State: NodeStateEmpty})
		}

		nodeType, err := nodeReader.ReadUint8()
		if err != nil {
			return nil, fmt.Errorf("reading node type: %w", err)
		}
		if err := checkNodeType(nodeType, len(nodes)); err != nil {
			return nil, err
		}

		switch nodeType {
		case nodeTypeLeaf:
			leaf, err := UnmarshalLeafNodeDataFromReader(nodeReader)
			if err != nil {
				return nil, fmt.Errorf("reading leaf node: %w", err)
			}
			nodes = append(nodes, Node{State: NodeStatePresent, LeafData: leaf})

		case nodeTypeParent:
			encKeyBytes, err := nodeReader.ReadVLBytes()
			if err != nil {
				return nil, fmt.Errorf("reading parent encryption key: %w", err)
			}
			parentHash, err := nodeReader.ReadVLBytes()
			if err != nil {
				return nil, fmt.Errorf("reading parent hash: %w", err)
			}
			unmergedData, err := nodeReader.ReadVLBytes()
			if err != nil {
				return nil, fmt.Errorf("reading unmerged leaves: %w", err)
			}

			// A ParentNode carries an HPKEPublicKey (RFC 9420 §7.1). A non-blank parent with no key would
			// hash like a blank one but count as non-blank in resolutions.
			encKey, err := unmarshalPublicKey(encKeyBytes, cs)
			if err != nil {
				return nil, fmt.Errorf("parsing parent encryption key: %w", err)
			}

			unmergedReader := tls.NewReader(unmergedData)
			var unmerged []LeafIndex
			for unmergedReader.Remaining() > 0 {
				leafIndex, err := unmergedReader.ReadUint32()
				if err != nil {
					return nil, fmt.Errorf("reading unmerged leaf index: %w", err)
				}
				unmerged = append(unmerged, LeafIndex(leafIndex))
			}
			if err := checkUnmergedLeavesOrder(unmerged); err != nil {
				return nil, fmt.Errorf("reading unmerged leaves: %w", err)
			}

			nodes = append(nodes, Node{
				State:          NodeStatePresent,
				EncryptionKey:  encKey,
				ParentHash:     parentHash,
				UnmergedLeaves: unmerged,
			})

		default:
			return nil, fmt.Errorf("unknown node type %d", nodeType)
		}
	}

	if len(nodes) == 0 && pendingBlanks == 0 {
		return UnmarshalTree(data, cs)
	}
	// RFC 9420 §12.4.3.3 requires the serialized ratchet_tree to end at the
	// rightmost non-blank node, with no trailing blank entries. Blank nodes still
	// pending here are exactly the trailing ones.
	if pendingBlanks > 0 {
		return nil, fmt.Errorf("ratchet_tree extension: last node must be non-blank")
	}

	// RFC 9420 §12.4.3.3: the receiver extends the list to the right with blank nodes. A list of even
	// length ends at a parent, so one blank leaf completes it to 2*numLeaves-1 nodes; callers expand
	// the rest with ExpandToPowerOf2.
	if len(nodes)%2 == 0 {
		nodes = append(nodes, Node{State: NodeStateEmpty})
	}
	numLeaves := uint32((len(nodes) + 1) / 2)
	return &RatchetTree{
		Nodes:     nodes,
		NumLeaves: numLeaves,
		cs:        cs,
	}, nil
}

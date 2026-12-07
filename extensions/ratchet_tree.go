// Package extensions - Ratchet Tree Extension (RFC 9420 §12.4.3.3)
package extensions

import (
	"fmt"

	"github.com/thomas-vilte/mls-go/ciphersuite"
	"github.com/thomas-vilte/mls-go/treesync"
)

// RatchetTreeExtension contains the full ratchet tree for a group.
//
// Per RFC 9420 §12.4.3.3, this extension appears in GroupInfo and provides
// the complete ratchet tree to new members joining via External Commit.
//
// # Structure (RFC 9420 §12.4.3.3)
//
// ```text
//
//	optional<Node> ratchet_tree<V>;
//	    // Vector of nodes, in array order of the tree:
//	    // - present: uint8 (0 = blank, 1 = present)
//	    // - if present:
//	    //   - node_type: uint8 (1 = leaf, 2 = parent)
//	    //   - LeafNode or ParentNode
//
// ```
//
// # Location
//
// - GroupInfo: Yes
// - KeyPackage: No
// - GroupContext: No
//
// # Purpose
//
// New members joining via External Commit need the tree structure to:
//
//  1. Verify existing leaves
//  2. Calculate path secrets
//  3. Encrypt their Commit correctly
//
// # Example
//
// // Create extension with tree
// tree := getRatchetTree()
// ext := NewRatchetTreeExtension(tree)
//
// // Validate
//
//	if err := ext.Validate(); err != nil {
//	    return err
//	}
//
// // Serialize
// data := ext.Marshal()
//
// # Parent Hash Validation
//
// Parent hashes ensure tree integrity. Each parent node contains a hash
// of its children, creating a chain of tgo from root to leaves.
//
// # RFC Compliance
//
// RFC 9420 §12.4.3.3:
// "The RatchetTree extension provides the full public state of the
// ratchet tree to allow new members to initialize their state."
type RatchetTreeExtension struct {
	Tree *treesync.RatchetTree
}

// NewRatchetTreeExtension creates a RatchetTreeExtension.
func NewRatchetTreeExtension(tree *treesync.RatchetTree) *RatchetTreeExtension {
	return &RatchetTreeExtension{
		Tree: tree,
	}
}

// Marshal serializes the RatchetTreeExtension in the RFC 9420 §12.4.3.3 format, the same bytes as
// treesync.RatchetTree.MarshalTreeRFC:
//
// ```text
// ┌─────────────────────────────────────────────────────────────┐
// │         RatchetTreeExtension Encoding                       │
// ├─────────────────────────────────────────────────────────────┤
// │  optional<Node> ratchet_tree<V>                             │
// │    └─ Node[]                                                │
// │       ├─ present: uint8 (0 = blank, 1 = present)            │
// │       └─ if present:                                        │
// │           ├─ node_type: uint8 (1 = leaf, 2 = parent)        │
// │           ├─ LeafNode or ParentNode                         │
// └─────────────────────────────────────────────────────────────┘
// ```
//
// A nil tree, or a tree with no nodes, encodes as no bytes. This codec used to write its own layout
// (a leaf index and a presence byte per leaf, no outer vector), which no other implementation reads,
// and its decoder dropped leaf contents and parent keys.
func (r *RatchetTreeExtension) Marshal() []byte {
	if r.Tree == nil || len(r.Tree.Nodes) == 0 {
		return []byte{}
	}
	return r.Tree.MarshalTreeRFC()
}

// UnmarshalRatchetTreeExtensionWithCipherSuite parses a ratchet_tree extension in the RFC 9420
// §12.4.3.3 format with treesync.UnmarshalTreeFromExtension, which validates the node layout and the
// parent keys of cs. The tree is extended to the right with blank nodes to a power-of-two number of
// leaves, as §12.4.3.3 asks of the receiver. Empty data gives an extension with a nil Tree.
func UnmarshalRatchetTreeExtensionWithCipherSuite(data []byte, cs ciphersuite.CipherSuite) (*RatchetTreeExtension, error) {
	if len(data) == 0 {
		return &RatchetTreeExtension{Tree: nil}, nil
	}
	tree, err := treesync.UnmarshalTreeFromExtension(data, cs)
	if err != nil {
		return nil, fmt.Errorf("parsing ratchet_tree: %w", err)
	}
	return &RatchetTreeExtension{Tree: tree.ExpandToPowerOf2()}, nil
}

// ratchetTreeInferSuites are the cipher suites tried, in order, by UnmarshalRatchetTreeExtension.
// Their HPKE public keys have different lengths (32, 65 and 133 bytes), so at most one of them
// parses the keys of a tree. MLS128DHKEMX25519ChaCha20 uses the same keys and hash as
// MLS128DHKEMX25519, so its trees decode the same.
var ratchetTreeInferSuites = []ciphersuite.CipherSuite{
	ciphersuite.MLS128DHKEMX25519,
	ciphersuite.MLS128DHKEMP256,
	ciphersuite.MLS256DHKEMP521AES256GCM,
}

// UnmarshalRatchetTreeExtension parses a ratchet_tree extension in the RFC 9420 §12.4.3.3 format.
//
// Deprecated: the keys and the tree hash of a ratchet tree depend on the group's cipher suite. Use
// UnmarshalRatchetTreeExtensionWithCipherSuite. This function infers the suite from the length of
// the parent and leaf encryption keys, and refuses a tree whose keys fit none of the supported
// suites.
func UnmarshalRatchetTreeExtension(data []byte) (*RatchetTreeExtension, error) {
	if len(data) == 0 {
		return &RatchetTreeExtension{Tree: nil}, nil
	}
	var firstErr error
	for _, cs := range ratchetTreeInferSuites {
		ext, err := UnmarshalRatchetTreeExtensionWithCipherSuite(data, cs)
		if err == nil {
			err = checkLeafKeysOfSuite(ext.Tree, cs)
		}
		if err == nil {
			return ext, nil
		}
		if firstErr == nil {
			firstErr = err
		}
	}
	return nil, firstErr
}

// checkLeafKeysOfSuite returns an error if a leaf encryption_key of tree is not a public key of the
// curve of cs. A tree without parent keys parses with any suite, so its leaf keys are what tells
// a P-521 tree, hashed with SHA-512, from an X25519 or P-256 one.
func checkLeafKeysOfSuite(tree *treesync.RatchetTree, cs ciphersuite.CipherSuite) error {
	for i := range tree.Nodes {
		leaf := tree.Nodes[i].LeafData
		if leaf == nil {
			continue
		}
		if _, err := cs.Curve().NewPublicKey(leaf.EncryptionKey); err != nil {
			return fmt.Errorf("parsing ratchet_tree: encryption_key of node %d: %w", i, err)
		}
	}
	return nil
}

// Validate validates the RatchetTreeExtension.
func (r *RatchetTreeExtension) Validate() error {
	if r.Tree == nil {
		return nil
	}
	if err := r.Tree.Validate(); err != nil {
		return fmt.Errorf("invalid ratchet tree: %w", err)
	}
	return nil
}

// GetTree returns the ratchet tree.
func (r *RatchetTreeExtension) GetTree() *treesync.RatchetTree {
	return r.Tree
}

// SetTree sets the ratchet tree.
func (r *RatchetTreeExtension) SetTree(tree *treesync.RatchetTree) {
	r.Tree = tree
}

// Equal compares two RatchetTreeExtension instances.
//
// Compares tree hashes rather than full structure for efficiency.
func (r *RatchetTreeExtension) Equal(other *RatchetTreeExtension) bool {
	if r == nil || other == nil {
		return r == other
	}

	if r.Tree == nil && other.Tree == nil {
		return true
	}

	if r.Tree == nil || other.Tree == nil {
		return false
	}

	hash1 := r.Tree.TreeHash()
	hash2 := other.Tree.TreeHash()

	if len(hash1) != len(hash2) {
		return false
	}

	for i := range hash1 {
		if hash1[i] != hash2[i] {
			return false
		}
	}

	return true
}

// ExtensionType returns the type code for this extension.
func (r *RatchetTreeExtension) ExtensionType() ExtensionType {
	return ExtensionTypeRatchetTree
}

// ToExtension converts to a generic Extension.
func (r *RatchetTreeExtension) ToExtension() (*Extension, error) {
	data := r.Marshal()
	return &Extension{
		Type: ExtensionTypeRatchetTree,
		Data: data,
	}, nil
}

// FromExtension creates a RatchetTreeExtension from a generic Extension.
//
// Deprecated: use FromExtensionWithCipherSuite; see UnmarshalRatchetTreeExtension.
func FromExtension(ext *Extension) (*RatchetTreeExtension, error) {
	if ext.Type != ExtensionTypeRatchetTree {
		return nil, fmt.Errorf("wrong extension type: %d", ext.Type)
	}

	return UnmarshalRatchetTreeExtension(ext.Data)
}

// FromExtensionWithCipherSuite creates a RatchetTreeExtension from a generic Extension, parsing the
// tree with the group's cipher suite (see UnmarshalRatchetTreeExtensionWithCipherSuite).
func FromExtensionWithCipherSuite(ext *Extension, cs ciphersuite.CipherSuite) (*RatchetTreeExtension, error) {
	if ext.Type != ExtensionTypeRatchetTree {
		return nil, fmt.Errorf("wrong extension type: %d", ext.Type)
	}

	return UnmarshalRatchetTreeExtensionWithCipherSuite(ext.Data, cs)
}

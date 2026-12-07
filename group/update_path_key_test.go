package group

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/thomas-vilte/mls-go/ciphersuite"
	"github.com/thomas-vilte/mls-go/treesync"
)

// TestDecryptPathSecretChecksNodeKeyBeforeOpeningPathSecrets checks that decryptPathSecret refuses an UpdatePath node
// whose encryption_key does not parse before it opens any path secret, and leaves the tree and the staged private keys
// unchanged (RFC 9420 §7.5, §12.4.2). The merge used to discard this parse error and leave a present node with no key.
func TestDecryptPathSecretChecksNodeKeyBeforeOpeningPathSecrets(t *testing.T) {
	alice, bob, _, _ := makeTwoMemberGroups(t)
	tree := bob.ratchetTree.Clone()
	hashBefore := tree.TreeHash()
	path := &UpdatePath{
		Nodes: []UpdatePathNode{{
			EncryptionKey:        []byte{1, 2, 3},
			EncryptedPathSecrets: make([]ciphersuite.HPKECiphertext, 1),
		}},
	}
	pathKeys := make(map[treesync.NodeIndex][]byte)
	secret, err := bob.decryptPathSecret(tree, treesync.LeafIndex(alice.OwnLeafIndex()), path,
		bob.MyLeafEncryptionKey(), nil, nil, pathKeys)
	if secret != nil || !errors.Is(err, ErrInvalidProposal) ||
		!strings.Contains(err.Error(), "UpdatePath.Nodes[0].EncryptionKey") {
		t.Fatalf("decryptPathSecret with a malformed node key: got %v, want the invalid node key error", err)
	}
	if !bytes.Equal(tree.TreeHash(), hashBefore) || len(pathKeys) != 0 {
		t.Fatal("the invalid node key changed the tree or staged private keys")
	}
}

// TestParsePathNodeKeyReportsKeysAndSuitesItCannotUse checks that parsePathNodeKey returns an error, and does not
// panic, for a key that does not parse and for a cipher suite without a curve.
func TestParsePathNodeKeyReportsKeysAndSuitesItCannotUse(t *testing.T) {
	if _, err := parsePathNodeKey(ciphersuite.MLS128DHKEMP256, []byte{1, 2, 3}); err == nil {
		t.Error("a 3-byte key was parsed")
	}
	if _, err := parsePathNodeKey(ciphersuite.CipherSuite(0xFFFF), []byte{1, 2, 3}); err == nil {
		t.Error("a key was parsed under an unsupported cipher suite")
	}
}

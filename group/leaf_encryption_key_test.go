package group

import (
	"errors"
	"strings"
	"testing"

	"github.com/thomas-vilte/mls-go/treesync"
)

// TestAddMemberChecksTheLeafEncryptionKeyBeforeStoringTheProposal checks that AddMember refuses a KeyPackage whose leaf
// encryption_key is not an HPKE public key, returns no proposal, and accepts the same KeyPackage with its original key.
func TestAddMemberChecksTheLeafEncryptionKeyBeforeStoringTheProposal(t *testing.T) {
	g, _ := newSingleMemberGroup(t, "alice")
	bob := newTestUser(t, "bob")
	leaf := keyPackageLeafToTreeSync(bob.kp.LeafNode)
	if err := treesync.ValidateLeafNode(leaf, g.cipherSuite); err != nil {
		t.Fatalf("ValidateLeafNode with the original key: %v", err)
	}

	originalKey := bob.kp.LeafNode.EncryptionKey
	bob.kp.LeafNode.EncryptionKey = []byte{1, 2, 3}
	proposal, err := g.AddMember(bob.kp)
	bob.kp.LeafNode.EncryptionKey = originalKey
	if proposal != nil || !errors.Is(err, ErrInvalidProposal) ||
		!strings.Contains(err.Error(), "encryption_key is not a valid HPKE public key") {
		t.Fatalf("AddMember with a malformed leaf encryption key: got %v, want the invalid HPKE key error", err)
	}

	if _, err := g.AddMember(bob.kp); err != nil {
		t.Fatalf("AddMember with the original KeyPackage: %v", err)
	}
}

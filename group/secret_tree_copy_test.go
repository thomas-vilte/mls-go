package group

import (
	"testing"

	"github.com/thomas-vilte/mls-go/secrettree"
)

// copyOfSecretTree returns another secret tree of g's epoch, with no ratchet position. A sender deletes the
// secrets of the generations it sends (RFC 9420 §9.2), so a test that seals a message with a group's tree cannot
// open it with that same tree. It seals or opens with a copy, as another member of the group would.
func copyOfSecretTree(t *testing.T, g *Group) *secrettree.Tree {
	t.Helper()
	tree, err := secrettree.NewTree(g.epochSecrets.EncryptionSecret.Clone(), g.ratchetTree.NumLeaves, g.cipherSuite)
	if err != nil {
		t.Fatalf("secrettree.NewTree: %v", err)
	}
	return tree
}

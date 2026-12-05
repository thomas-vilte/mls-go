package secrettree

import "testing"

// TestZeroErasesTreeSecrets checks that Zero wipes the root and a cached leaf, and rejects later leaf lookups.
func TestZeroErasesTreeSecrets(t *testing.T) {
	tree := newRestoreTestTree(t, 2)
	leaf, err := tree.LeafForIndex(0)
	if err != nil {
		t.Fatalf("LeafForIndex(0): %v", err)
	}
	root := tree.encryptionSecret.AsSlice()
	tree.Zero()

	if len(root) == 0 || !allZero(root) {
		t.Error("root secret was not erased")
	}
	if leaf.leafSecret != nil || leaf.handshakeRatchetSecret != nil || leaf.applicationRatchetSecret != nil {
		t.Error("cached leaf still has secrets after Zero")
	}
	if len(tree.leafCache) != 0 {
		t.Error("leaf cache was not cleared")
	}
	if _, err := tree.LeafForIndex(1); err == nil {
		t.Error("LeafForIndex accepted an erased tree")
	}
}

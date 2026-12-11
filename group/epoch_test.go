package group

import (
	"bytes"
	"errors"
	"testing"

	"github.com/thomas-vilte/mls-go/ciphersuite"
	"github.com/thomas-vilte/mls-go/credentials"
	"github.com/thomas-vilte/mls-go/keypackages"
	"github.com/thomas-vilte/mls-go/schedule"
	"github.com/thomas-vilte/mls-go/secrettree"
)

// Tests for the epoch history eviction fix.
//
// Previously, cacheOldEpoch guarded eviction behind:
//
//	if oldEpoch >= maxCachedEpochs { ... }
//
// so the map grew unboundedly for epochs 0–(maxCachedEpochs-1).
// The fix removes the guard and uses a saturating subtraction so eviction
// runs from epoch 0 onwards.
//
// Run:
//
//	go test -run TestEpochHistory ./group/...

// newSingleMemberGroup is a test helper that creates an operational one-member
// group with a freshly generated credential and key package.
func newSingleMemberGroup(t *testing.T, identity string) (*Group, *keypackages.KeyPackagePrivateKeys) {
	t.Helper()
	credWithKey, _, err := credentials.GenerateCredentialWithKey([]byte(identity))
	if err != nil {
		t.Fatalf("GenerateCredentialWithKey(%q): %v", identity, err)
	}
	kp, kpPriv, err := keypackages.Generate(credWithKey, ciphersuite.MLS128DHKEMP256)
	if err != nil {
		t.Fatalf("keypackages.Generate: %v", err)
	}
	groupID, err := NewGroupIDRandom()
	if err != nil {
		t.Fatalf("NewGroupIDRandom: %v", err)
	}
	g, err := NewGroup(groupID, ciphersuite.MLS128DHKEMP256, kp, kpPriv)
	if err != nil {
		t.Fatalf("NewGroup: %v", err)
	}
	return g, kpPriv
}

// advanceEpoch commits an empty commit (no proposals) on g, advancing it by one epoch.
// This is the simplest way to trigger cacheOldEpoch via MergeCommit. An Update proposal
// is not used here: an Update sent by value in a commit is invalid (RFC 9420 §12.2).
func advanceEpoch(t *testing.T, g *Group, privKeys *keypackages.KeyPackagePrivateKeys) {
	t.Helper()
	sigPriv := ciphersuite.NewSignaturePrivateKey(privKeys.SignatureKey)
	sigPub := sigPriv.PublicKey()

	staged, err := g.Commit(sigPriv, sigPub, nil)
	if err != nil {
		t.Fatalf("Commit: %v", err)
	}
	if err := g.MergeCommit(staged); err != nil {
		t.Fatalf("MergeCommit: %v", err)
	}
}

// TestEpochHistory_SizeBoundedFromEpochZero is the primary regression test.
//
// It drives a group through maxCachedEpochs+3 epochs and asserts that
// len(epochHistory) never exceeds maxCachedEpochs at any point - including
// during the first maxCachedEpochs-1 epochs where the old guard prevented
// eviction.
func TestEpochHistory_SizeBoundedFromEpochZero(t *testing.T) {
	t.Parallel()

	g, privKeys := newSingleMemberGroup(t, "alice")

	totalEpochs := maxCachedEpochs + 3

	for i := 0; i < totalEpochs; i++ {
		advanceEpoch(t, g, privKeys)

		currentEpoch := g.Epoch().AsUint64()
		historySize := len(g.epochHistory)

		if historySize > maxCachedEpochs {
			t.Errorf(
				"after advancing to epoch %d: epochHistory size = %d, want ≤ %d - "+
					"eviction is not running correctly",
				currentEpoch, historySize, maxCachedEpochs,
			)
		}
	}
}

// TestEpochHistory_NeverExceedsMaxDuringEarlyEpochs specifically targets epochs
// 1 through maxCachedEpochs-1, which were the ones the old guard skipped.
// Before the fix, the map would grow to {epoch 0, epoch 1, ..., epoch N} without
// any eviction occurring.
func TestEpochHistory_NeverExceedsMaxDuringEarlyEpochs(t *testing.T) {
	t.Parallel()

	g, privKeys := newSingleMemberGroup(t, "alice")

	// Advance exactly maxCachedEpochs times. Old code: no eviction, so size
	// would reach maxCachedEpochs. Fixed code: size stays ≤ maxCachedEpochs.
	for i := 0; i < maxCachedEpochs; i++ {
		advanceEpoch(t, g, privKeys)

		size := len(g.epochHistory)
		if size > maxCachedEpochs {
			t.Errorf(
				"epoch %d (early phase): history size = %d, want ≤ %d",
				g.Epoch().AsUint64(), size, maxCachedEpochs,
			)
		}
	}
}

// TestEpochHistoryErasesEvictedSecrets checks that an epoch leaving the
// retention window is removed and its decryption material is erased.
func TestEpochHistoryErasesEvictedSecrets(t *testing.T) {
	t.Parallel()

	g, privKeys := newSingleMemberGroup(t, "alice")

	// Advance past the retention window.
	evictTarget := uint64(0)     // epoch 0 will be stored after the first commit.
	advanceEpoch(t, g, privKeys) // now at epoch 1, history = {0}

	// Confirm epoch 0 is in history.
	history := g.epochHistory[evictTarget]
	if history == nil {
		t.Fatalf("epoch %d not in history after one advance", evictTarget)
	}

	// Advance maxCachedEpochs more times to push epoch 0 out of the window.
	for i := 0; i < maxCachedEpochs; i++ {
		advanceEpoch(t, g, privKeys)
	}

	if _, ok := g.epochHistory[evictTarget]; ok {
		t.Fatalf("epoch %d still in history after eviction", evictTarget)
	}
	if senderData := history.SenderDataSecret.AsSlice(); len(senderData) == 0 || !bytes.Equal(senderData, make([]byte, len(senderData))) {
		t.Error("evicted epoch's sender data secret was not erased")
	}
	if saved := history.SecretTree.MarshalFull(); saved == nil || len(saved.EncryptionSecret) == 0 || !bytes.Equal(saved.EncryptionSecret, make([]byte, len(saved.EncryptionSecret))) {
		t.Error("evicted epoch's secret tree root was not erased")
	}
}

// TestEpochHistory_CurrentEpochNotEvicted verifies that the entry just stored
// is never immediately evicted. This guards the ep < cutoff (strict) comparison
// introduced by the fix (replacing the previous ep <= cutoff).
func TestEpochHistory_CurrentEpochNotEvicted(t *testing.T) {
	t.Parallel()

	g, privKeys := newSingleMemberGroup(t, "alice")

	// Advance well past maxCachedEpochs so eviction is definitely running.
	for i := 0; i < maxCachedEpochs+2; i++ {
		advanceEpoch(t, g, privKeys)
	}

	// The epoch that was just cached is oldEpoch = currentEpoch - 1.
	// It must still be present in the map.
	currentEpoch := g.Epoch().AsUint64()
	justCached := currentEpoch - 1

	if _, ok := g.epochHistory[justCached]; !ok {
		t.Errorf(
			"epoch %d (just cached) was immediately evicted - strict < cutoff comparison broken",
			justCached,
		)
	}
}

// TestEpochHistory_ExactlyMaxEntriesRetained verifies that after a long run
// the history contains exactly min(epoch, maxCachedEpochs) entries - no more,
// no less.
func TestEpochHistory_ExactlyMaxEntriesRetained(t *testing.T) {
	t.Parallel()

	g, privKeys := newSingleMemberGroup(t, "alice")

	totalAdvances := maxCachedEpochs * 3

	for i := 0; i < totalAdvances; i++ {
		advanceEpoch(t, g, privKeys)
	}

	got := len(g.epochHistory)
	// After totalAdvances epochs the window is always full.
	if got != maxCachedEpochs {
		t.Errorf(
			"after %d advances: history size = %d, want exactly %d",
			totalAdvances, got, maxCachedEpochs,
		)
	}
}

// TestExport_Basic verifies that Export derives consistent keys (RFC 9420 §8.5).
func TestExport_Basic(t *testing.T) {
	// Create group with Alice
	cred1, _, err := credentials.GenerateCredentialWithKey([]byte("alice"))
	if err != nil {
		t.Fatalf("generating alice credential: %v", err)
	}
	kp1, priv1, err := keypackages.Generate(cred1, keypackages.MLS128DHKEMP256)
	if err != nil {
		t.Fatalf("generating alice key package: %v", err)
	}

	groupID, _ := NewGroupIDRandom()
	aliceGroup, err := NewGroup(groupID, ciphersuite.MLS128DHKEMP256, kp1, priv1)
	if err != nil {
		t.Fatalf("creating group: %v", err)
	}

	// Export with same label and context must give same result
	label := "test-label"
	context := []byte("test-context")
	length := 32

	key1, err := aliceGroup.Export(label, context, length)
	if err != nil {
		t.Fatalf("Export failed: %v", err)
	}
	if len(key1) != length {
		t.Errorf("Export length = %d, want %d", len(key1), length)
	}

	// Second export with same parameters must give equal result
	key2, err := aliceGroup.Export(label, context, length)
	if err != nil {
		t.Fatalf("Export second call failed: %v", err)
	}
	if !bytes.Equal(key1, key2) {
		t.Error("Export should be deterministic")
	}

	// Export with different label must give different result
	key3, _ := aliceGroup.Export("different-label", context, length)
	if bytes.Equal(key1, key3) {
		t.Error("Different label should produce different key")
	}
}

// TestExport_WhenNotOperational verifies that Export fails if the group is not operational.
func TestExport_WhenNotOperational(t *testing.T) {
	cred, _, err := credentials.GenerateCredentialWithKey([]byte("alice"))
	if err != nil {
		t.Fatalf("generating credential: %v", err)
	}
	kp, priv, err := keypackages.Generate(cred, keypackages.MLS128DHKEMP256)
	if err != nil {
		t.Fatalf("generating key package: %v", err)
	}

	groupID, _ := NewGroupIDRandom()
	group, err := NewGroup(groupID, ciphersuite.MLS128DHKEMP256, kp, priv)
	if err != nil {
		t.Fatalf("creating group: %v", err)
	}

	// Create un commit pendiente cambia el estado
	cred2, _, _ := credentials.GenerateCredentialWithKey([]byte("bob"))
	kp2, _, _ := keypackages.Generate(cred2, keypackages.MLS128DHKEMP256)
	if _, err := group.AddMember(kp2); err != nil {
		t.Fatalf("AddMember failed: %v", err)
	}
	sigPriv := ciphersuite.NewSignaturePrivateKey(priv.SignatureKey)
	sigPub := sigPriv.PublicKey()
	if _, err := group.Commit(sigPriv, sigPub, nil); err != nil {
		t.Fatalf("Commit failed: %v", err)
	} // State changes to PendingCommit

	// Export should fail because the group is in PendingCommit
	_, err = group.Export("label", nil, 32)
	if err == nil {
		t.Error("Export should fail when group is not operational")
	}
}

// TestExport_AfterCommit verifies that Export works after a commit.
func TestExport_AfterCommit(t *testing.T) {
	// Create group with Alice
	cred1, _, err := credentials.GenerateCredentialWithKey([]byte("alice"))
	if err != nil {
		t.Fatalf("generating alice credential: %v", err)
	}
	kp1, priv1, err := keypackages.Generate(cred1, keypackages.MLS128DHKEMP256)
	if err != nil {
		t.Fatalf("generating alice key package: %v", err)
	}

	groupID, _ := NewGroupIDRandom()
	aliceGroup, err := NewGroup(groupID, ciphersuite.MLS128DHKEMP256, kp1, priv1)
	if err != nil {
		t.Fatalf("creating group: %v", err)
	}

	// Create KeyPackage for Bob
	cred2, _, err := credentials.GenerateCredentialWithKey([]byte("bob"))
	if err != nil {
		t.Fatalf("generating bob credential: %v", err)
	}
	kp2, _, err := keypackages.Generate(cred2, keypackages.MLS128DHKEMP256)
	if err != nil {
		t.Fatalf("generating bob key package: %v", err)
	}

	// Add Bob and commit
	_, _ = aliceGroup.AddMember(kp2)
	sigPriv := ciphersuite.NewSignaturePrivateKey(priv1.SignatureKey)
	sigPub := sigPriv.PublicKey()
	sc, err := aliceGroup.Commit(sigPriv, sigPub, nil)
	if err != nil {
		t.Fatalf("creating commit: %v", err)
	}
	if err := aliceGroup.MergeCommit(sc); err != nil {
		t.Fatalf("merging commit: %v", err)
	}

	// Export should work after the commit
	key, err := aliceGroup.Export("media-key", []byte("context"), 32)
	if err != nil {
		t.Fatalf("Export after commit failed: %v", err)
	}
	if len(key) != 32 {
		t.Errorf("Export length = %d, want 32", len(key))
	}
}

// TestEpochSecretsKeptAcrossACommitRefuseToDerive checks that a caller that kept the pointer returned by
// EpochSecrets and uses it after a commit gets ErrSecretErased, not an exporter value derived from zeros, while
// the secrets of the current epoch keep working.
func TestEpochSecretsKeptAcrossACommitRefuseToDerive(t *testing.T) {
	g, privKeys := newSingleMemberGroup(t, "alice")
	cs := g.cipherSuite
	kept := g.EpochSecrets()
	if _, err := schedule.Exporter(kept.ExporterSecret, cs, schedule.ExporterLabel("app"), nil, 32); err != nil {
		t.Fatalf("Exporter before the commit: %v", err)
	}

	advanceEpoch(t, g, privKeys)

	if _, err := schedule.Exporter(kept.ExporterSecret, cs, schedule.ExporterLabel("app"), nil, 32); !errors.Is(err, ciphersuite.ErrSecretErased) {
		t.Fatalf("Exporter with the secret of the epoch that was left: err = %v, want ErrSecretErased", err)
	}
	if _, err := schedule.Exporter(g.EpochSecrets().ExporterSecret, cs, schedule.ExporterLabel("app"), nil, 32); err != nil {
		t.Fatalf("Exporter with the current epoch's secret: %v", err)
	}
}

// TestEvictedEpochSenderDataSecretRefusesToDerive checks that the sender_data_secret of an epoch that left the
// history window is erased and marked, so a holder of the old pointer cannot derive from it.
func TestEvictedEpochSenderDataSecretRefusesToDerive(t *testing.T) {
	g, privKeys := newSingleMemberGroup(t, "alice")
	advanceEpoch(t, g, privKeys)
	history := g.epochHistory[0]
	if history == nil {
		t.Fatal("epoch 0 is missing from the history")
	}
	for i := 0; i < maxCachedEpochs; i++ {
		advanceEpoch(t, g, privKeys)
	}
	if _, ok := g.epochHistory[0]; ok {
		t.Fatal("epoch 0 is still in the history")
	}
	if _, err := history.SenderDataSecret.HKDFExpand([]byte("info"), 32); !errors.Is(err, ciphersuite.ErrSecretErased) {
		t.Fatalf("HKDFExpand on the evicted sender_data_secret: err = %v, want ErrSecretErased", err)
	}
}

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

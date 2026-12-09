package group

import (
	"bytes"
	"testing"

	"github.com/thomas-vilte/mls-go/ciphersuite"
	"github.com/thomas-vilte/mls-go/schedule"
)

// TestRootPathSecretIsTheCommitSecret checks that the committer's RootPathSecret is the commit_secret that
// the key schedule used, not the zeros the schedule left behind, and that it is erased once the commit is
// merged.
func TestRootPathSecretIsTheCommitSecret(t *testing.T) {
	alice, _, alicePriv, _ := setupTwoMemberGroup(t)
	sig := ciphersuite.NewSignaturePrivateKey(alicePriv.SignatureKey)
	initSecret := alice.EpochSecrets().InitSecret.Clone()
	sc, err := alice.Commit(sig, sig.PublicKey(), nil)
	if err != nil {
		t.Fatalf("Commit: %v", err)
	}
	if sc.Commit().Path == nil {
		t.Fatal("expected a path commit")
	}
	rp := sc.RootPathSecret()
	if rp == nil || bytes.Equal(rp.AsSlice(), make([]byte, len(rp.AsSlice()))) {
		t.Fatalf("RootPathSecret() of a path commit is nil or all zero: %x", rp.AsSlice())
	}

	// joiner_secret = ExpandWithLabel(Extract(init_secret, commit_secret), "joiner", GroupContext) (RFC 9420 §8).
	ks := schedule.NewKeySchedule(alice.cipherSuite, initSecret)
	ks.SetCommitSecret(rp)
	joiner, err := ks.ComputeJoinerSecret(sc.precomputedGroupContext.Marshal())
	if err != nil {
		t.Fatalf("ComputeJoinerSecret: %v", err)
	}
	if !bytes.Equal(joiner.AsSlice(), sc.JoinerSecret().AsSlice()) {
		t.Fatalf("joiner_secret from RootPathSecret = %x, want %x", joiner.AsSlice(), sc.JoinerSecret().AsSlice())
	}

	held := sc.rootPathSecret.AsSlice()
	if err := alice.MergeCommit(sc); err != nil {
		t.Fatalf("MergeCommit: %v", err)
	}
	if got := sc.RootPathSecret(); got != nil {
		t.Errorf("RootPathSecret() after merge = %x, want nil", got.AsSlice())
	}
	if !bytes.Equal(held, make([]byte, len(held))) {
		t.Error("merged Commit's secret was not zeroed")
	}
}

// TestExternalCommitRootPathSecretIsNotErased checks that the RootPathSecret of an external commit is the
// commit_secret, not the zeros that the key schedule left behind.
func TestExternalCommitRootPathSecretIsNotErased(t *testing.T) {
	aliceGroup, _, alice, _ := newCredentialBindingTestGroups(t)
	sc := newCredentialBindingTestExternalCommit(t, aliceGroup, alice, newTestUser(t, "carol"))
	rp := sc.RootPathSecret()
	if rp == nil || bytes.Equal(rp.AsSlice(), make([]byte, len(rp.AsSlice()))) {
		t.Fatalf("RootPathSecret() of an external commit is nil or all zero: %x", rp.AsSlice())
	}
}

// TestDiscardedCommitErasesItsRootPathSecret checks that the commit_secret of a staged commit is erased when
// the commit is discarded, and when the committer merges another member's commit instead.
func TestDiscardedCommitErasesItsRootPathSecret(t *testing.T) {
	alice, bob, alicePriv, bobPriv := setupTwoMemberGroup(t)
	sig := ciphersuite.NewSignaturePrivateKey(alicePriv.SignatureKey)
	sc, err := alice.Commit(sig, sig.PublicKey(), nil)
	if err != nil {
		t.Fatalf("Commit: %v", err)
	}
	if err := alice.DiscardPendingCommit(); err != nil {
		t.Fatalf("DiscardPendingCommit: %v", err)
	}
	if got := sc.RootPathSecret(); got != nil {
		t.Errorf("RootPathSecret() after DiscardPendingCommit = %x, want nil", got.AsSlice())
	}

	pending, err := alice.Commit(sig, sig.PublicKey(), nil)
	if err != nil {
		t.Fatalf("Commit: %v", err)
	}
	bobSig := ciphersuite.NewSignaturePrivateKey(bobPriv.SignatureKey)
	bobCommit, err := bob.Commit(bobSig, bobSig.PublicKey(), nil)
	if err != nil {
		t.Fatalf("Commit(bob): %v", err)
	}
	if err := receiveCommit(alice, bob, bobCommit); err != nil {
		t.Fatalf("alice processing bob's Commit: %v", err)
	}
	if got := pending.RootPathSecret(); got != nil {
		t.Errorf("RootPathSecret() of the commit superseded by bob's = %x, want nil", got.AsSlice())
	}
}

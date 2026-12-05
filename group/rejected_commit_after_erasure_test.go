package group

import (
	"bytes"
	"errors"
	"testing"

	"github.com/thomas-vilte/mls-go/ciphersuite"
	"github.com/thomas-vilte/mls-go/treesync"
)

// TestRejectedCommitAfterEpochErasureKeepsGroupWorking checks that a commit rejected and rolled back after an
// earlier commit erased the previous epoch's secrets leaves the group usable: both members still send and
// receive in the current epoch, a late message of the previous epoch still opens from the history, and a later
// commit is accepted.
func TestRejectedCommitAfterEpochErasureKeepsGroupWorking(t *testing.T) {
	alice, bob, alicePriv, bobPriv := setupTwoMemberGroup(t)
	aliceSig := ciphersuite.NewSignaturePrivateKey(alicePriv.SignatureKey)
	bobSig := ciphersuite.NewSignaturePrivateKey(bobPriv.SignatureKey)
	aliceLeaf := alice.ownLeafIndex

	late, err := alice.SendMessage([]byte("late"), aliceSig)
	if err != nil {
		t.Fatalf("alice SendMessage(late): %v", err)
	}

	// A successful commit erases the secrets of the epoch both members leave.
	retired := bob.epochSecrets
	commitAndProcess(t, alice, bob, aliceSig)
	if value := retired.EncryptionSecret.AsSlice(); len(value) == 0 || !bytes.Equal(value, make([]byte, len(value))) {
		t.Fatal("SETUP: the commit did not erase the previous epoch's encryption_secret")
	}

	// A commit with a flipped confirmation_tag is rejected and rolled back. Its committer discards it.
	staged, err := alice.Commit(aliceSig, aliceSig.PublicKey(), nil)
	if err != nil {
		t.Fatalf("Commit: %v", err)
	}
	tampered := *staged.authenticatedContent
	tampered.Auth.ConfirmationTag = append([]byte(nil), tampered.Auth.ConfirmationTag...)
	tampered.Auth.ConfirmationTag[0] ^= 0x01
	if err := bob.ProcessReceivedCommit(&tampered, treesync.LeafIndex(aliceLeaf), bob.MyLeafEncryptionKey()); !errors.Is(err, ErrConfirmationTagMismatch) {
		t.Fatalf("commit with a tampered confirmation_tag: err = %v, want ErrConfirmationTagMismatch", err)
	}
	if value := bob.epochSecrets.EncryptionSecret.AsSlice(); bytes.Equal(value, make([]byte, len(value))) {
		t.Fatal("the rejected commit erased the current epoch's encryption_secret")
	}
	if err := alice.DiscardPendingCommit(); err != nil {
		t.Fatalf("alice DiscardPendingCommit: %v", err)
	}

	exchange(t, alice, bob, aliceSig, bobSig, "after the rejected commit")
	if got, _, _, err := bob.ReceiveApplicationMessage(late); err != nil || string(got) != "late" {
		t.Fatalf("bob ReceiveApplicationMessage(late message of the previous epoch) = %q, %v", got, err)
	}

	// A later commit is accepted and the group keeps working in the new epoch.
	commitAndProcess(t, bob, alice, bobSig)
	exchange(t, alice, bob, aliceSig, bobSig, "in the next epoch")
}

// commitAndProcess has committer create and merge an empty commit and receiver process it.
func commitAndProcess(t *testing.T, committer, receiver *Group, sig *ciphersuite.SignaturePrivateKey) {
	t.Helper()
	staged, err := committer.Commit(sig, sig.PublicKey(), nil)
	if err != nil {
		t.Fatalf("Commit: %v", err)
	}
	if err := committer.MergeCommit(staged); err != nil {
		t.Fatalf("MergeCommit: %v", err)
	}
	sender := treesync.LeafIndex(committer.ownLeafIndex)
	if err := receiver.ProcessReceivedCommit(staged.AuthenticatedContent(), sender, receiver.MyLeafEncryptionKey()); err != nil {
		t.Fatalf("ProcessReceivedCommit: %v", err)
	}
}

// exchange has each member send a message that the other receives.
func exchange(t *testing.T, alice, bob *Group, aliceSig, bobSig *ciphersuite.SignaturePrivateKey, when string) {
	t.Helper()
	for _, step := range []struct {
		from, to *Group
		sig      *ciphersuite.SignaturePrivateKey
		text     string
	}{
		{alice, bob, aliceSig, "from alice " + when},
		{bob, alice, bobSig, "from bob " + when},
	} {
		pm, err := step.from.SendMessage([]byte(step.text), step.sig)
		if err != nil {
			t.Fatalf("SendMessage(%q): %v", step.text, err)
		}
		got, err := step.to.ReceiveMessage(pm, step.from.ownLeafIndex)
		if err != nil || string(got) != step.text {
			t.Fatalf("ReceiveMessage(%q) = %q, %v", step.text, got, err)
		}
	}
}

// TestCommitFailingAfterTheEpochAdvancedRollsBackToAWorkingGroup checks a commit that fails after it fully
// advanced the receiver to the next epoch: the rollback restores the previous epoch with its secrets intact, so
// both members still send and receive, and the same commit is accepted afterwards.
func TestCommitFailingAfterTheEpochAdvancedRollsBackToAWorkingGroup(t *testing.T) {
	alice, bob, alicePriv, bobPriv := setupTwoMemberGroup(t)
	aliceSig := ciphersuite.NewSignaturePrivateKey(alicePriv.SignatureKey)
	bobSig := ciphersuite.NewSignaturePrivateKey(bobPriv.SignatureKey)
	commitAndProcess(t, alice, bob, aliceSig)

	staged, err := alice.Commit(aliceSig, aliceSig.PublicKey(), nil)
	if err != nil {
		t.Fatalf("Commit: %v", err)
	}
	sender := treesync.LeafIndex(alice.ownLeafIndex)
	epochBefore := bob.Epoch()
	injected := errors.New("injected failure after the epoch advanced")
	err = bob.atomicCommit(func() error {
		if err := bob.processReceivedCommit(staged.AuthenticatedContent(), sender, bob.MyLeafEncryptionKey()); err != nil {
			return err
		}
		if bob.Epoch() == epochBefore {
			t.Fatal("SETUP: the commit did not advance the epoch before the injected failure")
		}
		return injected
	})
	if !errors.Is(err, injected) {
		t.Fatalf("atomicCommit: err = %v, want the injected failure", err)
	}
	if bob.Epoch() != epochBefore {
		t.Fatalf("epoch after the rollback = %d, want %d", bob.Epoch(), epochBefore)
	}
	if value := bob.epochSecrets.EncryptionSecret.AsSlice(); bytes.Equal(value, make([]byte, len(value))) {
		t.Fatal("the rolled-back commit erased the restored epoch's encryption_secret")
	}
	if err := alice.DiscardPendingCommit(); err != nil {
		t.Fatalf("alice DiscardPendingCommit: %v", err)
	}
	exchange(t, alice, bob, aliceSig, bobSig, "after the rollback")
	commitAndProcess(t, alice, bob, aliceSig)
	exchange(t, alice, bob, aliceSig, bobSig, "in the next epoch")
}

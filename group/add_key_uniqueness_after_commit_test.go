package group

import (
	"errors"
	"testing"

	"github.com/thomas-vilte/mls-go/credentials"
	"github.com/thomas-vilte/mls-go/keypackages"
	"github.com/thomas-vilte/mls-go/treesync"
)

// newKeyPackageWithSameSignatureKey returns a new KeyPackage of user with the same credential and
// signature key and new init and encryption keys.
func newKeyPackageWithSameSignatureKey(t *testing.T, user *testUser) *keypackages.KeyPackage {
	t.Helper()
	cwk := &credentials.CredentialWithKey{
		Credential:        user.kp.LeafNode.Credential,
		SignatureKey:      &user.priv.SignatureKey.PublicKey,
		PrivateKey:        user.priv.SignatureKey,
		SignatureKeyBytes: treesync.MarshalSignatureKey(&user.priv.SignatureKey.PublicKey),
	}
	kp, _, err := keypackages.Generate(cwk, keypackages.MLS128DHKEMP256)
	if err != nil {
		t.Fatalf("keypackages.Generate: %v", err)
	}
	return kp
}

// receiveCommit delivers the staged commit of committer to receiver through ProcessReceivedCommit,
// which validates the proposal list as a received commit does. ProcessCommit with the committer's
// StagedCommit skips that validation.
func receiveCommit(receiver, committer *Group, sc *StagedCommit) error {
	return receiver.ProcessReceivedCommit(sc.AuthenticatedContent(), treesync.LeafIndex(committer.ownLeafIndex), receiver.myLeafEncryptionKey)
}

// TestCommitMayRemoveAndAddAgainTheSameClient checks that a Commit may remove a member and add the
// same client again with a new KeyPackage under the same signature key, and that a receiver accepts
// it (RFC 9420 §12.2). The keys of the removed leaf used to count as in use.
func TestCommitMayRemoveAndAddAgainTheSameClient(t *testing.T) {
	m := newUpdateProposalTestMembers(t)
	readded := newKeyPackageWithSameSignatureKey(t, m.bob)

	// Control: without the Remove, the Add repeats the signature key of a member.
	pf := NewProposalFilter(m.aliceGroup.groupContext, m.aliceGroup.ownLeafIndex, m.aliceGroup.members, m.aliceGroup.cipherSuite, m.aliceGroup.ratchetTree)
	if _, err := pf.FilterAndValidateProposals([]FilteredProposal{{Proposal: NewAddProposal(readded), Sender: 0}}, nil); !errors.Is(err, ErrInvalidProposal) {
		t.Fatalf("Add with the signature key of a member and no Remove: got %v, want ErrInvalidProposal", err)
	}

	if _, err := m.aliceGroup.RemoveMember(m.bobGroup.ownLeafIndex); err != nil {
		t.Fatalf("RemoveMember(bob): %v", err)
	}
	if _, err := m.aliceGroup.AddMember(readded); err != nil {
		t.Fatalf("AddMember(bob's new KeyPackage): %v", err)
	}
	sc, err := m.aliceGroup.Commit(m.alice.sigPriv, m.alice.sigPub, nil)
	if err != nil {
		t.Fatalf("Commit(Remove bob, Add bob): %v", err)
	}
	if err := receiveCommit(m.charlieGroup, m.aliceGroup, sc); err != nil {
		t.Fatalf("charlie receiving the Commit(Remove bob, Add bob): %v", err)
	}
}

// TestAddMayNotReuseTheSignatureKeyOfALeafWrittenByACommit checks that the committer refuses an Add
// with its own signature key after a commit with a path, which leaves its leaf with the parsed
// signature key and no encoded bytes (RFC 9420 §7.3). The check read only the encoded bytes, so the
// committer accepted the Add, while a receiver, whose leaf holds the encoded key, refuses it.
func TestAddMayNotReuseTheSignatureKeyOfALeafWrittenByACommit(t *testing.T) {
	m := newUpdateProposalTestMembers(t)
	sc, err := m.aliceGroup.Commit(m.alice.sigPriv, m.alice.sigPub, nil)
	if err != nil {
		t.Fatalf("Commit: %v", err)
	}
	for _, g := range []*Group{m.bobGroup, m.charlieGroup} {
		if err := receiveCommit(g, m.aliceGroup, sc); err != nil {
			t.Fatalf("receiving the empty Commit: %v", err)
		}
	}
	if err := m.aliceGroup.MergeCommit(sc); err != nil {
		t.Fatalf("MergeCommit: %v", err)
	}
	duplicate := newKeyPackageWithSameSignatureKey(t, m.alice)

	if leaf := m.aliceGroup.ratchetTree.GetLeaf(0).LeafData; len(leaf.SignatureKeyRaw) != 0 {
		t.Fatal("alice's own leaf keeps its encoded signature key, so the case is not exercised")
	}
	for name, g := range map[string]*Group{"committer": m.aliceGroup, "receiver": m.bobGroup} {
		pf := NewProposalFilter(g.groupContext, g.ownLeafIndex, g.members, g.cipherSuite, g.ratchetTree)
		if err := pf.checkAddKeyUniqueness([]FilteredProposal{{Proposal: NewAddProposal(duplicate), Sender: 0}}); !errors.Is(err, ErrInvalidProposal) {
			t.Errorf("%s: Add with alice's signature key: got %v, want ErrInvalidProposal", name, err)
		}
	}
}

// TestAddKeysAreComparedWithTheLeavesThatAnUpdateReplaces checks that an Add may not take the keys
// of an Update in the same list, since the updated leaf holds them after the Commit, but may take the
// encryption_key that the Update replaces. An Add of a member's signature key is still refused when
// another member is removed.
func TestAddKeysAreComparedWithTheLeavesThatAnUpdateReplaces(t *testing.T) {
	m := newUpdateProposalTestMembers(t)
	pf := NewProposalFilter(m.aliceGroup.groupContext, m.aliceGroup.ownLeafIndex, m.aliceGroup.members, m.aliceGroup.cipherSuite, m.aliceGroup.ratchetTree)
	bobLeaf := m.bobGroup.ownLeafIndex
	charlieLeaf := m.charlieGroup.ownLeafIndex

	update := newTestUser(t, "bob-update").kp.LeafNode
	sameAsUpdate := newKeyPackageWithSameSignatureKey(t, m.bob)
	sameAsUpdate.LeafNode.EncryptionKey = update.EncryptionKey
	err := pf.checkAddKeyUniqueness([]FilteredProposal{
		{Proposal: NewUpdateProposal(update), Sender: bobLeaf},
		{Proposal: NewAddProposal(sameAsUpdate), Sender: 0},
	})
	if !errors.Is(err, ErrInvalidProposal) {
		t.Errorf("Add with the encryption_key of an Update: got %v, want ErrInvalidProposal", err)
	}

	replacedKey := newTestUser(t, "dave").kp
	replacedKey.LeafNode.EncryptionKey = m.aliceGroup.ratchetTree.GetLeaf(treesync.LeafIndex(bobLeaf)).LeafData.EncryptionKey
	err = pf.checkAddKeyUniqueness([]FilteredProposal{
		{Proposal: NewUpdateProposal(update), Sender: bobLeaf},
		{Proposal: NewAddProposal(replacedKey), Sender: 0},
	})
	if err != nil {
		t.Errorf("Add with the encryption_key that bob's Update replaces: %v", err)
	}

	err = pf.checkAddKeyUniqueness([]FilteredProposal{
		{Proposal: NewRemoveProposal(charlieLeaf), Sender: 0},
		{Proposal: NewAddProposal(newKeyPackageWithSameSignatureKey(t, m.bob)), Sender: 0},
	})
	if !errors.Is(err, ErrInvalidProposal) {
		t.Errorf("Add with bob's signature key while charlie is removed: got %v, want ErrInvalidProposal", err)
	}
}

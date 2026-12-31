package group

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/thomas-vilte/mls-go/ciphersuite"
	"github.com/thomas-vilte/mls-go/credentials"
	"github.com/thomas-vilte/mls-go/framing"
	"github.com/thomas-vilte/mls-go/keypackages"
	"github.com/thomas-vilte/mls-go/treesync"
)

func tamperApplicationMessageSignature(t *testing.T, senderGroup *Group, pm *framing.PrivateMessage) *framing.PrivateMessage {
	t.Helper()

	ac, err := framing.Decrypt(pm, framing.DecryptParams{
		CipherSuite:      senderGroup.cipherSuite,
		SenderDataSecret: senderGroup.epochSecrets.SenderDataSecret,
		SecretTree:       copyOfSecretTree(t, senderGroup),
		GroupContext:     senderGroup.groupContext.Marshal(),
	})
	if err != nil {
		t.Fatalf("Decrypt(sender): %v", err)
	}

	sig := ac.Auth.Signature.AsSlice()
	if len(sig) == 0 {
		t.Fatal("signature is empty")
	}
	sig[0] ^= 0xFF

	tampered, err := framing.Encrypt(framing.EncryptParams{
		AuthContent:      ac,
		SenderLeafIndex:  uint32(senderGroup.ownLeafIndex),
		CipherSuite:      senderGroup.cipherSuite,
		PaddingSize:      senderGroup.paddingSize,
		SenderDataSecret: senderGroup.epochSecrets.SenderDataSecret,
		SecretTree:       senderGroup.secretTree,
	})
	if err != nil {
		t.Fatalf("Encrypt(tampered): %v", err)
	}

	return tampered
}

// TestSendMessage_EmptyPayload verifies that SendMessage works with an empty payload.
func TestSendMessage_EmptyPayload(t *testing.T) {
	aliceGroup, _, alicePriv, _ := setupTwoMemberGroup(t)

	// Send an empty message. MLS allows this.
	aliceSigPriv := ciphersuite.NewSignaturePrivateKey(alicePriv.SignatureKey)

	pm, err := aliceGroup.SendMessage([]byte{}, aliceSigPriv)
	if err != nil {
		t.Fatalf("SendMessage with empty payload should succeed: %v", err)
	}

	if pm == nil {
		t.Fatal("SendMessage should return non-nil PrivateMessage")
	}

	// Nota: no probamos el ReceiveMessage aquí porque requiere sincronización
	// Full secret synchronization between Alice and Bob is covered in integration_test.go.
}

// TestSendMessage_NilSignKey verifies that SendMessage fails with nil sigKey.
func TestSendMessage_NilSignKey(t *testing.T) {
	aliceGroup, _, _, _ := setupTwoMemberGroup(t)

	// Attempt to send with a nil signature key.
	_, err := aliceGroup.SendMessage([]byte("hola"), nil)
	if err == nil {
		t.Error("SendMessage should fail with nil signature key")
	}
}

func TestSendMessage_FailsWithPendingProposals(t *testing.T) {
	aliceGroup, _, alicePriv, _ := setupTwoMemberGroup(t)

	charlieCred, _, err := credentials.GenerateCredentialWithKey([]byte("Charlie-Pending"))
	if err != nil {
		t.Fatalf("GenerateCredentialWithKey(Charlie): %v", err)
	}
	charlieKP, _, err := keypackages.Generate(charlieCred, keypackages.MLS128DHKEMP256)
	if err != nil {
		t.Fatalf("Generate KeyPackage(Charlie): %v", err)
	}
	if _, err := aliceGroup.AddMember(charlieKP); err != nil {
		t.Fatalf("AddMember(Charlie): %v", err)
	}

	aliceSigPriv := ciphersuite.NewSignaturePrivateKey(alicePriv.SignatureKey)
	if _, err := aliceGroup.SendMessage([]byte("blocked"), aliceSigPriv); err == nil {
		t.Fatal("SendMessage should fail when proposals are pending")
	}
	if _, err := aliceGroup.SendApplicationMessage([]byte("blocked"), []byte("aad"), aliceSigPriv); err == nil {
		t.Fatal("SendApplicationMessage should fail when proposals are pending")
	}
}

// TestReceiveMessage_WrongSender verifies that ReceiveMessage fails with invalid sender.
func TestReceiveMessage_WrongSender(t *testing.T) {
	aliceGroup, bobGroup, alicePriv, _ := setupTwoMemberGroup(t)

	// Alice sends a message.
	aliceSigPriv := ciphersuite.NewSignaturePrivateKey(alicePriv.SignatureKey)

	pm, err := aliceGroup.SendMessage([]byte("hola bob"), aliceSigPriv)
	if err != nil {
		t.Fatalf("SendMessage failed: %v", err)
	}

	// Bob tries to receive with a non-existent sender index
	_, err = bobGroup.ReceiveMessage(pm, 9999)
	if err == nil {
		t.Error("ReceiveMessage should fail with out-of-bounds sender index")
	}
}

// TestSendMessage_WrongState verifies that SendMessage fails when the group is not operational.
func TestSendMessage_WrongState(t *testing.T) {
	// Create a group and force a non-operational state for the test.
	cred, _, err := credentials.GenerateCredentialWithKey([]byte("User"))
	if err != nil {
		t.Fatalf("GenerateCredentialWithKey: %v", err)
	}

	kp, priv, err := keypackages.Generate(cred, keypackages.MLS128DHKEMP256)
	if err != nil {
		t.Fatalf("Generate KeyPackage: %v", err)
	}

	groupID, err := NewGroupIDRandom()
	if err != nil {
		t.Fatalf("NewGroupIDRandom: %v", err)
	}

	group, err := NewGroup(groupID, ciphersuite.MLS128DHKEMP256, kp, priv)
	if err != nil {
		t.Fatalf("NewGroup: %v", err)
	}

	// Force a non-operational state for the test.
	group.state = StateInactive

	// Attempt to send a message.
	sigPriv := ciphersuite.NewSignaturePrivateKey(priv.SignatureKey)
	_, err = group.SendMessage([]byte("hola"), sigPriv)
	if err == nil {
		t.Error("SendMessage should fail when group is not operational")
	}
}

// TestReceiveMessage_NilMessage verifies that ReceiveMessage fails with a nil message.
func TestReceiveMessage_NilMessage(t *testing.T) {
	_, bobGroup, _, _ := setupTwoMemberGroup(t)

	// Attempt to receive a nil message.
	_, err := bobGroup.ReceiveMessage(nil, 0)
	if err == nil {
		t.Error("ReceiveMessage should fail with nil message")
	}
}

// TestSendMessage_NoSecretTree verifies that SendMessage fails sin SecretTree
func TestSendMessage_NoSecretTree(t *testing.T) {
	aliceGroup, _, alicePriv, _ := setupTwoMemberGroup(t)

	// Corrupt the group by removing the SecretTree for the test.
	originalTree := aliceGroup.secretTree
	aliceGroup.secretTree = nil

	aliceSigPriv := ciphersuite.NewSignaturePrivateKey(alicePriv.SignatureKey)
	_, err := aliceGroup.SendMessage([]byte("hola"), aliceSigPriv)
	if err == nil {
		t.Error("SendMessage should fail without SecretTree")
	}

	// Restaurar
	aliceGroup.secretTree = originalTree
}

// TestReceiveMessage_NoSecretTree verifies that ReceiveMessage fails sin SecretTree
func TestReceiveMessage_NoSecretTree(t *testing.T) {
	_, bobGroup, _, _ := setupTwoMemberGroup(t)

	// Corrupt the group by removing the SecretTree for the test.
	originalTree := bobGroup.secretTree
	bobGroup.secretTree = nil

	pm := &framing.PrivateMessage{}
	_, err := bobGroup.ReceiveMessage(pm, 0)
	if err == nil {
		t.Error("ReceiveMessage should fail without SecretTree")
	}

	// Restaurar
	bobGroup.secretTree = originalTree
}

func TestReceiveApplicationMessage_VerifiesSignature(t *testing.T) {
	aliceGroup, bobGroup, alice, _ := makeTwoMemberGroups(t)

	msg := []byte("hello bob")
	aad := []byte("aad")
	pm, err := aliceGroup.SendApplicationMessage(msg, aad, alice.sigPriv)
	if err != nil {
		t.Fatalf("SendApplicationMessage: %v", err)
	}

	got, gotAAD, senderLeafIdx, err := bobGroup.ReceiveApplicationMessage(pm)
	if err != nil {
		t.Fatalf("ReceiveApplicationMessage(valid): %v", err)
	}
	if !bytes.Equal(got, msg) {
		t.Fatalf("plaintext = %q, want %q", got, msg)
	}
	if !bytes.Equal(gotAAD, aad) {
		t.Fatalf("authenticated data = %x, want %x", gotAAD, aad)
	}
	if senderLeafIdx != treesync.LeafIndex(aliceGroup.ownLeafIndex) {
		t.Fatalf("sender leaf index = %d, want %d", senderLeafIdx, aliceGroup.ownLeafIndex)
	}

	tampered := tamperApplicationMessageSignature(t, aliceGroup, pm)
	if _, _, _, err := bobGroup.ReceiveApplicationMessage(tampered); err == nil {
		t.Fatal("ReceiveApplicationMessage should fail with tampered signature")
	}
}

func TestReceiveApplicationMessage_OldEpochUsesHistoricalContext(t *testing.T) {
	aliceGroup, bobGroup, alice, _ := makeTwoMemberGroups(t)

	msg := []byte("message from previous epoch")
	aad := []byte("epoch1")
	pm, err := aliceGroup.SendApplicationMessage(msg, aad, alice.sigPriv)
	if err != nil {
		t.Fatalf("SendApplicationMessage: %v", err)
	}

	charlieCred, _, err := credentials.GenerateCredentialWithKey([]byte("Charlie-OldEpoch"))
	if err != nil {
		t.Fatalf("GenerateCredentialWithKey(Charlie): %v", err)
	}
	charlieKP, _, err := keypackages.Generate(charlieCred, keypackages.MLS128DHKEMP256)
	if err != nil {
		t.Fatalf("Generate KeyPackage(Charlie): %v", err)
	}

	if _, err := aliceGroup.AddMember(charlieKP); err != nil {
		t.Fatalf("AddMember(Charlie): %v", err)
	}
	stagedCommit, err := aliceGroup.Commit(alice.sigPriv, alice.sigPub, nil)
	if err != nil {
		t.Fatalf("Commit: %v", err)
	}
	if err := bobGroup.ProcessCommit(stagedCommit); err != nil {
		t.Fatalf("ProcessCommit(bob): %v", err)
	}
	if err := aliceGroup.MergeCommit(stagedCommit); err != nil {
		t.Fatalf("MergeCommit(alice): %v", err)
	}

	history, ok := bobGroup.epochHistory[1]
	if !ok {
		t.Fatal("epoch 1 not cached in EpochHistory")
	}
	if history.GroupContext == nil {
		t.Fatal("historical GroupContext is nil")
	}

	got, gotAAD, senderLeafIdx, err := bobGroup.ReceiveApplicationMessage(pm)
	if err != nil {
		t.Fatalf("ReceiveApplicationMessage(old epoch): %v", err)
	}
	if !bytes.Equal(got, msg) {
		t.Fatalf("plaintext = %q, want %q", got, msg)
	}
	if !bytes.Equal(gotAAD, aad) {
		t.Fatalf("authenticated data = %x, want %x", gotAAD, aad)
	}
	if senderLeafIdx != treesync.LeafIndex(aliceGroup.ownLeafIndex) {
		t.Fatalf("sender leaf index = %d, want %d", senderLeafIdx, aliceGroup.ownLeafIndex)
	}
}

// TestLateMessageUsesTheStateOfItsEpoch checks that a message of a past epoch is still accepted, and that its sender
// is the member of that epoch, when the commit that ended the epoch removed the sender, gave its leaf to another
// member, or changed something that the signature covers. The history had the tree and the GroupContext with that
// commit applied.
func TestLateMessageUsesTheStateOfItsEpoch(t *testing.T) {
	const text = "late"
	const bobLeaf, charlieLeaf = LeafNodeIndex(1), LeafNodeIndex(2)
	remove := func(leaf LeafNodeIndex) func(*testing.T, *updateProposalTestMembers) {
		return func(t *testing.T, m *updateProposalTestMembers) {
			t.Helper()
			if _, err := m.aliceGroup.RemoveMember(leaf); err != nil {
				t.Fatalf("RemoveMember: %v", err)
			}
		}
	}
	deliverUpdate := func(t *testing.T, m *updateProposalTestMembers, leaf *treesync.LeafNodeData, priv *keypackages.KeyPackagePrivateKeys) {
		t.Helper()
		update, err := m.bobGroup.UpdateMember(leaf, priv)
		if err != nil {
			t.Fatalf("UpdateMember(bob): %v", err)
		}
		pm := signedProposalMessage(t, m.bobGroup, update, m.bob.sigPriv)
		for _, g := range []*Group{m.aliceGroup, m.charlieGroup} {
			if err := g.ProcessPublicMessage(pm); err != nil {
				t.Fatalf("ProcessPublicMessage: %v", err)
			}
		}
	}
	tests := []struct {
		name   string
		sender LeafNodeIndex
		stage  func(t *testing.T, m *updateProposalTestMembers) // proposes on alice's group
	}{
		{"the commit removes the sender", bobLeaf, remove(bobLeaf)},
		// The tree gets smaller, so the leaf of the sender is outside the new one.
		{"the commit removes the last leaf", charlieLeaf, remove(charlieLeaf)},
		{"the commit gives the leaf to another member", bobLeaf, func(t *testing.T, m *updateProposalTestMembers) {
			remove(bobLeaf)(t, m)
			if _, err := m.aliceGroup.AddMember(newTestUser(t, "dave").kp); err != nil {
				t.Fatalf("AddMember(dave): %v", err)
			}
		}},
		{"the commit changes the group extensions", bobLeaf, func(_ *testing.T, m *updateProposalTestMembers) {
			ext := []Extension{{Type: 0xF001, Data: []byte("x")}}
			m.aliceGroup.proposals.AddProposal(NewGroupContextExtensionsProposal(ext), m.aliceGroup.ownLeafIndex)
		}},
		{"the commit changes the signature key of the sender", bobLeaf, func(t *testing.T, m *updateProposalTestMembers) {
			leaf, priv := newLeafForUpdate(t, m.bobGroup, newTestUser(t, "bob").priv)
			deliverUpdate(t, m, leaf, priv)
		}},
		{"the commit changes the credential of the sender", bobLeaf, func(t *testing.T, m *updateProposalTestMembers) {
			leaf, priv := newLeafForUpdate(t, m.bobGroup, m.bob.priv)
			leaf.Credential = credentials.NewBasicCredential([]byte("bob2"))
			deliverUpdate(t, m, leaf, priv)
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := newUpdateProposalTestMembers(t)
			senderGroup, sender, identity := m.bobGroup, m.bob, "bob"
			receiverGroup := m.charlieGroup
			if tt.sender == charlieLeaf {
				senderGroup, sender, identity = m.charlieGroup, m.charlie, "charlie"
				receiverGroup = m.bobGroup
			}
			epoch := m.aliceGroup.Epoch()
			info, err := m.aliceGroup.GetGroupInfo(m.alice.sigPriv)
			if err != nil {
				t.Fatalf("GetGroupInfo: %v", err)
			}
			treeHash := info.GroupContext.TreeHash
			late, err := senderGroup.SendMessage([]byte(text), sender.sigPriv)
			if err != nil {
				t.Fatalf("SendMessage: %v", err)
			}
			forged := tamperApplicationMessageSignature(t, senderGroup, late)

			tt.stage(t, m)
			sc, err := m.aliceGroup.Commit(m.alice.sigPriv, m.alice.sigPub, nil)
			if err != nil {
				t.Fatalf("Commit: %v", err)
			}
			if err := receiverGroup.ProcessReceivedCommit(sc.AuthenticatedContent(), 0, receiverGroup.MyLeafEncryptionKey()); err != nil {
				t.Fatalf("ProcessReceivedCommit: %v", err)
			}
			if err := m.aliceGroup.MergeCommit(sc); err != nil {
				t.Fatalf("MergeCommit: %v", err)
			}
			assertSameEpochSecrets(t, m.aliceGroup, receiverGroup)
			// The history does not share the context that the application got before the commit.
			clear(treeHash)

			for name, g := range map[string]*Group{"committer": m.aliceGroup, "receiver": receiverGroup} {
				if _, _, _, err := g.ReceiveApplicationMessage(forged); err == nil {
					t.Errorf("%s accepted a late message with an invalid signature", name)
				}
				got, _, leaf, err := g.ReceiveApplicationMessage(late)
				if err != nil || string(got) != text || LeafNodeIndex(leaf) != tt.sender {
					t.Errorf("%s: ReceiveApplicationMessage = %q from leaf %d, %v, want %q from leaf %d", name, got, leaf, err, text, tt.sender)
				}
				if _, _, _, err := g.ReceiveApplicationMessage(late); err == nil {
					t.Errorf("%s accepted the late message twice", name)
				}
				cred, ok := g.CredentialAtEpoch(epoch, tt.sender)
				if !ok || string(cred.Identity) != identity {
					t.Errorf("%s: CredentialAtEpoch = %v, %v, want %s", name, cred, ok, identity)
				}
			}
		})
	}
}

// TestCredentialAtEpoch checks the epochs and leaves that CredentialAtEpoch does not know, and that the caller gets
// a copy.
func TestCredentialAtEpoch(t *testing.T) {
	g, privKeys := newSingleMemberGroup(t, "alice")
	const past, own = Epoch(0), LeafNodeIndex(0)
	advanceEpoch(t, g, privKeys)

	for _, epoch := range []Epoch{past, g.Epoch()} {
		cred, ok := g.CredentialAtEpoch(epoch, own)
		if !ok || string(cred.Identity) != "alice" {
			t.Fatalf("epoch %d: CredentialAtEpoch = %v, %v, want alice", epoch, cred, ok)
		}
		cred.Identity[0] = 'X'
		if cred, _ = g.CredentialAtEpoch(epoch, own); string(cred.Identity) != "alice" {
			t.Errorf("epoch %d: the caller changed the credential of the group to %q", epoch, cred.Identity)
		}
		if _, ok := g.CredentialAtEpoch(epoch, own+1); ok {
			t.Errorf("epoch %d: CredentialAtEpoch found a member in a leaf outside the tree", epoch)
		}
	}
	if _, ok := g.CredentialAtEpoch(g.Epoch()+1, own); ok {
		t.Error("CredentialAtEpoch found a member in a future epoch")
	}
	for range maxCachedEpochs {
		advanceEpoch(t, g, privKeys)
	}
	if _, ok := g.CredentialAtEpoch(past, own); ok {
		t.Error("CredentialAtEpoch found a member in an epoch that left the history")
	}
}

func TestVerifyPublicMessage_NewMemberCommit_VerifiesSignature(t *testing.T) {
	aliceGroup, _, alice, _ := makeTwoMemberGroups(t)
	charlie := newTestUser(t, "charlie-new-member-commit")

	groupInfo, err := aliceGroup.GetGroupInfo(alice.sigPriv)
	if err != nil {
		t.Fatalf("GetGroupInfo: %v", err)
	}

	_, stagedCommit, err := ExternalCommit(
		groupInfo,
		aliceGroup.cipherSuite,
		charlie.sigPriv,
		charlie.sigPub,
		nil,
		charlie.kp.LeafNode.Credential,
	)
	if err != nil {
		t.Fatalf("ExternalCommit: %v", err)
	}

	pm := &framing.PublicMessage{
		Content: stagedCommit.authenticatedContent.Content,
		Auth:    stagedCommit.authenticatedContent.Auth,
	}
	if err := aliceGroup.VerifyPublicMessage(pm); err != nil {
		t.Fatalf("VerifyPublicMessage(valid): %v", err)
	}

	sig := pm.Auth.Signature.AsSlice()
	if len(sig) == 0 {
		t.Fatal("signature is empty")
	}
	sig[0] ^= 0xFF
	if err := aliceGroup.VerifyPublicMessage(pm); err == nil {
		t.Fatal("VerifyPublicMessage should fail with tampered new member commit signature")
	}
}

// TestVerifyPublicMessage_NewMemberProposal_VerifiesSignature covers RFC 9420
// §6.1's new_member_proposal case: the signature key in the LeafNode of the
// KeyPackage embedded in the external Add proposal.
func TestVerifyPublicMessage_NewMemberProposal_VerifiesSignature(t *testing.T) {
	aliceGroup, _, _, _ := makeTwoMemberGroups(t)
	charlie := newTestUser(t, "charlie-new-member-proposal")

	addProposal := NewAddProposal(charlie.kp)
	content := framing.FramedContent{
		GroupID: aliceGroup.groupID.AsSlice(),
		Epoch:   aliceGroup.epoch.AsUint64(),
		Sender:  framing.Sender{Type: framing.SenderTypeNewMemberProposal},
		Body:    framing.ProposalBody{Data: ProposalMarshal(addProposal)},
	}
	ac := &framing.AuthenticatedContent{
		WireFormat:   framing.WireFormatPublicMessage,
		Content:      content,
		GroupContext: aliceGroup.groupContext.Marshal(),
	}
	sig, err := ciphersuite.SignWithLabel(charlie.sigPriv, "FramedContentTBS", ac.MarshalTBS())
	if err != nil {
		t.Fatalf("SignWithLabel: %v", err)
	}
	pm := &framing.PublicMessage{
		Content: content,
		Auth:    framing.FramedContentAuthData{Signature: sig},
	}

	if err := aliceGroup.VerifyPublicMessage(pm); err != nil {
		t.Fatalf("VerifyPublicMessage(valid new_member_proposal): %v", err)
	}

	sigBytes := pm.Auth.Signature.AsSlice()
	if len(sigBytes) == 0 {
		t.Fatal("signature is empty")
	}
	sigBytes[0] ^= 0xFF
	if err := aliceGroup.VerifyPublicMessage(pm); err == nil {
		t.Fatal("VerifyPublicMessage should fail with tampered new_member_proposal signature")
	}
}

// TestVerifyPublicMessage_NewMemberProposal_RejectsWrongProposalType verifies
// that a new_member_proposal MUST carry an Add proposal (RFC 9420 §6.1):
// any other proposal type is rejected before signature verification even runs.
func TestVerifyPublicMessage_NewMemberProposal_RejectsWrongProposalType(t *testing.T) {
	aliceGroup, _, _, bob := makeTwoMemberGroups(t)

	removeProposal := &Proposal{
		Type:   ProposalTypeRemove,
		Remove: &RemoveProposal{Removed: LeafNodeIndex(1)},
	}
	content := framing.FramedContent{
		GroupID: aliceGroup.groupID.AsSlice(),
		Epoch:   aliceGroup.epoch.AsUint64(),
		Sender:  framing.Sender{Type: framing.SenderTypeNewMemberProposal},
		Body:    framing.ProposalBody{Data: ProposalMarshal(removeProposal)},
	}
	ac := &framing.AuthenticatedContent{
		WireFormat:   framing.WireFormatPublicMessage,
		Content:      content,
		GroupContext: aliceGroup.groupContext.Marshal(),
	}
	sig, err := ciphersuite.SignWithLabel(bob.sigPriv, "FramedContentTBS", ac.MarshalTBS())
	if err != nil {
		t.Fatalf("SignWithLabel: %v", err)
	}
	pm := &framing.PublicMessage{
		Content: content,
		Auth:    framing.FramedContentAuthData{Signature: sig},
	}

	if err := aliceGroup.VerifyPublicMessage(pm); err == nil {
		t.Fatal("VerifyPublicMessage should reject a new_member_proposal that isn't an Add")
	}
}

// TestReceiveMessage_RejectsBlankSenderLeaf verifies RFC 9420 §6.1's signature
// verification MUST: a PrivateMessage claiming to be from a blank (removed)
// leaf must be rejected before any signature check is attempted — not
// silently accepted with signature verification skipped.
func TestReceiveMessage_RejectsBlankSenderLeaf(t *testing.T) {
	aliceGroup, _, alice, _ := makeTwoMemberGroups(t)
	bobLeafIdx := LeafNodeIndex(1)

	// Add a third member so removing bob leaves an in-bounds blank leaf
	// instead of one truncated away by TruncateTrailingBlanks (RFC §12.1.3).
	charlie := newTestUser(t, "charlie-blank-leaf")
	if _, err := aliceGroup.AddMember(charlie.kp); err != nil {
		t.Fatalf("AddMember(charlie): %v", err)
	}
	sc0, err := aliceGroup.Commit(alice.sigPriv, alice.sigPub, nil)
	if err != nil {
		t.Fatalf("Commit(add charlie): %v", err)
	}
	if err := aliceGroup.MergeCommit(sc0); err != nil {
		t.Fatalf("MergeCommit(add charlie): %v", err)
	}

	if _, err := aliceGroup.RemoveMember(bobLeafIdx); err != nil {
		t.Fatalf("RemoveMember: %v", err)
	}
	sc, err := aliceGroup.Commit(alice.sigPriv, alice.sigPub, nil)
	if err != nil {
		t.Fatalf("Commit(remove bob): %v", err)
	}
	if err := aliceGroup.MergeCommit(sc); err != nil {
		t.Fatalf("MergeCommit: %v", err)
	}

	if uint32(bobLeafIdx) >= aliceGroup.ratchetTree.NumLeaves {
		t.Fatalf("bob's leaf index %d should still be in tree bounds (NumLeaves=%d)", bobLeafIdx, aliceGroup.ratchetTree.NumLeaves)
	}
	leaf := aliceGroup.ratchetTree.GetLeaf(treesync.LeafIndex(bobLeafIdx))
	if leaf != nil && leaf.State == treesync.NodeStatePresent {
		t.Fatal("bob's leaf should be blank after removal")
	}

	// Any PrivateMessage will do: the blank-leaf check must reject before
	// decryption/signature verification is even attempted.
	aliceSigPriv := ciphersuite.NewSignaturePrivateKey(alice.priv.SignatureKey)
	pm, err := aliceGroup.SendMessage([]byte("hello"), aliceSigPriv)
	if err != nil {
		t.Fatalf("SendMessage: %v", err)
	}

	_, err = aliceGroup.ReceiveMessage(pm, bobLeafIdx)
	if err == nil {
		t.Fatal("ReceiveMessage should reject a sender claiming to be a blank leaf")
	}
	if !errors.Is(err, ErrSenderNotActive) {
		t.Fatalf("error = %v, want ErrSenderNotActive", err)
	}
}

func TestSendMessage_UsesConfiguredPadding(t *testing.T) {
	aliceNoPad, _, alicePrivNoPad, _ := setupTwoMemberGroup(t)
	alicePad, _, alicePrivPad, _ := setupTwoMemberGroup(t)
	alicePad.SetPaddingSize(32)

	msg := []byte("short")
	pmNoPad, err := aliceNoPad.SendMessage(msg, ciphersuite.NewSignaturePrivateKey(alicePrivNoPad.SignatureKey))
	if err != nil {
		t.Fatalf("SendMessage(no padding): %v", err)
	}
	pmPad, err := alicePad.SendMessage(msg, ciphersuite.NewSignaturePrivateKey(alicePrivPad.SignatureKey))
	if err != nil {
		t.Fatalf("SendMessage(with padding): %v", err)
	}

	if len(pmPad.Ciphertext) <= len(pmNoPad.Ciphertext) {
		t.Fatalf("padded ciphertext len = %d, want > %d", len(pmPad.Ciphertext), len(pmNoPad.Ciphertext))
	}
}

func TestSendApplicationMessage_UsesConfiguredPadding(t *testing.T) {
	aliceNoPad, _, alicePrivNoPad, _ := setupTwoMemberGroup(t)
	alicePad, _, alicePrivPad, _ := setupTwoMemberGroup(t)
	alicePad.SetPaddingSize(32)

	msg := []byte("short")
	aad := []byte("aad")
	pmNoPad, err := aliceNoPad.SendApplicationMessage(msg, aad, ciphersuite.NewSignaturePrivateKey(alicePrivNoPad.SignatureKey))
	if err != nil {
		t.Fatalf("SendApplicationMessage(no padding): %v", err)
	}
	pmPad, err := alicePad.SendApplicationMessage(msg, aad, ciphersuite.NewSignaturePrivateKey(alicePrivPad.SignatureKey))
	if err != nil {
		t.Fatalf("SendApplicationMessage(with padding): %v", err)
	}

	if len(pmPad.Ciphertext) <= len(pmNoPad.Ciphertext) {
		t.Fatalf("padded ciphertext len = %d, want > %d", len(pmPad.Ciphertext), len(pmNoPad.Ciphertext))
	}
}

// TestMemberRefusesItsOwnMessage checks that the copy of its own message that a delivery service sends back is
// refused with framing.ErrOwnMessage by every receive path, in the current epoch and in an earlier one, while the
// other member opens it and the sender keeps sending.
func TestMemberRefusesItsOwnMessage(t *testing.T) {
	aliceGroup, bobGroup, alice, _ := makeTwoMemberGroups(t)
	for _, text := range []string{"first", "second"} {
		pm, err := aliceGroup.SendMessage([]byte(text), alice.sigPriv)
		if err != nil {
			t.Fatalf("alice SendMessage(%q): %v", text, err)
		}
		if _, err := aliceGroup.ReceiveMessage(pm, aliceGroup.ownLeafIndex); !errors.Is(err, framing.ErrOwnMessage) {
			t.Fatalf("alice ReceiveMessage(own %q): err = %v, want framing.ErrOwnMessage", text, err)
		}
		if _, _, _, err := aliceGroup.ReceiveApplicationMessage(pm); !errors.Is(err, framing.ErrOwnMessage) {
			t.Fatalf("alice ReceiveApplicationMessage(own %q): err = %v, want framing.ErrOwnMessage", text, err)
		}
		got, err := bobGroup.ReceiveMessage(pm, aliceGroup.ownLeafIndex)
		if err != nil || string(got) != text {
			t.Fatalf("bob ReceiveMessage = %q, %v; want %q", got, err, text)
		}
	}

	// A message of an epoch the sender has left is refused from the epoch history as well.
	old, err := aliceGroup.SendMessage([]byte("before the commit"), alice.sigPriv)
	if err != nil {
		t.Fatalf("alice SendMessage: %v", err)
	}
	staged, err := aliceGroup.Commit(alice.sigPriv, alice.sigPriv.PublicKey(), nil)
	if err != nil {
		t.Fatalf("Commit: %v", err)
	}
	if err := aliceGroup.MergeCommit(staged); err != nil {
		t.Fatalf("MergeCommit: %v", err)
	}
	if _, _, _, err := aliceGroup.ReceiveApplicationMessage(old); !errors.Is(err, framing.ErrOwnMessage) {
		t.Fatalf("alice ReceiveApplicationMessage(own message of the previous epoch): err = %v, want framing.ErrOwnMessage", err)
	}
}

func readV160Fixture(t *testing.T, parts ...string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(append([]string{"testdata", "v160"}, parts...)...))
	if err != nil {
		t.Fatalf("reading fixture: %v", err)
	}
	return b
}

// TestV160SenderStateIsSettledOnLoad checks a sender state saved by v1.6.0, which kept the secrets of the last
// message it sent. Once loaded, those secrets are gone and the sender keeps sending; the receiver's v1.6.0 state
// opens both the message that was in flight and the ones sent after the upgrade.
func TestV160SenderStateIsSettledOnLoad(t *testing.T) {
	aliceGroup, err := UnmarshalGroupState(readV160Fixture(t, "cont", "alice.json"))
	if err != nil {
		t.Fatalf("UnmarshalGroupState(alice): %v", err)
	}
	bobGroup, err := UnmarshalGroupState(readV160Fixture(t, "cont", "bob.json"))
	if err != nil {
		t.Fatalf("UnmarshalGroupState(bob): %v", err)
	}
	own := uint32(aliceGroup.ownLeafIndex)
	leaf, err := aliceGroup.secretTree.LeafForIndex(own)
	if err != nil {
		t.Fatalf("LeafForIndex: %v", err)
	}
	if seq := aliceGroup.secretTree.SequenceNumber(own); uint64(leaf.CurrentGeneration()) != seq {
		t.Fatalf("own leaf ratchet at %d with sequence number %d: the last sent generation was not deleted", leaf.CurrentGeneration(), seq)
	}

	msg, err := framing.UnmarshalMLSMessage(readV160Fixture(t, "cont", "inflight"))
	if err != nil {
		t.Fatalf("UnmarshalMLSMessage: %v", err)
	}
	inflight, ok := msg.AsPrivate()
	if !ok {
		t.Fatal("the in-flight fixture is not a PrivateMessage")
	}
	if _, err := framing.Decrypt(inflight, framing.DecryptParams{
		CipherSuite:      aliceGroup.cipherSuite,
		SenderDataSecret: aliceGroup.epochSecrets.SenderDataSecret,
		SecretTree:       aliceGroup.secretTree,
		GroupContext:     aliceGroup.groupContext.Marshal(),
	}); err == nil {
		t.Fatal("the loaded sender state still opens the message it sent before the upgrade")
	}
	if _, _, _, err := bobGroup.ReceiveApplicationMessage(inflight); err != nil {
		t.Fatalf("bob ReceiveApplicationMessage(in-flight message): %v", err)
	}

	key, err := x509.ParseECPrivateKey(readV160Fixture(t, "cont", "alice.sig"))
	if err != nil {
		t.Fatalf("ParseECPrivateKey: %v", err)
	}
	pm, err := aliceGroup.SendMessage([]byte("after the upgrade"), ciphersuite.NewSignaturePrivateKey(key))
	if err != nil {
		t.Fatalf("alice SendMessage after the upgrade: %v", err)
	}
	if got, _, _, err := bobGroup.ReceiveApplicationMessage(pm); err != nil || string(got) != "after the upgrade" {
		t.Fatalf("bob ReceiveApplicationMessage = %q, %v", got, err)
	}
}

// TestUnmarshalGroupStateRefusesASentSequenceBeyondTheForwardLimit checks that a saved state whose own sequence
// number is further ahead of the ratchet than the forward limit is refused, instead of moving the ratchet that far.
func TestUnmarshalGroupStateRefusesASentSequenceBeyondTheForwardLimit(t *testing.T) {
	aliceGroup, _, alice, _ := makeTwoMemberGroups(t)
	if _, err := aliceGroup.SendMessage([]byte("hello"), alice.sigPriv); err != nil {
		t.Fatalf("SendMessage: %v", err)
	}
	data, err := aliceGroup.MarshalState()
	if err != nil {
		t.Fatalf("MarshalState: %v", err)
	}
	if _, err := UnmarshalGroupState(data); err != nil {
		t.Fatalf("restoring the original state: %v", err)
	}
	var state StateData
	if err := json.Unmarshal(data, &state); err != nil {
		t.Fatalf("decoding the saved group: %v", err)
	}
	own := state.OwnLeafIndex
	leaf, ok := state.SecretTree.LeafStates[own]
	if !ok {
		t.Fatalf("the saved secret tree has no state for the own leaf %d", own)
	}
	leaf.SequenceNumber = leaf.Generation + uint64(aliceGroup.secretTree.MaxForwardDistance()) + 1
	state.SecretTree.LeafStates[own] = leaf
	tampered, err := json.Marshal(&state)
	if err != nil {
		t.Fatalf("encoding the group state: %v", err)
	}
	if _, err := UnmarshalGroupState(tampered); err == nil {
		t.Fatal("a saved sequence number beyond the forward limit was accepted")
	}
}

// TestPaddedProposalAndCommitPrivateMessagesAreOpened checks that a proposal and a commit sent as PrivateMessage
// with zero padding after their auth fields are parsed and decrypted, and give back the body and the
// confirmation_tag. RFC 9420 §6.3.1 lets the sender choose the padding. The body decoder used to require that
// the auth fields end the plaintext, so a padded handshake message failed with "unable to locate raw handshake
// body".
func TestPaddedProposalAndCommitPrivateMessagesAreOpened(t *testing.T) {
	for _, pad := range []int{0, 16, 64, 255} {
		aliceGroup, bobGroup, alice, _ := makeTwoMemberGroups(t)
		alicePub := ciphersuite.NewMLSSignaturePublicKey(
			bobGroup.ratchetTree.GetLeaf(0).LeafData.SigKeyBytes(), bobGroup.cipherSuite.SignatureScheme())
		open := func(pm *framing.PrivateMessage) (*framing.AuthenticatedContent, error) {
			parsed, err := framing.UnmarshalPrivateMessage(pm.Marshal())
			if err != nil {
				t.Fatalf("pad=%d: UnmarshalPrivateMessage: %v", pad, err)
			}
			return framing.Decrypt(parsed, framing.DecryptParams{
				CipherSuite:      bobGroup.cipherSuite,
				SenderDataSecret: bobGroup.epochSecrets.SenderDataSecret,
				SecretTree:       bobGroup.secretTree,
				SigPubKey:        alicePub,
				GroupContext:     bobGroup.groupContext.Marshal(),
			})
		}

		// One sender tree for both messages, so the commit takes the next handshake generation.
		sendTree := copyOfSecretTree(t, aliceGroup)
		proposal := ProposalMarshal(NewRemoveProposal(1))
		pm, err := framing.Encrypt(framing.EncryptParams{
			Content: framing.FramedContent{
				GroupID:           aliceGroup.groupID.AsSlice(),
				Epoch:             aliceGroup.epoch.AsUint64(),
				Sender:            framing.Sender{Type: framing.SenderTypeMember, LeafIndex: uint32(aliceGroup.ownLeafIndex)},
				AuthenticatedData: []byte{},
				Body:              framing.ProposalBody{Data: proposal},
			},
			SenderLeafIndex:  uint32(aliceGroup.ownLeafIndex),
			CipherSuite:      aliceGroup.cipherSuite,
			PaddingSize:      pad,
			SenderDataSecret: aliceGroup.epochSecrets.SenderDataSecret,
			SecretTree:       sendTree,
			SigKey:           alice.sigPriv,
			GroupContext:     aliceGroup.groupContext.Marshal(),
		})
		if err != nil {
			t.Fatalf("pad=%d: Encrypt(proposal): %v", pad, err)
		}
		ac, err := open(pm)
		if err != nil {
			t.Fatalf("pad=%d: padded proposal refused: %v", pad, err)
		}
		if body, ok := ac.Content.Body.(framing.ProposalBody); !ok || !bytes.Equal(body.Data, proposal) {
			t.Fatalf("pad=%d: proposal body not recovered", pad)
		}

		staged, err := aliceGroup.CommitWithFormat(alice.sigPriv, alice.sigPriv.PublicKey(), nil, framing.WireFormatPrivateMessage)
		if err != nil {
			t.Fatalf("pad=%d: CommitWithFormat: %v", pad, err)
		}
		sent := staged.AuthenticatedContent()
		pm, err = framing.Encrypt(framing.EncryptParams{
			AuthContent:      sent,
			SenderLeafIndex:  uint32(aliceGroup.ownLeafIndex),
			CipherSuite:      aliceGroup.cipherSuite,
			PaddingSize:      pad,
			SenderDataSecret: aliceGroup.epochSecrets.SenderDataSecret,
			SecretTree:       sendTree,
		})
		if err != nil {
			t.Fatalf("pad=%d: Encrypt(commit): %v", pad, err)
		}
		ac, err = open(pm)
		if err != nil {
			t.Fatalf("pad=%d: padded commit refused: %v", pad, err)
		}
		if !bytes.Equal(ac.Auth.ConfirmationTag, sent.Auth.ConfirmationTag) {
			t.Fatalf("pad=%d: confirmation_tag not recovered", pad)
		}
		if body, ok := ac.Content.Body.(framing.CommitBody); !ok || !bytes.Equal(body.Data, sent.Content.Body.(framing.CommitBody).Data) {
			t.Fatalf("pad=%d: commit body not recovered", pad)
		}
	}
}

// TestPublicProposalChecksGroupAndEpoch checks that ProcessPublicMessage, VerifyPublicMessage and
// processProposalContent refuse a proposal for another epoch with ErrEpochMismatch and one for another group with
// ErrGroupIDMismatch (RFC 9420 §6, §12.1). The signature of an external sender does not cover the GroupContext,
// so without this comparison an old proposal could be replayed in a later epoch, or in another group that lists
// the same external sender.
func TestPublicProposalChecksGroupAndEpoch(t *testing.T) {
	g, _ := newSingleMemberGroup(t, "alice")
	epoch := g.Epoch().AsUint64()

	for _, path := range []struct {
		name   string
		sender framing.SenderType
		check  func(*framing.PublicMessage) error
	}{
		{"process public", framing.SenderTypeExternal, g.ProcessPublicMessage},
		{"verify public", framing.SenderTypeMember, g.VerifyPublicMessage},
		{"process proposal content", framing.SenderTypeMember, func(pm *framing.PublicMessage) error {
			return g.processProposalContent(context.Background(), &framing.AuthenticatedContent{Content: pm.Content}, 0)
		}},
	} {
		t.Run(path.name, func(t *testing.T) {
			// Only the routing fields matter here. The proposal need not reach body or signature validation.
			pm := &framing.PublicMessage{
				Content: framing.FramedContent{
					GroupID: g.ID().AsSlice(),
					Epoch:   epoch + 1,
					Sender:  framing.Sender{Type: path.sender},
					Body:    framing.ProposalBody{},
				},
				Auth: framing.FramedContentAuthData{Signature: ciphersuite.NewSignature([]byte{0})},
			}
			var epochMismatch *ErrEpochMismatch
			if err := path.check(pm); !errors.As(err, &epochMismatch) {
				t.Fatalf("proposal for another epoch: got %v, want ErrEpochMismatch", err)
			}
			if epochMismatch.Got != epoch+1 || epochMismatch.Want != epoch {
				t.Fatalf("epoch mismatch = %+v, want got %d and want %d", epochMismatch, epoch+1, epoch)
			}
			pm.Content.Epoch = epoch
			pm.Content.GroupID = []byte("another group")
			var groupMismatch *ErrGroupIDMismatch
			if err := path.check(pm); !errors.As(err, &groupMismatch) {
				t.Fatalf("proposal for another group: got %v, want ErrGroupIDMismatch", err)
			}
		})
	}
}

// TestReceiveMessageRejectsUnexpectedSenderLeafWithoutConsumingGeneration checks that ReceiveMessage refuses with
// ErrSenderLeafMismatch a PrivateMessage whose encrypted SenderData names a leaf other than the sender the caller
// gave, and that the refused message does not consume the generation: the same message is then accepted with the
// right sender (RFC 9420 §6.1, §6.3.2).
func TestReceiveMessageRejectsUnexpectedSenderLeafWithoutConsumingGeneration(t *testing.T) {
	alice, bob, alicePriv, _ := setupTwoMemberGroup(t)
	payload := []byte("message from Alice")
	message, err := alice.SendMessage(payload, ciphersuite.NewSignaturePrivateKey(alicePriv.SignatureKey))
	if err != nil {
		t.Fatalf("SendMessage: %v", err)
	}

	if _, err := bob.ReceiveMessage(message, bob.ownLeafIndex); !errors.Is(err, ErrSenderLeafMismatch) {
		t.Fatalf("ReceiveMessage with the wrong expected leaf: got %v, want ErrSenderLeafMismatch", err)
	}

	got, err := bob.ReceiveMessage(message, alice.ownLeafIndex)
	if err != nil {
		t.Fatalf("ReceiveMessage with the correct expected leaf: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatal("received payload differs from the original")
	}
}

// TestReceiveMessageChecksTheSignatureAgainstTheStoredSenderKey checks that ReceiveMessage still refuses with
// ErrVerificationFailed a message whose signature does not verify with the key stored for the sender, and accepts
// it again once the key is right, so the failed verification does not consume the generation.
func TestReceiveMessageChecksTheSignatureAgainstTheStoredSenderKey(t *testing.T) {
	alice, bob, alicePriv, _ := setupTwoMemberGroup(t)
	payload := []byte("message from Alice")
	message, err := alice.SendMessage(payload, ciphersuite.NewSignaturePrivateKey(alicePriv.SignatureKey))
	if err != nil {
		t.Fatalf("SendMessage: %v", err)
	}

	sender := bob.ratchetTree.GetLeaf(treesync.LeafIndex(alice.ownLeafIndex)).LeafData
	receiver := bob.ratchetTree.GetLeaf(treesync.LeafIndex(bob.ownLeafIndex)).LeafData
	savedKey := sender.SignatureKeyRaw
	// Keep the message authentic and simulate an inconsistent verification key on the receiver.
	sender.SignatureKeyRaw = receiver.SigKeyBytes()
	_, err = bob.ReceiveMessage(message, alice.ownLeafIndex)
	sender.SignatureKeyRaw = savedKey
	if !errors.Is(err, framing.ErrVerificationFailed) {
		t.Fatalf("ReceiveMessage with the wrong verification key: got %v, want ErrVerificationFailed", err)
	}

	got, err := bob.ReceiveMessage(message, alice.ownLeafIndex)
	if err != nil {
		t.Fatalf("ReceiveMessage after restoring the verification key: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatal("received payload differs from the original")
	}
}

// forgeCommitSender copies ac with sender type st and a zero signature.
// The leaf index is preserved so the update path remains unchanged.
func forgeCommitSender(ac *framing.AuthenticatedContent, st framing.SenderType) *framing.AuthenticatedContent {
	forged := *ac
	forged.Content.Sender.Type = st
	forged.Content.Sender.SenderIndex = 0
	forged.Auth = framing.FramedContentAuthData{Signature: ciphersuite.NewSignature(make([]byte, 64))}
	return &forged
}

// newSenderTestCommit has Bob commit with no proposals and an UpdatePath.
// It returns the staged commit without merging it on Bob's side.
func newSenderTestCommit(t *testing.T, bobGroup *Group, bob *testUser) *StagedCommit {
	t.Helper()
	sc, err := bobGroup.Commit(bob.sigPriv, bob.sigPub, nil)
	if err != nil {
		t.Fatalf("Commit(bob): %v", err)
	}
	return sc
}

// newSenderTestPublicMessage builds a PublicMessage with sender type st and content type ct. The
// body is an application message, a Remove proposal or bob's commit, and the signature
// is all zeros, so only the sender/content matrix decides the outcome for disallowed
// pairs.
func newSenderTestPublicMessage(t *testing.T, aliceGroup, bobGroup *Group, bob *testUser, st framing.SenderType, ct framing.ContentType) *framing.PublicMessage {
	t.Helper()
	var body framing.FramedContentBody
	switch ct {
	case framing.ContentTypeApplication:
		body = framing.ApplicationData{Data: []byte("message")}
	case framing.ContentTypeProposal:
		removeProposal := &Proposal{Type: ProposalTypeRemove, Remove: &RemoveProposal{Removed: LeafNodeIndex(1)}}
		body = framing.ProposalBody{Data: ProposalMarshal(removeProposal)}
	case framing.ContentTypeCommit:
		body = newSenderTestCommit(t, bobGroup, bob).authenticatedContent.Content.Body
	}
	sender := framing.Sender{Type: st}
	if st == framing.SenderTypeMember {
		sender.LeafIndex = uint32(bobGroup.ownLeafIndex)
	}
	return &framing.PublicMessage{
		Content: framing.FramedContent{
			GroupID: aliceGroup.groupID.AsSlice(),
			Epoch:   aliceGroup.epoch.AsUint64(),
			Sender:  sender,
			Body:    body,
		},
		Auth: framing.FramedContentAuthData{Signature: ciphersuite.NewSignature(make([]byte, 64))},
	}
}

// TestSenderContentCompatibility checks the sender/content-type combinations
// required by RFC 9420 §6.1 before signature verification or state changes.
func TestSenderContentCompatibility(t *testing.T) {
	// Forged commits: relabelled senders are rejected before any state changes.
	forgedCommits := []struct {
		name string
		st   framing.SenderType
		want error
	}{
		{"external", framing.SenderTypeExternal, framing.ErrInvalidContentType},
		{"new_member_proposal", framing.SenderTypeNewMemberProposal, framing.ErrInvalidContentType},
		{"reserved", framing.SenderType(0), framing.ErrInvalidSenderType},
		{"unknown", framing.SenderType(5), framing.ErrInvalidSenderType},
	}
	for _, tc := range forgedCommits {
		t.Run("forged_commit/"+tc.name, func(t *testing.T) {
			aliceGroup, bobGroup, _, bob := makeTwoMemberGroups(t)
			forged := forgeCommitSender(newSenderTestCommit(t, bobGroup, bob).authenticatedContent, tc.st)
			err := aliceGroup.ProcessReceivedCommit(forged, treesync.LeafIndex(bobGroup.ownLeafIndex),
				aliceGroup.myLeafEncryptionKey,
			)
			if !errors.Is(err, tc.want) {
				t.Fatalf("ProcessReceivedCommit(sender %s) err = %v, want %v", tc.name, err, tc.want)
			}
			if got := aliceGroup.epoch.AsUint64(); got != 1 {
				t.Fatalf("alice epoch = %d after rejected commit, want 1", got)
			}
		})
	}

	// Control: a legitimate member commit is still accepted and advances the epoch.
	t.Run("control/member_commit", func(t *testing.T) {
		aliceGroup, bobGroup, _, bob := makeTwoMemberGroups(t)
		sc := newSenderTestCommit(t, bobGroup, bob)
		if err := bobGroup.MergeCommit(sc); err != nil {
			t.Fatalf("MergeCommit(bob): %v", err)
		}
		if err := aliceGroup.ProcessReceivedCommit(sc.authenticatedContent, treesync.LeafIndex(bobGroup.ownLeafIndex), aliceGroup.myLeafEncryptionKey); err != nil {
			t.Fatalf("ProcessReceivedCommit(member commit): %v", err)
		}
		if got := aliceGroup.epoch.AsUint64(); got != 2 {
			t.Fatalf("alice epoch = %d after member commit, want 2", got)
		}
	})

	// Control: an external commit (new_member_commit, RFC 9420 §12.4.3.2) is still accepted.
	t.Run("control/new_member_commit", func(t *testing.T) {
		alice := newTestUser(t, "alice")
		charlie := newTestUser(t, "charlie")
		groupID, err := NewGroupIDRandom()
		if err != nil {
			t.Fatalf("NewGroupIDRandom: %v", err)
		}
		aliceGroup, err := NewGroup(groupID, ciphersuite.MLS128DHKEMP256, alice.kp, alice.priv)
		if err != nil {
			t.Fatalf("NewGroup(alice): %v", err)
		}
		groupInfo, err := aliceGroup.GetGroupInfo(alice.sigPriv)
		if err != nil {
			t.Fatalf("GetGroupInfo: %v", err)
		}
		_, staged, err := ExternalCommit(groupInfo, aliceGroup.cipherSuite, charlie.sigPriv, charlie.sigPub, nil, charlie.kp.LeafNode.Credential)
		if err != nil {
			t.Fatalf("ExternalCommit: %v", err)
		}
		if err := aliceGroup.ProcessReceivedCommit(staged.authenticatedContent, treesync.LeafIndex(0), alice.priv.EncryptionKey.Bytes()); err != nil {
			t.Fatalf("ProcessReceivedCommit(external commit): %v", err)
		}
	})

	// Matrix table (RFC 9420 §6.1): 4 sender types x 3 content types through
	// ProcessPublicMessage. Disallowed pairs must fail with the matrix error. Allowed pairs
	// may fail later (the signature is zero), but never with the matrix error.
	allowed := map[framing.SenderType]map[framing.ContentType]bool{
		framing.SenderTypeMember: {
			framing.ContentTypeApplication: true,
			framing.ContentTypeProposal:    true,
			framing.ContentTypeCommit:      true,
		},
		framing.SenderTypeExternal:          {framing.ContentTypeProposal: true},
		framing.SenderTypeNewMemberProposal: {framing.ContentTypeProposal: true},
		framing.SenderTypeNewMemberCommit:   {framing.ContentTypeCommit: true},
	}
	senders := []framing.SenderType{
		framing.SenderTypeMember,
		framing.SenderTypeExternal,
		framing.SenderTypeNewMemberProposal,
		framing.SenderTypeNewMemberCommit,
	}
	contents := []framing.ContentType{
		framing.ContentTypeApplication,
		framing.ContentTypeProposal,
		framing.ContentTypeCommit,
	}
	for _, st := range senders {
		for _, ct := range contents {
			t.Run(fmt.Sprintf("matrix/sender=%d/content=%d", st, ct), func(t *testing.T) {
				aliceGroup, bobGroup, _, bob := makeTwoMemberGroups(t)
				pm := newSenderTestPublicMessage(t, aliceGroup, bobGroup, bob, st, ct)
				err := aliceGroup.ProcessPublicMessage(pm)
				if allowed[st][ct] {
					if errors.Is(err, framing.ErrInvalidContentType) || errors.Is(err, framing.ErrInvalidSenderType) {
						t.Fatalf("allowed pair sender=%d content=%d rejected by the matrix: %v", st, ct, err)
					}
					return
				}
				if !errors.Is(err, framing.ErrInvalidContentType) {
					t.Fatalf("disallowed pair sender=%d content=%d err = %v, want framing.ErrInvalidContentType", st, ct, err)
				}
				if got := aliceGroup.epoch.AsUint64(); got != 1 {
					t.Fatalf("alice epoch = %d after rejected message, want 1", got)
				}
			})
		}
	}

	// Unknown sender types never reach signature verification or content processing.
	for _, st := range []framing.SenderType{framing.SenderType(0), framing.SenderType(5)} {
		for _, ct := range contents {
			t.Run(fmt.Sprintf("matrix/unknown_sender=%d/content=%d", st, ct), func(t *testing.T) {
				aliceGroup, bobGroup, _, bob := makeTwoMemberGroups(t)
				pm := newSenderTestPublicMessage(t, aliceGroup, bobGroup, bob, st, ct)
				if err := aliceGroup.ProcessPublicMessage(pm); !errors.Is(err, framing.ErrInvalidSenderType) {
					t.Fatalf("ProcessPublicMessage(sender=%d content=%d) err = %v, want framing.ErrInvalidSenderType", st, ct, err)
				}
			})
		}
	}
}

// newSignedSenderProposal builds a PublicMessage with Alice's signature and
// membership tag, using the supplied sender leaf index.
func newSignedSenderProposal(t *testing.T, aliceGroup *Group, alice *testUser, leaf uint32) *framing.PublicMessage {
	t.Helper()
	remove := &Proposal{Type: ProposalTypeRemove, Remove: &RemoveProposal{Removed: LeafNodeIndex(1)}}
	content := framing.FramedContent{
		GroupID: aliceGroup.groupID.AsSlice(),
		Epoch:   aliceGroup.epoch.AsUint64(),
		Sender:  framing.Sender{Type: framing.SenderTypeMember, LeafIndex: leaf},
		Body:    framing.ProposalBody{Data: ProposalMarshal(remove)},
	}
	pm, err := framing.NewPublicMessage(content, alice.sigPriv, aliceGroup.groupContext.Marshal(),
		aliceGroup.epochSecrets.MembershipKey, aliceGroup.cipherSuite)
	if err != nil {
		t.Fatalf("NewPublicMessage(sender leaf %#x): %v", leaf, err)
	}
	return pm
}

// TestPublicMessageSenderLeafBounds rejects sender indices outside the tree
// while accepting a valid member index.
func TestPublicMessageSenderLeafBounds(t *testing.T) {
	aliceGroup, bobGroup, alice, _ := makeTwoMemberGroups(t)

	if err := bobGroup.VerifyPublicMessage(newSignedSenderProposal(t, aliceGroup, alice, 0)); err != nil {
		t.Fatalf("control: VerifyPublicMessage(sender leaf 0) = %v, want nil", err)
	}
	for _, leaf := range []uint32{2, 0x80000000, 0xFFFFFFFF} {
		if err := bobGroup.VerifyPublicMessage(newSignedSenderProposal(t, aliceGroup, alice, leaf)); err == nil {
			t.Errorf("VerifyPublicMessage(sender leaf %#x) accepted; want an error", leaf)
		}
	}
}

// TestPublicMessageRejectsOutOfBoundsProposal checks that a proposal from an
// out-of-bounds sender is rejected without storing it.
func TestPublicMessageRejectsOutOfBoundsProposal(t *testing.T) {
	aliceGroup, bobGroup, alice, _ := makeTwoMemberGroups(t)

	before := len(bobGroup.StoredProposals())
	if err := bobGroup.ProcessPublicMessage(newSignedSenderProposal(t, aliceGroup, alice, 0x80000000)); err == nil {
		t.Error("ProcessPublicMessage accepted a proposal from sender leaf 0x80000000")
	}
	if after := len(bobGroup.StoredProposals()); after != before {
		t.Errorf("stored proposals %d -> %d after a rejected message; want no change", before, after)
	}
}

// TestReceivedCommitSenderLeafBounds rejects sender indices that wrap onto
// another leaf and preserves the current epoch after rejection.
func TestReceivedCommitSenderLeafBounds(t *testing.T) {
	newCommit := func(t *testing.T) (*Group, *Group, *testUser, *StagedCommit) {
		t.Helper()
		aliceGroup, bobGroup, alice, _ := makeTwoMemberGroups(t)
		// A commit with no proposals carries Alice's UpdatePath.
		sc, err := aliceGroup.Commit(alice.sigPriv, alice.sigPub, nil)
		if err != nil {
			t.Fatalf("Commit(alice): %v", err)
		}
		if err := aliceGroup.MergeCommit(sc); err != nil {
			t.Fatalf("MergeCommit(alice): %v", err)
		}
		return aliceGroup, bobGroup, alice, sc
	}

	// Control: sender leaf 0 is alice, so the commit is applied.
	_, bobControl, _, scControl := newCommit(t)
	epochBefore := bobControl.epoch.AsUint64()
	if err := bobControl.ProcessReceivedCommit(scControl.authenticatedContent, treesync.LeafIndex(0), bobControl.myLeafEncryptionKey); err != nil {
		t.Fatalf("control: ProcessReceivedCommit(sender leaf 0) = %v, want nil", err)
	}
	if got := bobControl.epoch.AsUint64(); got != epochBefore+1 {
		t.Fatalf("control: epoch %d -> %d, want %d", epochBefore, got, epochBefore+1)
	}

	// The same commit with an index that aliases leaf 0 must be rejected and leave bob unchanged.
	_, bobWrap, _, scWrap := newCommit(t)
	epochBefore = bobWrap.epoch.AsUint64()
	if err := bobWrap.ProcessReceivedCommit(scWrap.authenticatedContent, treesync.LeafIndex(0x80000000), bobWrap.myLeafEncryptionKey); err == nil {
		t.Fatal("ProcessReceivedCommit accepted a commit with sender leaf 0x80000000")
	}
	if got := bobWrap.epoch.AsUint64(); got != epochBefore {
		t.Fatalf("epoch changed %d -> %d after a rejected commit", epochBefore, got)
	}
}

// TestVerifyLeafSignatureRejectsInvalidSenders checks every way a sender can be refused before its
// signature is verified (RFC 9420 §6.1).
func TestVerifyLeafSignatureRejectsInvalidSenders(t *testing.T) {
	cs := ciphersuite.MLS128DHKEMP256
	tbs := []byte("tbs")

	t.Run("no_ratchet_tree", func(t *testing.T) {
		if err := verifyLeafSignature(nil, cs, 0, tbs, nil); !errors.Is(err, ErrRatchetTreeMissing) {
			t.Fatalf("err = %v, want ErrRatchetTreeMissing", err)
		}
	})

	t.Run("leaf_out_of_range", func(t *testing.T) {
		tree := treesync.NewRatchetTree(2, cs)
		var unknown *ErrUnknownMember
		if err := verifyLeafSignature(tree, cs, 2, tbs, nil); !errors.As(err, &unknown) || unknown.LeafIndex != 2 {
			t.Fatalf("err = %v, want ErrUnknownMember for leaf 2", err)
		}
	})

	t.Run("blank_leaf", func(t *testing.T) {
		tree := treesync.NewRatchetTree(2, cs)
		if err := verifyLeafSignature(tree, cs, 1, tbs, nil); !errors.Is(err, ErrSenderNotActive) {
			t.Fatalf("err = %v, want ErrSenderNotActive", err)
		}
	})

	t.Run("present_leaf_without_signature_key", func(t *testing.T) {
		tree := treesync.NewRatchetTree(2, cs)
		tree.Nodes[0] = treesync.Node{State: treesync.NodeStatePresent, LeafData: &treesync.LeafNodeData{}}
		if err := verifyLeafSignature(tree, cs, 0, tbs, nil); !errors.Is(err, ErrMissingSenderSignature) {
			t.Fatalf("err = %v, want ErrMissingSenderSignature", err)
		}
	})
}

// TestVerifySenderSignatureInvalidSignature checks that a member's signature over other content is
// refused with ErrInvalidSignature.
func TestVerifySenderSignatureInvalidSignature(t *testing.T) {
	aliceGroup, _, alice, _ := makeTwoMemberGroups(t)

	sig, err := ciphersuite.SignWithLabel(alice.sigPriv, "FramedContentTBS", []byte("signed content"))
	if err != nil {
		t.Fatalf("SignWithLabel: %v", err)
	}
	if err := aliceGroup.VerifySenderSignature(0, []byte("signed content"), sig); err != nil {
		t.Fatalf("VerifySenderSignature with a valid signature: %v", err)
	}
	var invalid *ErrInvalidSignature
	if err := aliceGroup.VerifySenderSignature(0, []byte("other content"), sig); !errors.As(err, &invalid) {
		t.Fatalf("err = %v, want ErrInvalidSignature", err)
	}
}

// sealPrivateMessage encrypts body as a PrivateMessage from leaf, signed with sigKey, under the epoch secrets of g.
// Every member holds the epoch's secret tree, so any member can produce content that passes the AEAD for any
// leaf. Only the signature ties the message to the leaf's owner.
func sealPrivateMessage(t *testing.T, g *Group, sigKey *ciphersuite.SignaturePrivateKey, leaf uint32, body framing.FramedContentBody) *framing.PrivateMessage {
	t.Helper()
	pm, err := framing.Encrypt(framing.EncryptParams{
		Content: framing.FramedContent{
			GroupID:           g.groupID.AsSlice(),
			Epoch:             g.epoch.AsUint64(),
			Sender:            framing.Sender{Type: framing.SenderTypeMember, LeafIndex: leaf},
			AuthenticatedData: []byte{},
			Body:              body,
		},
		SenderLeafIndex:  leaf,
		CipherSuite:      g.cipherSuite,
		SenderDataSecret: g.epochSecrets.SenderDataSecret,
		SecretTree:       copyOfSecretTree(t, g),
		SigKey:           sigKey,
		GroupContext:     g.groupContext.Marshal(),
	})
	if err != nil {
		t.Fatalf("framing.Encrypt: %v", err)
	}
	return pm
}

// TestForgedSignatureDoesNotConsumeGeneration checks that a message with a valid AEAD and an invalid
// signature does not consume the generation of the honest message that follows it at the same generation.
// The receiver checks the signature before it records the generation and before the ratchet moves
// (RFC 9420 §6.1, §9.2).
func TestForgedSignatureDoesNotConsumeGeneration(t *testing.T) {
	t.Run("ReceiveApplicationMessage", func(t *testing.T) {
		aliceGroup, bobGroup, alice, bob := makeTwoMemberGroups(t)
		m0, err := aliceGroup.SendMessage([]byte("m0 from alice"), alice.sigPriv)
		if err != nil {
			t.Fatalf("alice SendMessage: %v", err)
		}
		forged := sealPrivateMessage(t, bobGroup, bob.sigPriv, uint32(aliceGroup.ownLeafIndex), framing.ApplicationData{Data: []byte("forged")})
		if _, _, _, err := bobGroup.ReceiveApplicationMessage(forged); err == nil {
			t.Fatalf("forged message with an invalid signature was accepted")
		}
		got, _, _, err := bobGroup.ReceiveApplicationMessage(m0)
		if err != nil {
			t.Fatalf("honest generation 0 refused after a forged message with the same generation: %v", err)
		}
		if !bytes.Equal(got, []byte("m0 from alice")) {
			t.Fatalf("plaintext = %q, want %q", got, "m0 from alice")
		}
	})

	t.Run("ReceiveMessage", func(t *testing.T) {
		aliceGroup, bobGroup, alice, bob := makeTwoMemberGroups(t)
		m0, err := aliceGroup.SendMessage([]byte("m0 from alice"), alice.sigPriv)
		if err != nil {
			t.Fatalf("alice SendMessage: %v", err)
		}
		forged := sealPrivateMessage(t, bobGroup, bob.sigPriv, uint32(aliceGroup.ownLeafIndex), framing.ApplicationData{Data: []byte("forged")})
		if _, err := bobGroup.ReceiveMessage(forged, aliceGroup.ownLeafIndex); err == nil {
			t.Fatalf("forged message with an invalid signature was accepted")
		}
		got, err := bobGroup.ReceiveMessage(m0, aliceGroup.ownLeafIndex)
		if err != nil {
			t.Fatalf("honest generation 0 refused after a forged message with the same generation: %v", err)
		}
		if !bytes.Equal(got, []byte("m0 from alice")) {
			t.Fatalf("plaintext = %q, want %q", got, "m0 from alice")
		}
	})

	// A Remove proposal in a PrivateMessage uses the handshake ratchet, so this subtest covers the path
	// that ProcessPrivateMessage takes for proposals and commits.
	t.Run("ProcessPrivateMessage", func(t *testing.T) {
		aliceGroup, bobGroup, alice, bob := makeTwoMemberGroups(t)
		remove := framing.ProposalBody{Data: ProposalMarshal(NewRemoveProposal(bobGroup.ownLeafIndex))}
		forged := sealPrivateMessage(t, bobGroup, bob.sigPriv, uint32(aliceGroup.ownLeafIndex), remove)
		if err := bobGroup.ProcessPrivateMessage(forged); err == nil {
			t.Fatalf("forged proposal with an invalid signature was accepted")
		}
		genuine := sealPrivateMessage(t, aliceGroup, alice.sigPriv, uint32(aliceGroup.ownLeafIndex), remove)
		if err := bobGroup.ProcessPrivateMessage(genuine); err != nil {
			t.Fatalf("honest handshake generation 0 refused after a forged message with the same generation: %v", err)
		}
	})

	// Control: the same exchange without a forged message must deliver every message.
	t.Run("control", func(t *testing.T) {
		aliceGroup, bobGroup, alice, _ := makeTwoMemberGroups(t)
		for _, text := range []string{"m0 from alice", "m1 from alice"} {
			pm, err := aliceGroup.SendMessage([]byte(text), alice.sigPriv)
			if err != nil {
				t.Fatalf("alice SendMessage(%q): %v", text, err)
			}
			got, err := bobGroup.ReceiveMessage(pm, aliceGroup.ownLeafIndex)
			if err != nil {
				t.Fatalf("ReceiveMessage(%q): %v", text, err)
			}
			if !bytes.Equal(got, []byte(text)) {
				t.Fatalf("plaintext = %q, want %q", got, text)
			}
		}
	})
}

// newMemberProposalMessage builds a new_member_proposal PublicMessage that carries an Add of
// joiner's KeyPackage, with the outer signature made by signer. RFC 9420 §6.1: the TBS of a
// new_member_proposal has no GroupContext, and the signature key is the one in the LeafNode of
// the KeyPackage embedded in the Add. RFC 9420 §6.2: the message carries no membership_tag.
func newMemberProposalMessage(t *testing.T, g *Group, joiner *testUser, signer *ciphersuite.SignaturePrivateKey) *framing.PublicMessage {
	t.Helper()
	content := framing.FramedContent{
		GroupID: g.groupID.AsSlice(),
		Epoch:   g.epoch.AsUint64(),
		Sender:  framing.Sender{Type: framing.SenderTypeNewMemberProposal},
		Body:    framing.ProposalBody{Data: ProposalMarshal(NewAddProposal(joiner.kp))},
	}
	ac := &framing.AuthenticatedContent{
		WireFormat:   framing.WireFormatPublicMessage,
		Content:      content,
		GroupContext: g.groupContext.Marshal(),
	}
	sig, err := ciphersuite.SignWithLabel(signer, "FramedContentTBS", ac.MarshalTBS())
	if err != nil {
		t.Fatalf("SignWithLabel: %v", err)
	}
	return &framing.PublicMessage{
		Content: content,
		Auth:    framing.FramedContentAuthData{Signature: sig},
	}
}

// TestProcessPublicMessage_NewMemberProposal_OuterSignature checks the receive path: the outer signature of a
// new_member_proposal must verify with the KeyPackage key (RFC 9420 §6.1, §12.1.8) before the proposal is stored.
func TestProcessPublicMessage_NewMemberProposal_OuterSignature(t *testing.T) {
	t.Run("valid signature by the KeyPackage key is accepted", func(t *testing.T) {
		aliceGroup, _, _, _ := makeTwoMemberGroups(t)
		charlie := newTestUser(t, "charlie-nmp-valid")
		pm := newMemberProposalMessage(t, aliceGroup, charlie, charlie.sigPriv)

		before := len(aliceGroup.Proposals().Proposals)
		if err := aliceGroup.ProcessPublicMessage(pm); err != nil {
			t.Fatalf("ProcessPublicMessage(valid new_member_proposal): %v", err)
		}
		if got := len(aliceGroup.Proposals().Proposals); got != before+1 {
			t.Fatalf("stored proposals = %d, want %d", got, before+1)
		}
	})

	t.Run("signature by another member key is rejected and nothing is stored", func(t *testing.T) {
		aliceGroup, _, _, bob := makeTwoMemberGroups(t)
		charlie := newTestUser(t, "charlie-nmp-forged")
		pm := newMemberProposalMessage(t, aliceGroup, charlie, bob.sigPriv)

		before := len(aliceGroup.Proposals().Proposals)
		if err := aliceGroup.ProcessPublicMessage(pm); err == nil {
			t.Fatal("ProcessPublicMessage accepted a new_member_proposal not signed by its KeyPackage key")
		}
		if got := len(aliceGroup.Proposals().Proposals); got != before {
			t.Fatalf("rejected new_member_proposal was stored: %d proposals, want %d", got, before)
		}
	})

	t.Run("tampered signature is rejected and nothing is stored", func(t *testing.T) {
		aliceGroup, _, _, _ := makeTwoMemberGroups(t)
		charlie := newTestUser(t, "charlie-nmp-tampered")
		pm := newMemberProposalMessage(t, aliceGroup, charlie, charlie.sigPriv)
		sigBytes := pm.Auth.Signature.AsSlice()
		sigBytes[0] ^= 0xFF

		before := len(aliceGroup.Proposals().Proposals)
		if err := aliceGroup.ProcessPublicMessage(pm); err == nil {
			t.Fatal("ProcessPublicMessage accepted a new_member_proposal with a tampered signature")
		}
		if got := len(aliceGroup.Proposals().Proposals); got != before {
			t.Fatalf("rejected new_member_proposal was stored: %d proposals, want %d", got, before)
		}
	})
}

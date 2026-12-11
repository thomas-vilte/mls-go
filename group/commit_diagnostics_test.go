//go:build diagnostics

package group

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"sort"
	"strings"
	"testing"

	"github.com/thomas-vilte/mls-go/ciphersuite"
	"github.com/thomas-vilte/mls-go/credentials"
	"github.com/thomas-vilte/mls-go/framing"
	"github.com/thomas-vilte/mls-go/keypackages"
	"github.com/thomas-vilte/mls-go/treesync"
)

// groupStateFingerprint captures every field that a rejected commit could change, including the fields that
// MarshalState does not serialize (epochHistory, proposalByRef, pendingLeafKey, pathNodePrivKeys,
// lastCommittedProposals, keySchedule, pendingCommit, the proposal store).
func groupStateFingerprint(t *testing.T, g *Group) string {
	t.Helper()
	state, err := g.MarshalState()
	if err != nil {
		t.Fatalf("MarshalState: %v", err)
	}
	sum := sha256.Sum256(state)

	active := ""
	for i := 0; i < int(g.ratchetTree.NumLeaves); i++ {
		if m, ok := g.members[LeafNodeIndex(i)]; ok && m != nil {
			active += fmt.Sprintf("%d:%v;", i, m.Active)
		}
	}

	paths := make([]string, 0, len(g.pathNodePrivKeys))
	for k, v := range g.pathNodePrivKeys {
		paths = append(paths, fmt.Sprintf("%d=%x", k, v))
	}
	sort.Strings(paths)

	ksInit := []byte(nil)
	if g.keySchedule != nil && g.keySchedule.InitSecret() != nil {
		ksInit = g.keySchedule.InitSecret().AsSlice()
	}

	return fmt.Sprintf("epoch=%d state=%v marshal=%x hist=%d byref=%d store=%d cachedpsk=%d pendingLeaf=%x pendingUpd=%x myLeaf=%x pathkeys=%v lastCommitted=%d members=[%s] conf=%x interim=%x pendingCommit=%v ks=%x tree=%x",
		g.epoch.AsUint64(), g.state, sum[:], len(g.epochHistory), len(g.proposalByRef), len(g.proposals.Proposals),
		len(g.cachedPsks), g.pendingLeafKey, g.pendingUpdatePrivKey, g.myLeafEncryptionKey, paths,
		len(g.lastCommittedProposals), active, g.confirmationTag, g.interimTranscriptHash, g.pendingCommit != nil,
		ksInit, g.ratchetTree.TreeHash())
}

// TestSoleMemberGCECommitCarriesPath checks that the GroupContextExtensions commit of a sole member carries
// an UpdatePath built over a one-leaf tree. The epoch that follows must still accept a new member through a
// Welcome.
func TestSoleMemberGCECommitCarriesPath(t *testing.T) {
	alice := newDiagnosticMember(t, "Alice")
	bob := newDiagnosticMember(t, "Bob")
	ag := createDiagnosticGroup(t, alice)

	ag.proposals.AddProposal(NewGroupContextExtensionsProposal(ag.groupContext.Extensions), ag.ownLeafIndex)
	staged, err := ag.Commit(alice.sig, alice.sig.PublicKey(), nil)
	if err != nil {
		t.Fatalf("sole-member GCE commit: %v", err)
	}
	if staged.commit == nil || staged.commit.Path == nil {
		t.Fatal("sole-member commit with a GroupContextExtensions proposal carries no UpdatePath")
	}
	if err := ag.MergeCommit(staged); err != nil {
		t.Fatalf("MergeCommit: %v", err)
	}
	if ag.Epoch().AsUint64() != 1 {
		t.Fatalf("epoch = %d, want 1", ag.Epoch().AsUint64())
	}

	if _, err := ag.AddMember(bob.kp); err != nil {
		t.Fatalf("AddMember after sole-member path commit: %v", err)
	}
	bg := commitAndJoin(t, ag, alice, bob)[0]
	assertDiagnosticExportEqual(t, ag, bg)
	exchangeMessages(t, ag, alice, bg, bob)
}

// TestSoleMemberEmptyCommitCarriesPath checks that the empty commit of a sole member carries a path, as
// RFC 9420 §12.4 requires, and that the epoch that follows still accepts a new member through a Welcome.
func TestSoleMemberEmptyCommitCarriesPath(t *testing.T) {
	alice := newDiagnosticMember(t, "Alice")
	bob := newDiagnosticMember(t, "Bob")
	ag := createDiagnosticGroup(t, alice)

	staged, err := ag.Commit(alice.sig, alice.sig.PublicKey(), nil)
	if err != nil {
		t.Fatalf("sole-member empty commit: %v", err)
	}
	if staged.commit == nil || staged.commit.Path == nil {
		t.Fatal("empty commit carries no UpdatePath (RFC 9420 §12.4 requires one)")
	}
	if err := ag.MergeCommit(staged); err != nil {
		t.Fatalf("MergeCommit: %v", err)
	}
	if _, err := ag.AddMember(bob.kp); err != nil {
		t.Fatalf("AddMember: %v", err)
	}
	bg := commitAndJoin(t, ag, alice, bob)[0]
	assertDiagnosticExportEqual(t, ag, bg)
	exchangeMessages(t, ag, alice, bg, bob)
}

// Additional diagnostics for commit and proposal validation.

// newCommitDiagnosticUpdateMessage has bob create an Update and sign it as a PublicMessage. It returns the
// proposal and the parsed message.
func newCommitDiagnosticUpdateMessage(t *testing.T, m *updateProposalTestMembers) (*Proposal, *framing.PublicMessage) {
	t.Helper()
	update, err := m.bobGroup.SelfUpdate(m.bob.sigPriv)
	if err != nil {
		t.Fatalf("SelfUpdate(bob): %v", err)
	}
	raw, err := m.bobGroup.SignProposalAsPublicMessage(update, m.bob.sigPriv)
	if err != nil {
		t.Fatalf("SignProposalAsPublicMessage(bob): %v", err)
	}
	mlsMsg, err := framing.UnmarshalMLSMessage(raw)
	if err != nil {
		t.Fatalf("UnmarshalMLSMessage: %v", err)
	}
	pm, ok := mlsMsg.AsPublic()
	if !ok {
		t.Fatal("bob update is not a PublicMessage")
	}
	return update, pm
}

// TestCommitRejectsEchoedOwnUpdate checks that receiving an echo of an own Update does not make it valid for the committer.
func TestCommitRejectsEchoedOwnUpdate(t *testing.T) {
	m := newUpdateProposalTestMembers(t)
	_, pm := newCommitDiagnosticUpdateMessage(t, m)
	// The DS fans the proposal out to every member, the sender included.
	for _, g := range []*Group{m.aliceGroup, m.charlieGroup, m.bobGroup} {
		if err := g.ProcessPublicMessage(pm); err != nil {
			t.Fatalf("ProcessPublicMessage(bob update): %v", err)
		}
	}
	_, err := m.bobGroup.Commit(m.bob.sigPriv, m.bob.sigPub, nil)
	if !errors.Is(err, ErrInvalidProposal) {
		t.Errorf("Commit by bob after echo of his own Update: err = %v, want ErrInvalidProposal", err)
	}
	t.Logf("reason for the refusal: %v", err)
}

// TestReceivedCommitRejectsOwnUpdateReference checks that a receiver rejects a commit containing the committer's own Update by reference.
func TestReceivedCommitRejectsOwnUpdateReference(t *testing.T) {
	m := newUpdateProposalTestMembers(t)
	update, pm := newCommitDiagnosticUpdateMessage(t, m)
	for _, g := range []*Group{m.aliceGroup, m.charlieGroup} {
		if err := g.ProcessPublicMessage(pm); err != nil {
			t.Fatalf("ProcessPublicMessage(bob update): %v", err)
		}
	}
	ac := &framing.AuthenticatedContent{WireFormat: framing.WireFormatPublicMessage, Content: pm.Content, Auth: pm.Auth}
	ref := ComputeProposalRef(ac.Marshal(), m.bobGroup.cipherSuite)
	m.bobGroup.RegisterProposalRef(update, ref)

	// bob's stored Update would be part of any commit he builds, so the honest base commit is built
	// after his proposal store is cleared.
	m.bobGroup.ClearProposals()
	base, err := m.bobGroup.Commit(m.bob.sigPriv, m.bob.sigPub, nil)
	if err != nil {
		t.Fatalf("Commit(bob, empty base): %v", err)
	}
	body, ok := base.authenticatedContent.Content.Body.(framing.CommitBody)
	if !ok {
		t.Fatal("base commit has no commit body")
	}
	commit, err := UnmarshalCommit(body.Data)
	if err != nil {
		t.Fatalf("UnmarshalCommit(base): %v", err)
	}
	commit.Proposals = append(commit.Proposals, ProposalOrRef{ProposalRef: ref})
	forged := *base.authenticatedContent
	forged.Content.Body = framing.CommitBody{Data: commit.Marshal()}
	sig, err := ciphersuite.SignWithLabel(m.bob.sigPriv, "FramedContentTBS", forged.MarshalTBS())
	if err != nil {
		t.Fatalf("re-signing the forged commit: %v", err)
	}
	forged.Auth.Signature = sig

	err = m.aliceGroup.ProcessReceivedCommit(&forged, treesync.LeafIndex(m.bobGroup.ownLeafIndex), m.aliceGroup.myLeafEncryptionKey)
	if !errors.Is(err, ErrInvalidProposal) {
		t.Errorf("alice.ProcessReceivedCommit(bob's commit with his own by-reference Update): err = %v, want ErrInvalidProposal; alice epoch now %d",
			err, m.aliceGroup.epoch.AsUint64())
	}
}

// TestCommitRejectsRegisteredOwnUpdateReference checks the rejection of a registered reference to the committer's own Update.
func TestCommitRejectsRegisteredOwnUpdateReference(t *testing.T) {
	m := newUpdateProposalTestMembers(t)
	update, pm := newCommitDiagnosticUpdateMessage(t, m)
	for _, g := range []*Group{m.aliceGroup, m.charlieGroup} {
		if err := g.ProcessPublicMessage(pm); err != nil {
			t.Fatalf("ProcessPublicMessage(bob update): %v", err)
		}
	}
	ac := &framing.AuthenticatedContent{WireFormat: framing.WireFormatPublicMessage, Content: pm.Content, Auth: pm.Auth}
	m.bobGroup.RegisterProposalRef(update, ComputeProposalRef(ac.Marshal(), m.bobGroup.cipherSuite))
	_, err := m.bobGroup.Commit(m.bob.sigPriv, m.bob.sigPub, nil)
	if !errors.Is(err, ErrInvalidProposal) {
		t.Errorf("Commit by bob after RegisterProposalRef(own Update): err = %v, want ErrInvalidProposal (RFC 9420 §12.2)", err)
	}
}

// TestReceiveApplicationMessagePreservesGenerationAfterInvalidSignature checks that an invalid sender signature does not consume an honest sender's generation.
func TestReceiveApplicationMessagePreservesGenerationAfterInvalidSignature(t *testing.T) {
	t.Run("control_honest_only", func(t *testing.T) {
		m := newUpdateProposalTestMembers(t)
		honest, err := m.bobGroup.SendApplicationMessage([]byte("honest"), []byte{}, m.bob.sigPriv)
		if err != nil {
			t.Fatalf("SendApplicationMessage(bob): %v", err)
		}
		if _, _, _, err := m.aliceGroup.ReceiveApplicationMessage(honest); err != nil {
			t.Fatalf("ReceiveApplicationMessage(honest): %v", err)
		}
	})
	t.Run("forged_then_honest", func(t *testing.T) {
		m := newUpdateProposalTestMembers(t)
		bobLeaf := m.bobGroup.ownLeafIndex
		forged, err := framing.Encrypt(framing.EncryptParams{
			Content: framing.FramedContent{
				GroupID:           m.aliceGroup.groupID.AsSlice(),
				Epoch:             m.aliceGroup.epoch.AsUint64(),
				Sender:            framing.Sender{Type: framing.SenderTypeMember, LeafIndex: uint32(bobLeaf)},
				AuthenticatedData: []byte{},
				Body:              framing.ApplicationData{Data: []byte("forged as bob")},
			},
			SenderLeafIndex:  uint32(bobLeaf),
			CipherSuite:      m.aliceGroup.cipherSuite,
			SenderDataSecret: m.charlieGroup.epochSecrets.SenderDataSecret,
			SecretTree:       m.charlieGroup.secretTree,
			SigKey:           m.charlie.sigPriv,
			GroupContext:     m.charlieGroup.groupContext.Marshal(),
		})
		if err != nil {
			t.Fatalf("forging message as bob: %v", err)
		}
		if _, _, _, err := m.aliceGroup.ReceiveApplicationMessage(forged); err == nil {
			t.Fatal("forged message as bob accepted, want a signature rejection")
		}
		honest, err := m.bobGroup.SendApplicationMessage([]byte("honest"), []byte{}, m.bob.sigPriv)
		if err != nil {
			t.Fatalf("SendApplicationMessage(bob): %v", err)
		}
		if _, _, _, err := m.aliceGroup.ReceiveApplicationMessage(honest); err != nil {
			t.Errorf("bob's honest generation 0 refused after a forged message with the same generation: %v", err)
		}
	})
}

// TestExternalCommitBasicIdentityDoesNotBindSigningKey documents that Basic identity equality permits resynchronization with a new key. Applications authenticate identities separately.
func TestExternalCommitBasicIdentityDoesNotBindSigningKey(t *testing.T) {
	aliceGroup, bobGroup, alice, bob := makeTwoMemberGroups(t)
	impostor := newTestUser(t, "bob")
	if !bytes.Equal(impostor.kp.LeafNode.Credential.Identity, bob.kp.LeafNode.Credential.Identity) {
		t.Fatalf("setup: impostor identity %q differs from bob's %q",
			impostor.kp.LeafNode.Credential.Identity, bob.kp.LeafNode.Credential.Identity)
	}
	bobLeaf := bobGroup.ownLeafIndex
	epochBefore := aliceGroup.epoch.AsUint64()
	staged := newExternalCommitTestCommit(t, aliceGroup, alice, impostor, &bobLeaf)
	err := aliceGroup.ProcessReceivedCommit(staged.authenticatedContent, treesync.LeafIndex(0), aliceGroup.myLeafEncryptionKey)
	if err != nil {
		t.Fatalf("resync with the same Basic identity and a new key: %v", err)
	}
	if got := aliceGroup.epoch.AsUint64(); got != epochBefore+1 {
		t.Fatalf("epoch after Basic identity resync = %d, want %d", got, epochBefore+1)
	}
	t.Logf("Basic identity %q permits resync with a new signing key; identity authentication is application policy", bob.kp.LeafNode.Credential.Identity)
}

// TestExternalCommitAcceptsRenewedCertificateResync checks that resynchronization accepts a renewed certificate for the same participant.
func TestExternalCommitAcceptsRenewedCertificateResync(t *testing.T) {
	aliceGroup, bobGroup, alice, _ := newCredentialBindingTestGroups(t)
	renewedKey := newCredentialBindingTestKey(t)
	renewed := newCredentialBindingTestUser(t, renewedKey, renewedKey)
	bobLeaf := bobGroup.ownLeafIndex
	staged := newExternalCommitTestCommit(t, aliceGroup, alice, renewed, &bobLeaf)
	if err := aliceGroup.ProcessReceivedCommit(staged.authenticatedContent, treesync.LeafIndex(0), aliceGroup.myLeafEncryptionKey); err != nil {
		t.Errorf("resync of bob with a renewed X.509 certificate (same subject, new key) rejected: %v", err)
	}
}

// TestReceivedMemberCommitRejectsCertificateMismatch checks certificate/signature-key binding on the member commit receive path.
func TestReceivedMemberCommitRejectsCertificateMismatch(t *testing.T) {
	t.Run("control_matching_path_credential", func(t *testing.T) {
		aliceGroup, bobGroup, bob := newMemberCommitCredentialTestGroups(t)
		sc, err := bobGroup.Commit(bob.sigPriv, bob.sigPub, nil)
		if err != nil {
			t.Fatalf("Commit(bob): %v", err)
		}
		if err := aliceGroup.ProcessReceivedCommit(sc.authenticatedContent, treesync.LeafIndex(bobGroup.ownLeafIndex), aliceGroup.myLeafEncryptionKey); err != nil {
			t.Fatalf("ProcessReceivedCommit(bob, matching certificate): %v", err)
		}
	})
	t.Run("attack_path_certificate_of_other_key", func(t *testing.T) {
		aliceGroup, bobGroup, bob := newMemberCommitCredentialTestGroups(t)
		bobLeaf := bobGroup.ownLeafIndex
		otherKey := newCredentialBindingTestKey(t)
		bobGroup.members[bobLeaf].Credential = credentials.NewX509Credential([][]byte{newCredentialBindingTestCertificate(t, otherKey)})
		sc, err := bobGroup.Commit(bob.sigPriv, bob.sigPub, nil)
		if err != nil {
			t.Fatalf("Commit(bob) with the certificate of another key: %v", err)
		}
		err = aliceGroup.ProcessReceivedCommit(sc.authenticatedContent, treesync.LeafIndex(bobLeaf), aliceGroup.myLeafEncryptionKey)
		if err == nil || !strings.Contains(err.Error(), credentialBindingMismatchText) {
			t.Errorf("ProcessReceivedCommit(bob's UpdatePath with a certificate of another key): err = %v, want the X.509 binding rejection; alice epoch now %d",
				err, aliceGroup.epoch.AsUint64())
		}
	})
}

// newMemberCommitCredentialTestGroups returns the newCredentialBindingTestGroups groups with bob as the only committer.
func newMemberCommitCredentialTestGroups(t *testing.T) (aliceGroup, bobGroup *Group, bob *testUser) {
	t.Helper()
	aliceGroup, bobGroup, _, bob = newCredentialBindingTestGroups(t)
	return aliceGroup, bobGroup, bob
}

// TestProposalFilterRejectsMalformedAdd checks that an Add with no KeyPackage or LeafNode is rejected.
func TestProposalFilterRejectsMalformedAdd(t *testing.T) {
	aliceGroup, _, _, _ := newCredentialBindingTestGroups(t)
	cases := []struct {
		name string
		p    *Proposal
	}{
		{"key_package_without_leaf_node", &Proposal{Type: ProposalTypeAdd, Add: &AddProposal{KeyPackage: &keypackages.KeyPackage{}}}},
		{"nil_key_package", &Proposal{Type: ProposalTypeAdd, Add: &AddProposal{KeyPackage: nil}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pf := NewProposalFilter(aliceGroup.groupContext, 0, aliceGroup.members, aliceGroup.cipherSuite, aliceGroup.ratchetTree)
			if _, err := pf.FilterAndValidateProposals([]FilteredProposal{{Proposal: tc.p, Sender: 0}}, nil); err == nil {
				t.Errorf("FilterAndValidateProposals accepted an Add with %s without running ValidateAddKeyPackage", tc.name)
			}
		})
	}
}

// TestGroupRemoveMemberIsTheLeaveProposal checks how Group.RemoveMember behaves with the member's own leaf.
// Client.LeaveGroup builds the leaver's self-Remove proposal with it, so it must succeed. The proposal stays
// in the store, and a Commit by the same member is then refused with ErrInvalidProposal until the store is
// cleared. LeaveGroup deletes the local state, so the stored proposal does not outlive the leave.
func TestGroupRemoveMemberIsTheLeaveProposal(t *testing.T) {
	alice := newDiagnosticMember(t, "Alice")
	bob := newDiagnosticMember(t, "Bob")
	ag := createDiagnosticGroup(t, alice)
	if _, err := ag.AddMember(bob.kp); err != nil {
		t.Fatalf("AddMember: %v", err)
	}
	commitAndJoin(t, ag, alice, bob)

	if _, err := ag.RemoveMember(ag.ownLeafIndex); err != nil {
		t.Fatalf("RemoveMember(own leaf) refused; Client.LeaveGroup depends on it: %v", err)
	}
	if _, err := ag.Commit(alice.sig, alice.sig.PublicKey(), nil); !errors.Is(err, ErrInvalidProposal) {
		t.Fatalf("Commit with the own Remove stored: err = %v, want ErrInvalidProposal (RFC 9420 §12.2)", err)
	}
	ag.ClearProposals()
	if _, err := ag.Commit(alice.sig, alice.sig.PublicKey(), nil); err != nil {
		t.Fatalf("Commit after ClearProposals: %v", err)
	}
}

// TestStoredRemoveOfCommitterByOtherDoesNotBlockCommit checks that a Remove of alice sent by bob, stored in
// alice's proposal store, does not stop alice from committing. RFC 9420 §12.4 says the committer SHOULD include
// the valid proposals, so alice can commit without that one.
func TestStoredRemoveOfCommitterByOtherDoesNotBlockCommit(t *testing.T) {
	alice := newDiagnosticMember(t, "Alice")
	bob := newDiagnosticMember(t, "Bob")
	charlie := newDiagnosticMember(t, "Charlie")
	ag := createDiagnosticGroup(t, alice)
	for _, u := range []diagnosticMember{bob, charlie} {
		if _, err := ag.AddMember(u.kp); err != nil {
			t.Fatalf("AddMember(%s): %v", u.name, err)
		}
	}
	joined := commitAndJoin(t, ag, alice, bob, charlie)
	bg := joined[0]

	ag.proposals.AddProposal(&Proposal{
		Type:   ProposalTypeRemove,
		Remove: &RemoveProposal{Removed: ag.ownLeafIndex},
	}, bg.ownLeafIndex)

	if _, err := ag.Commit(alice.sig, alice.sig.PublicKey(), nil); err != nil {
		t.Errorf("Alice cannot commit while Bob's Remove(Alice) is stored (RFC 9420 §12.4 SHOULD include valid proposals): %v", err)
	}
}

// TestStoredSelfRemoveIsOmittedByCommitter checks that bob, who holds alice's Remove proposal for bob,
// commits without it. RFC 9420 §12.4 says the committer SHOULD leave out a proposal that makes the list
// invalid, and a Remove of the committer does (§12.2). So bob stays in the group and alice processes his
// Commit.
func TestStoredSelfRemoveIsOmittedByCommitter(t *testing.T) {
	alice := newDiagnosticMember(t, "Alice")
	bob := newDiagnosticMember(t, "Bob")
	ag := createDiagnosticGroup(t, alice)
	if _, err := ag.AddMember(bob.kp); err != nil {
		t.Fatalf("AddMember: %v", err)
	}
	bg := commitAndJoin(t, ag, alice, bob)[0]

	bg.proposals.AddProposal(&Proposal{
		Type:   ProposalTypeRemove,
		Remove: &RemoveProposal{Removed: bg.ownLeafIndex},
	}, ag.ownLeafIndex)

	staged, err := bg.Commit(bob.sig, bob.sig.PublicKey(), nil)
	if err != nil {
		t.Fatalf("Bob cannot commit while Alice's Remove(Bob) is stored (RFC 9420 §12.4): %v", err)
	}
	for _, p := range staged.proposals {
		if p.Type == ProposalTypeRemove {
			t.Fatal("the Commit carries a Remove, but a Remove of the committer must be omitted (RFC 9420 §12.2)")
		}
	}
	if err := bg.MergeCommit(staged); err != nil {
		t.Fatalf("MergeCommit by Bob: %v", err)
	}
	if err := ag.ProcessReceivedCommit(staged.AuthenticatedContent(), treesync.LeafIndex(bg.ownLeafIndex), ag.MyLeafEncryptionKey()); err != nil {
		t.Fatalf("Alice processing Bob's Commit: %v", err)
	}
	assertDiagnosticExportEqual(t, ag, bg)
}

// TestPathlessGCECommitFailsOnPathRule checks that a path-less GroupContextExtensions commit is refused by
// the RFC 9420 §12.4 path rule and not by another check that also returns ErrInvalidProposal, and that the
// refusal leaves the receiver state unchanged. TestCommitRequiresPathForGroupContextExtensions asserts only
// the sentinel error.
func TestPathlessGCECommitFailsOnPathRule(t *testing.T) {
	alice := newDiagnosticMember(t, "Alice")
	bob := newDiagnosticMember(t, "Bob")
	ag := createDiagnosticGroup(t, alice)
	if _, err := ag.AddMember(bob.kp); err != nil {
		t.Fatalf("AddMember: %v", err)
	}
	bg := commitAndJoin(t, ag, alice, bob)[0]

	forged := pathlessGCECommit(t, ag, alice.sig, pathRuleExtensions())
	before := groupStateFingerprint(t, bg)
	err := bg.ProcessReceivedCommit(forged, treesync.LeafIndex(ag.ownLeafIndex), bg.MyLeafEncryptionKey())
	if err == nil || !strings.Contains(err.Error(), "commit requires UpdatePath") {
		t.Fatalf("path-less GCE commit: err = %v, want the RFC 9420 §12.4 path rule (\"commit requires UpdatePath\")", err)
	}
	if after := groupStateFingerprint(t, bg); after != before {
		t.Errorf("path-less commit changed the receiver state:\nbefore: %s\nafter:  %s", before, after)
	}
}

// TestRejectedTagReasonAndFingerprintSensitivity checks two things. First, that the tampered-tag rejection
// really comes from the confirmation_tag check (the tests that only assert err != nil would also pass if another
// check failed first). Second, that the fingerprint used by the other tests does change when a commit is
// accepted, so an unchanged fingerprint means something.
func TestRejectedTagReasonAndFingerprintSensitivity(t *testing.T) {
	alice := newDiagnosticMember(t, "Alice")
	bob := newDiagnosticMember(t, "Bob")
	ag := createDiagnosticGroup(t, alice)
	if _, err := ag.AddMember(bob.kp); err != nil {
		t.Fatalf("AddMember: %v", err)
	}
	bg := commitAndJoin(t, ag, alice, bob)[0]

	staged, err := ag.Commit(alice.sig, alice.sig.PublicKey(), nil)
	if err != nil {
		t.Fatalf("SETUP: commit: %v", err)
	}
	legit := *staged.AuthenticatedContent()
	tampered := legit
	tampered.Auth.ConfirmationTag = append([]byte(nil), legit.Auth.ConfirmationTag...)
	tampered.Auth.ConfirmationTag[0] ^= 0x01
	sender := treesync.LeafIndex(ag.ownLeafIndex)

	before := groupStateFingerprint(t, bg)
	err = bg.ProcessReceivedCommit(&tampered, sender, bg.MyLeafEncryptionKey())
	if !errors.Is(err, ErrConfirmationTagMismatch) {
		t.Fatalf("tampered tag rejected for another reason: err = %v, want ErrConfirmationTagMismatch", err)
	}
	if groupStateFingerprint(t, bg) != before {
		t.Fatal("control failed: the rejected commit changed the fingerprint")
	}

	if err := bg.ProcessReceivedCommit(&legit, sender, bg.MyLeafEncryptionKey()); err != nil {
		t.Fatalf("legitimate commit: %v", err)
	}
	if groupStateFingerprint(t, bg) == before {
		t.Fatal("control failed: an accepted commit left the fingerprint unchanged, so the fingerprint is blind")
	}
	if err := ag.MergeCommit(staged); err != nil {
		t.Fatalf("MergeCommit by alice: %v", err)
	}
	assertDiagnosticExportEqual(t, ag, bg)
}

// TestMissingPSKRejectionReason checks that the rejection names the missing PSK. It is the same scenario as
// TestRejectedCommitMissingPSKLeavesStateUnchanged, but it checks the reason.
func TestMissingPSKRejectionReason(t *testing.T) {
	alice := newDiagnosticMember(t, "Alice")
	bob := newDiagnosticMember(t, "Bob")
	ag := createDiagnosticGroup(t, alice)
	if _, err := ag.AddMember(bob.kp); err != nil {
		t.Fatalf("AddMember: %v", err)
	}
	bg := commitAndJoin(t, ag, alice, bob)[0]

	pskID := []byte("psk-reason")
	ag.LoadPsk(pskID, bytes.Repeat([]byte{0x3c}, 32))
	pskProp := NewPreSharedKeyProposal(1, pskID)
	pskProp.PreSharedKey.PskID.Nonce = bytes.Repeat([]byte{0x22}, 32)
	ag.proposals.AddProposal(pskProp, ag.ownLeafIndex)
	staged, err := ag.Commit(alice.sig, alice.sig.PublicKey(), nil)
	if err != nil {
		t.Fatalf("SETUP: commit with PSK: %v", err)
	}

	err = bg.ProcessReceivedCommit(staged.AuthenticatedContent(), treesync.LeafIndex(ag.ownLeafIndex), bg.MyLeafEncryptionKey())
	if err == nil || !strings.Contains(err.Error(), "missing PSK") {
		t.Fatalf("commit with an unknown PSK: err = %v, want the missing PSK error", err)
	}
}

// TestRejectedCommitZeroesPathKeysItCreated checks the state that a rejected commit produced in memory. Bob
// starts with a non-nil path key map. decryptPathSecret stores the path private key derived from Alice's
// UpdatePath into the live map before mergeCommit checks the confirmation_tag. The rejection restores a copy and
// must zero the entries of the live map, so no key that the commit created survives in the discarded state.
func TestRejectedCommitZeroesPathKeysItCreated(t *testing.T) {
	alice := newDiagnosticMember(t, "Alice")
	bob := newDiagnosticMember(t, "Bob")
	ag := createDiagnosticGroup(t, alice)
	if _, err := ag.AddMember(bob.kp); err != nil {
		t.Fatalf("AddMember: %v", err)
	}
	bg := commitAndJoin(t, ag, alice, bob)[0]

	staged, err := ag.Commit(alice.sig, alice.sig.PublicKey(), nil)
	if err != nil {
		t.Fatalf("SETUP: commit: %v", err)
	}
	tampered := *staged.AuthenticatedContent()
	tampered.Auth.ConfirmationTag = append([]byte(nil), tampered.Auth.ConfirmationTag...)
	tampered.Auth.ConfirmationTag[0] ^= 0x01

	bg.pathNodePrivKeys = map[treesync.NodeIndex][]byte{}
	live := bg.pathNodePrivKeys
	if err := bg.ProcessReceivedCommit(&tampered, treesync.LeafIndex(ag.ownLeafIndex), bg.MyLeafEncryptionKey()); !errors.Is(err, ErrConfirmationTagMismatch) {
		t.Fatalf("tampered commit: err = %v, want ErrConfirmationTagMismatch", err)
	}

	leftover := 0
	for idx, key := range live {
		nonZero := false
		for _, b := range key {
			if b != 0 {
				nonZero = true
				break
			}
		}
		if nonZero {
			leftover++
			t.Errorf("path private key for node %d survives the rejected commit unzeroed (%d bytes) in the discarded state", idx, len(key))
		}
	}
	if leftover == 0 {
		t.Log("no unzeroed path private keys left behind")
	}
}

// TestRejectedCommitMissingPSKLeavesStateUnchanged checks a commit that fails late: the receiver lacks the
// external PSK, and collectPSKsFromProposals runs after the Add of the commit has already changed the tree and the
// member map. The rejected commit must leave every field unchanged, and the same commit must be accepted once
// the PSK is known.
func TestRejectedCommitMissingPSKLeavesStateUnchanged(t *testing.T) {
	alice := newDiagnosticMember(t, "Alice")
	bob := newDiagnosticMember(t, "Bob")
	charlie := newDiagnosticMember(t, "Charlie")
	ag := createDiagnosticGroup(t, alice)
	if _, err := ag.AddMember(bob.kp); err != nil {
		t.Fatalf("AddMember(bob): %v", err)
	}
	bg := commitAndJoin(t, ag, alice, bob)[0]

	// Alice adds Charlie and references an external PSK that only she holds.
	pskID := []byte("psk-missing")
	pskBytes := bytes.Repeat([]byte{0x5a}, 32)
	if _, err := ag.AddMember(charlie.kp); err != nil {
		t.Fatalf("AddMember(charlie): %v", err)
	}
	ag.LoadPsk(pskID, pskBytes)
	pskProp := NewPreSharedKeyProposal(1, pskID)
	pskProp.PreSharedKey.PskID.Nonce = bytes.Repeat([]byte{0x11}, 32)
	ag.proposals.AddProposal(pskProp, ag.ownLeafIndex)

	staged, err := ag.Commit(alice.sig, alice.sig.PublicKey(), nil)
	if err != nil {
		t.Fatalf("SETUP: commit with PSK proposal: %v", err)
	}
	ac := staged.AuthenticatedContent()
	sender := treesync.LeafIndex(ag.ownLeafIndex)

	before := groupStateFingerprint(t, bg)
	if err := bg.ProcessReceivedCommit(ac, sender, bg.MyLeafEncryptionKey()); err == nil {
		t.Fatal("commit referencing a PSK that the receiver lacks was accepted")
	}
	if after := groupStateFingerprint(t, bg); after != before {
		t.Errorf("rejected commit changed the receiver state:\nbefore: %s\nafter:  %s", before, after)
	}

	// The receiver learns the PSK. The same commit must now be accepted from the unchanged state.
	bg.LoadPsk(pskID, pskBytes)
	if err := bg.ProcessReceivedCommit(ac, sender, bg.MyLeafEncryptionKey()); err != nil {
		t.Fatalf("same commit refused after the receiver learned the PSK: %v", err)
	}
	if err := ag.MergeCommit(staged); err != nil {
		t.Fatalf("MergeCommit by alice: %v", err)
	}
	assertDiagnosticExportEqual(t, ag, bg)
	exchangeMessages(t, ag, alice, bg, bob)
}

// TestRejectedTagKeepsPendingSelfUpdate checks that a commit rejected for a flipped confirmation_tag keeps the
// pending SelfUpdate of the receiver (pendingUpdatePrivKey and a stored proposal). Every field that the commit
// could touch must match the state before the rejection.
func TestRejectedTagKeepsPendingSelfUpdate(t *testing.T) {
	alice := newDiagnosticMember(t, "Alice")
	bob := newDiagnosticMember(t, "Bob")
	ag := createDiagnosticGroup(t, alice)
	if _, err := ag.AddMember(bob.kp); err != nil {
		t.Fatalf("AddMember: %v", err)
	}
	bg := commitAndJoin(t, ag, alice, bob)[0]

	if _, err := bg.SelfUpdate(bob.sig); err != nil {
		t.Fatalf("SETUP: bob SelfUpdate: %v", err)
	}

	staged, err := ag.Commit(alice.sig, alice.sig.PublicKey(), nil)
	if err != nil {
		t.Fatalf("SETUP: alice commit: %v", err)
	}
	legit := *staged.AuthenticatedContent()
	tampered := legit
	tampered.Auth.ConfirmationTag = append([]byte(nil), legit.Auth.ConfirmationTag...)
	tampered.Auth.ConfirmationTag[0] ^= 0x01

	before := groupStateFingerprint(t, bg)
	sender := treesync.LeafIndex(ag.ownLeafIndex)
	if err := bg.ProcessReceivedCommit(&tampered, sender, bg.MyLeafEncryptionKey()); err == nil {
		t.Fatal("commit with a flipped confirmation_tag was accepted")
	}
	if after := groupStateFingerprint(t, bg); after != before {
		t.Errorf("rejected commit changed the receiver state:\nbefore: %s\nafter:  %s", before, after)
	}

	if err := bg.ProcessReceivedCommit(&legit, sender, bg.MyLeafEncryptionKey()); err != nil {
		t.Fatalf("legitimate commit refused after the rejection: %v", err)
	}
	if err := ag.MergeCommit(staged); err != nil {
		t.Fatalf("MergeCommit by alice: %v", err)
	}
	assertDiagnosticExportEqual(t, ag, bg)
}

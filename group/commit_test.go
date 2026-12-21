package group

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/thomas-vilte/mls-go/ciphersuite"
	"github.com/thomas-vilte/mls-go/credentials"
	"github.com/thomas-vilte/mls-go/extensions"
	"github.com/thomas-vilte/mls-go/framing"
	"github.com/thomas-vilte/mls-go/internal/tls"
	"github.com/thomas-vilte/mls-go/keypackages"
	"github.com/thomas-vilte/mls-go/schedule"
	"github.com/thomas-vilte/mls-go/treesync"
)

// pathRuleExtensions returns the GroupContextExtensions payload used by the path rule tests. The type must
// be one the library can process, because a joiner refuses a GroupContext extension it does not support
// (RFC 9420 §13.4). application_id (0x0001) is one of them.
func pathRuleExtensions() []Extension {
	return []Extension{{Type: 0x0001, Data: []byte("path-rule")}}
}

// TestCommitRequiresPathForGroupContextExtensions checks the path rule of RFC 9420 §12.4: a Commit must carry
// an UpdatePath unless it covers at least one proposal and every proposal is add, psk or reinit. A
// GroupContextExtensions proposal requires a path, so:
//   - a receiver rejects a Commit with a GroupContextExtensions proposal and no path, even when the
//     signature and the confirmation_tag are valid, and it accepts the same change with a path;
//   - a sole-member group that commits a GroupContextExtensions proposal generates a path, and the
//     member it adds in that Commit joins and then follows the group.
func TestCommitRequiresPathForGroupContextExtensions(t *testing.T) {
	t.Run("receiver/gce_commit_without_path_is_rejected", func(t *testing.T) {
		alice, bob, alicePriv, _ := setupTwoMemberGroup(t)
		sigPriv := ciphersuite.NewSignaturePrivateKey(alicePriv.SignatureKey)

		forged := pathlessGCECommit(t, alice, sigPriv, pathRuleExtensions())
		epochBefore := bob.Epoch()

		err := bob.ProcessReceivedCommit(forged, treesync.LeafIndex(alice.ownLeafIndex), bob.MyLeafEncryptionKey())
		if !errors.Is(err, ErrInvalidProposal) {
			t.Fatalf("GCE commit without UpdatePath: err = %v, want ErrInvalidProposal (RFC 9420 §12.4)", err)
		}
		if bob.Epoch() != epochBefore {
			t.Fatalf("epoch after rejected commit = %d, want %d", bob.Epoch().AsUint64(), epochBefore.AsUint64())
		}
	})

	// Control: the same GroupContextExtensions change, generated normally with its UpdatePath, is accepted.
	t.Run("receiver/gce_commit_with_path_is_accepted", func(t *testing.T) {
		alice, bob, alicePriv, _ := setupTwoMemberGroup(t)
		sigPriv := ciphersuite.NewSignaturePrivateKey(alicePriv.SignatureKey)

		alice.proposals.AddProposal(NewGroupContextExtensionsProposal(pathRuleExtensions()), alice.ownLeafIndex)
		staged, err := alice.Commit(sigPriv, sigPriv.PublicKey(), nil)
		if err != nil {
			t.Fatalf("SETUP: creating GCE commit: %v", err)
		}
		if staged.commit == nil || staged.commit.Path == nil {
			t.Fatal("SETUP: GCE commit has no UpdatePath")
		}
		if err := alice.MergeCommit(staged); err != nil {
			t.Fatalf("MergeCommit: %v", err)
		}
		if err := bob.ProcessReceivedCommit(staged.AuthenticatedContent(), treesync.LeafIndex(alice.ownLeafIndex), bob.MyLeafEncryptionKey()); err != nil {
			t.Fatalf("GCE commit with UpdatePath rejected: %v", err)
		}
		if !bytes.Equal(alice.EpochAuthenticator(), bob.EpochAuthenticator()) {
			t.Fatal("epoch authenticators differ after the GCE commit")
		}
	})

	t.Run("sole_member/gce_commit_generates_path_and_other_member_accepts", func(t *testing.T) {
		aliceGroup, alicePriv := newSingleMemberGroup(t, "Alice")
		sigPriv := ciphersuite.NewSignaturePrivateKey(alicePriv.SignatureKey)

		// Alice adds Bob and changes the GroupContext in the same Commit. The Add alone would not need
		// a path; the GroupContextExtensions proposal does.
		bobCred, _, err := credentials.GenerateCredentialWithKey([]byte("Bob"))
		if err != nil {
			t.Fatalf("GenerateCredentialWithKey(Bob): %v", err)
		}
		bobKP, bobPriv, err := keypackages.Generate(bobCred, keypackages.MLS128DHKEMP256)
		if err != nil {
			t.Fatalf("Generate KeyPackage(Bob): %v", err)
		}
		if _, err := aliceGroup.AddMember(bobKP); err != nil {
			t.Fatalf("AddMember(Bob): %v", err)
		}
		aliceGroup.proposals.AddProposal(NewGroupContextExtensionsProposal(pathRuleExtensions()), aliceGroup.ownLeafIndex)

		staged, err := aliceGroup.Commit(sigPriv, sigPriv.PublicKey(), nil)
		if err != nil {
			t.Fatalf("Commit(sole member, Add + GCE): %v", err)
		}
		if staged.commit == nil || staged.commit.Path == nil {
			t.Fatal("sole member commit covering a GroupContextExtensions proposal was generated with no UpdatePath (RFC 9420 §12.4)")
		}
		if err := aliceGroup.MergeCommit(staged); err != nil {
			t.Fatalf("MergeCommit(sole member): %v", err)
		}

		welcome, err := aliceGroup.CreateWelcomeWithOpts(
			[]*keypackages.KeyPackage{bobKP},
			sigPriv,
			WithJoinerSecret(staged.JoinerSecret()),
			WithStagedCommit(staged),
		)
		if err != nil {
			t.Fatalf("CreateWelcome: %v", err)
		}
		bobGroup, err := JoinFromWelcome(welcome, bobKP, bobPriv, nil)
		if err != nil {
			t.Fatalf("JoinFromWelcome: %v", err)
		}
		if !bytes.Equal(aliceGroup.EpochAuthenticator(), bobGroup.EpochAuthenticator()) {
			t.Fatal("Bob joined with an epoch authenticator different from Alice's")
		}

		// Bob must also accept a later Commit from Alice, which exercises the tree that the
		// sole-member UpdatePath produced.
		next, err := aliceGroup.Commit(sigPriv, sigPriv.PublicKey(), nil)
		if err != nil {
			t.Fatalf("Commit(next epoch): %v", err)
		}
		if err := aliceGroup.MergeCommit(next); err != nil {
			t.Fatalf("MergeCommit(next epoch): %v", err)
		}
		if err := bobGroup.ProcessReceivedCommit(next.AuthenticatedContent(), treesync.LeafIndex(aliceGroup.ownLeafIndex), bobGroup.MyLeafEncryptionKey()); err != nil {
			t.Fatalf("Bob rejected Alice's next commit: %v", err)
		}
		if !bytes.Equal(aliceGroup.EpochAuthenticator(), bobGroup.EpochAuthenticator()) {
			t.Fatal("epoch authenticators differ after Alice's next commit")
		}
	})

	// A GroupContextExtensions proposal alone, with no Add: the sole member's UpdatePath has no
	// parent nodes to encrypt to, and the new extensions must still take effect after the merge.
	t.Run("sole_member/gce_only_commit_generates_path", func(t *testing.T) {
		aliceGroup, alicePriv := newSingleMemberGroup(t, "Alice")
		sigPriv := ciphersuite.NewSignaturePrivateKey(alicePriv.SignatureKey)

		aliceGroup.proposals.AddProposal(NewGroupContextExtensionsProposal(pathRuleExtensions()), aliceGroup.ownLeafIndex)
		staged, err := aliceGroup.Commit(sigPriv, sigPriv.PublicKey(), nil)
		if err != nil {
			t.Fatalf("Commit(sole member, GCE only): %v", err)
		}
		if staged.commit == nil || staged.commit.Path == nil {
			t.Fatal("sole member GCE-only commit was generated with no UpdatePath (RFC 9420 §12.4)")
		}
		if err := aliceGroup.MergeCommit(staged); err != nil {
			t.Fatalf("MergeCommit(sole member, GCE only): %v", err)
		}
		exts := aliceGroup.GroupContext().Extensions
		if len(exts) != 1 || exts[0].Type != 0x0001 || !bytes.Equal(exts[0].Data, []byte("path-rule")) {
			t.Fatalf("GroupContext extensions after GCE commit = %v, want the proposed application_id extension", exts)
		}
	})

	t.Run("sole_member/empty_commit_generates_path", func(t *testing.T) {
		aliceGroup, alicePriv := newSingleMemberGroup(t, "Alice")
		sigPriv := ciphersuite.NewSignaturePrivateKey(alicePriv.SignatureKey)

		// RFC 9420 §12.4: a Commit that covers no proposal must carry a path, even with one member.
		staged, err := aliceGroup.Commit(sigPriv, sigPriv.PublicKey(), nil)
		if err != nil {
			t.Fatalf("Commit(sole member, empty): %v", err)
		}
		if staged.commit == nil || staged.commit.Path == nil {
			t.Fatal("sole member empty commit was generated with no UpdatePath (RFC 9420 §12.4)")
		}
		if err := aliceGroup.MergeCommit(staged); err != nil {
			t.Fatalf("MergeCommit(sole member, empty): %v", err)
		}
	})
}

// pathlessGCECommit has committer build a Commit whose only proposal is a GroupContextExtensions
// proposal, carried by value, with the path field absent. Everything the receiver checks apart from the
// path is valid: the signature, the confirmed transcript hash and the confirmation_tag. They are computed
// as CommitWithContext does, with commit_secret set to zero when there is no path (RFC 9420 §12.4.1).
// The tree does not change, so the new tree_hash is the committer's current one.
func pathlessGCECommit(t *testing.T, committer *Group, sigPriv *ciphersuite.SignaturePrivateKey, exts []Extension) *framing.AuthenticatedContent {
	t.Helper()
	cs := committer.cipherSuite

	commit := &Commit{Proposals: []ProposalOrRef{{Proposal: NewGroupContextExtensionsProposal(exts)}}}
	ac := &framing.AuthenticatedContent{
		WireFormat: framing.WireFormatPublicMessage,
		Content: framing.FramedContent{
			GroupID: committer.groupID.AsSlice(),
			Epoch:   committer.epoch.AsUint64(),
			Sender:  framing.Sender{Type: framing.SenderTypeMember, LeafIndex: uint32(committer.ownLeafIndex)},
			Body:    framing.CommitBody{Data: commit.Marshal()},
		},
		GroupContext: committer.groupContext.Marshal(),
	}
	sig, err := ciphersuite.SignWithLabel(sigPriv, "FramedContentTBS", ac.MarshalTBS())
	if err != nil {
		t.Fatalf("SignWithLabel(forged GCE commit): %v", err)
	}
	ac.Auth.Signature = sig

	cthi, err := framing.NewConfirmedTranscriptHashInput(ac)
	if err != nil {
		t.Fatalf("NewConfirmedTranscriptHashInput(forged GCE commit): %v", err)
	}
	confirmedHash, err := cthi.Compute(cs, committer.interimTranscriptHash)
	if err != nil {
		t.Fatalf("confirmed transcript hash (forged GCE commit): %v", err)
	}

	newGC := &GroupContext{
		Version:                 committer.groupContext.Version,
		CipherSuite:             committer.groupContext.CipherSuite,
		GroupID:                 committer.groupContext.GroupID,
		Epoch:                   NewGroupEpoch(committer.epoch.AsUint64() + 1),
		TreeHash:                committer.ratchetTree.TreeHash(),
		ConfirmedTranscriptHash: confirmedHash,
		Extensions:              exts,
	}
	newGCBytes := newGC.Marshal()
	ks := schedule.NewKeySchedule(cs, committer.epochSecrets.InitSecret.Clone())
	ks.SetCommitSecret(ciphersuite.ZeroSecretCS(cs))
	if _, err := ks.ComputeJoinerSecret(newGCBytes); err != nil {
		t.Fatalf("ComputeJoinerSecret(forged GCE commit): %v", err)
	}
	if _, err := ks.ComputePskSecret(nil); err != nil {
		t.Fatalf("ComputePskSecret(forged GCE commit): %v", err)
	}
	if _, err := ks.ComputeEpochSecret(newGCBytes); err != nil {
		t.Fatalf("ComputeEpochSecret(forged GCE commit): %v", err)
	}
	epochSecrets, err := ks.DeriveEpochSecrets()
	if err != nil {
		t.Fatalf("DeriveEpochSecrets(forged GCE commit): %v", err)
	}
	ac.Auth.ConfirmationTag = schedule.ComputeConfirmationTag(cs, epochSecrets.ConfirmationKey.AsSlice(), confirmedHash)
	return ac
}

// TestPathlessGCECommitRefusalNamesPathRule checks that a path-less GroupContextExtensions Commit is
// refused by the path rule (RFC 9420 §12.4), not by another check that also returns ErrInvalidProposal.
func TestPathlessGCECommitRefusalNamesPathRule(t *testing.T) {
	alice := newJoinTestMember(t, "Alice")
	bob := newJoinTestMember(t, "Bob")
	ag := createJoinTestGroup(t, alice)
	if _, err := ag.AddMember(bob.kp); err != nil {
		t.Fatalf("AddMember: %v", err)
	}
	bg := joinThroughWelcome(t, ag, alice, bob)[0]

	forged := pathlessGCECommit(t, ag, alice.sig, pathRuleExtensions())
	err := bg.ProcessReceivedCommit(forged, treesync.LeafIndex(ag.ownLeafIndex), bg.MyLeafEncryptionKey())
	if err == nil || !strings.Contains(err.Error(), "commit requires UpdatePath") {
		t.Fatalf("path-less GCE commit: err = %v, want the RFC 9420 §12.4 path rule (\"commit requires UpdatePath\")", err)
	}
}

// TestCommitRejectsPSKsOutsideProposals checks that every Commit entry point refuses PSKs passed as an
// argument and leaves the group untouched. RFC 9420 §8.4 lets a PSK enter the key schedule only through
// a PreSharedKey proposal of the Commit; mixing it into the committer's psk_secret alone made the
// committer advance while every other member rejected the Commit.
func TestCommitRejectsPSKsOutsideProposals(t *testing.T) {
	alice, _, alicePriv, _ := setupTwoMemberGroup(t)
	sig := ciphersuite.NewSignaturePrivateKey(alicePriv.SignatureKey)
	ext := []schedule.Psk{{
		PskType:  schedule.PskTypeExternal,
		PskID:    []byte("x"),
		PskNonce: make([]byte, alice.cipherSuite.HashLength()),
		Psk:      bytes.Repeat([]byte{7}, 32),
	}}

	calls := map[string]func() (*StagedCommit, error){
		"Commit": func() (*StagedCommit, error) {
			return alice.Commit(sig, sig.PublicKey(), ext)
		},
		"CommitWithFormat": func() (*StagedCommit, error) {
			return alice.CommitWithFormat(sig, sig.PublicKey(), ext, framing.WireFormatPublicMessage)
		},
		"CommitWithContext": func() (*StagedCommit, error) {
			return alice.CommitWithContext(context.Background(), sig, sig.PublicKey(), ext, framing.WireFormatPublicMessage)
		},
	}
	for name, call := range calls {
		t.Run(name, func(t *testing.T) {
			epoch := alice.Epoch().AsUint64()
			if _, err := call(); !errors.Is(err, ErrInvalidProposal) {
				t.Fatalf("err = %v, want ErrInvalidProposal", err)
			}
			if alice.Epoch().AsUint64() != epoch || alice.pendingCommit != nil {
				t.Fatalf("the refused Commit changed the group: epoch %d, pending commit %v",
					alice.Epoch().AsUint64(), alice.pendingCommit != nil)
			}
		})
	}
}

// TestCommitMixesPSKsFromProposals checks that a PSK committed through a PreSharedKey proposal still
// reaches the other members, which is the supported way to commit with a PSK.
func TestCommitMixesPSKsFromProposals(t *testing.T) {
	alice, bob, alicePriv, _ := setupTwoMemberGroup(t)
	sig := ciphersuite.NewSignaturePrivateKey(alicePriv.SignatureKey)
	nonce := make([]byte, alice.cipherSuite.HashLength())
	if _, err := rand.Read(nonce); err != nil {
		t.Fatal(err)
	}
	value := bytes.Repeat([]byte{7}, 32)

	alice.LoadPsk([]byte("x"), value)
	bob.LoadPsk([]byte("x"), value)
	psk := NewPreSharedKeyProposal(uint8(schedule.PskTypeExternal), []byte("x"))
	psk.PreSharedKey.PskID.Nonce = nonce
	alice.proposals.AddProposal(psk, alice.ownLeafIndex)

	sc, err := alice.Commit(sig, sig.PublicKey(), nil)
	if err != nil {
		t.Fatalf("Commit with a PreSharedKey proposal: %v", err)
	}
	if len(sc.PskIDs()) != 1 {
		t.Fatalf("Commit names %d PSKs, want 1", len(sc.PskIDs()))
	}
	if err := receiveCommit(bob, alice, sc); err != nil {
		t.Fatalf("bob ProcessReceivedCommit: %v", err)
	}
}

// receiveCommitFrom has receiver process the Commit ac, which the member at leaf sender created.
func receiveCommitFrom(t *testing.T, receiver *Group, name string, ac *framing.AuthenticatedContent, sender LeafNodeIndex) {
	t.Helper()
	if err := receiver.ProcessReceivedCommit(ac, treesync.LeafIndex(sender), receiver.MyLeafEncryptionKey()); err != nil {
		t.Fatalf("%s processing the Commit of leaf %d: %v", name, sender, err)
	}
}

// TestCommitOmitsRemoveOfCommitterSentByOther checks that a Commit leaves out a Remove of its own committer
// that another member sent. RFC 9420 §12.4 says the committer SHOULD include the valid stored proposals as
// long as the list stays valid, and §12.2 makes a list invalid when it removes the committer. Bob's Remove of
// alice is stored at alice next to a valid Remove of bob sent by charlie. Alice's Commit must leave out Bob's
// Remove and commit Charlie's, and charlie must follow it.
func TestCommitOmitsRemoveOfCommitterSentByOther(t *testing.T) {
	alice := newJoinTestMember(t, "Alice")
	bob := newJoinTestMember(t, "Bob")
	charlie := newJoinTestMember(t, "Charlie")
	ag := createJoinTestGroup(t, alice)
	for _, u := range []joinTestMember{bob, charlie} {
		if _, err := ag.AddMember(u.kp); err != nil {
			t.Fatalf("AddMember(%s): %v", u.name, err)
		}
	}
	joined := joinThroughWelcome(t, ag, alice, bob, charlie)
	bg, cg := joined[0], joined[1]

	ag.proposals.AddProposal(&Proposal{
		Type:   ProposalTypeRemove,
		Remove: &RemoveProposal{Removed: ag.ownLeafIndex},
	}, bg.ownLeafIndex)
	ag.proposals.AddProposal(&Proposal{
		Type:   ProposalTypeRemove,
		Remove: &RemoveProposal{Removed: bg.ownLeafIndex},
	}, cg.ownLeafIndex)

	staged, err := ag.Commit(alice.sig, alice.sig.PublicKey(), nil)
	if err != nil {
		t.Fatalf("Alice cannot commit while Bob's Remove(Alice) is stored (RFC 9420 §12.4): %v", err)
	}
	var removed []LeafNodeIndex
	for _, p := range staged.proposals {
		if p.Type == ProposalTypeRemove {
			removed = append(removed, p.Remove.Removed)
		}
	}
	if len(removed) != 1 || removed[0] != bg.ownLeafIndex {
		t.Fatalf("removals in the Commit = %v, want only leaf %d (Bob): Bob's Remove of the committer must be left out (RFC 9420 §12.2)",
			removed, bg.ownLeafIndex)
	}
	ac := staged.AuthenticatedContent()
	if err := ag.MergeCommit(staged); err != nil {
		t.Fatalf("MergeCommit: %v", err)
	}
	receiveCommitFrom(t, cg, "Charlie", ac, ag.ownLeafIndex)
	assertSameExport(t, ag, cg)
}

// forgedCommitWithExtra returns the commit of base with extra appended to its proposal list, re-signed
// with sigKey. The UpdatePath stays the one of base. The receiver checks the proposal list before it
// processes the path, so the forged list does not have to match the path.
func forgedCommitWithExtra(t *testing.T, base *StagedCommit, extra ProposalOrRef, sigKey *ciphersuite.SignaturePrivateKey) *framing.AuthenticatedContent {
	t.Helper()
	body, ok := base.authenticatedContent.Content.Body.(framing.CommitBody)
	if !ok {
		t.Fatal("base commit has no commit body")
	}
	commit, err := UnmarshalCommit(body.Data)
	if err != nil {
		t.Fatalf("UnmarshalCommit(base): %v", err)
	}
	commit.Proposals = append(commit.Proposals, extra)
	forged := *base.authenticatedContent
	forged.Content.Body = framing.CommitBody{Data: commit.Marshal()}
	sig, err := ciphersuite.SignWithLabel(sigKey, "FramedContentTBS", forged.MarshalTBS())
	if err != nil {
		t.Fatalf("re-signing the forged commit: %v", err)
	}
	forged.Auth.Signature = sig
	return &forged
}

// TestCommitWithCommitterOwnUpdateIsInvalid checks that the proposal list of a commit is invalid if it
// contains an Update generated by the committer (RFC 9420 §12.2). That holds for an Update sent by value and for
// one sent by reference, when the committer builds the commit and when another member receives it. An Update from
// another member, sent by reference, is still accepted.
func TestCommitWithCommitterOwnUpdateIsInvalid(t *testing.T) {
	t.Run("generation/own_update_by_value_refused", func(t *testing.T) {
		m := newUpdateProposalTestMembers(t)
		if _, err := m.bobGroup.SelfUpdate(m.bob.sigPriv); err != nil {
			t.Fatalf("SelfUpdate(bob): %v", err)
		}
		_, err := m.bobGroup.Commit(m.bob.sigPriv, m.bob.sigPub, nil)
		if !errors.Is(err, ErrInvalidProposal) || !strings.Contains(err.Error(), "generated by the committer") {
			t.Fatalf("Commit(bob) with his own Update by value: err = %v, want ErrInvalidProposal (generated by the committer)", err)
		}
	})

	t.Run("generation/own_update_by_reference_refused", func(t *testing.T) {
		m := newUpdateProposalTestMembers(t)
		update, pm := newSignedUpdateMessage(t, m.bobGroup, m.bob.sigPriv)
		m.bobGroup.RegisterProposalRef(update, publicMessageProposalRef(pm, m.bobGroup.cipherSuite))

		_, err := m.bobGroup.Commit(m.bob.sigPriv, m.bob.sigPub, nil)
		if !errors.Is(err, ErrInvalidProposal) || !strings.Contains(err.Error(), "generated by the committer") {
			t.Fatalf("Commit(bob) with his own Update by reference: err = %v, want ErrInvalidProposal (generated by the committer)", err)
		}
	})

	t.Run("reception/own_update_by_value_refused", func(t *testing.T) {
		m := newUpdateProposalTestMembers(t)
		update, err := m.bobGroup.SelfUpdate(m.bob.sigPriv)
		if err != nil {
			t.Fatalf("SelfUpdate(bob): %v", err)
		}
		// The honest API refuses to build this commit, so the base is the empty commit of bob, and the
		// Update is appended by hand. The base is built after bob's store is cleared.
		m.bobGroup.ClearProposals()
		base, err := m.bobGroup.Commit(m.bob.sigPriv, m.bob.sigPub, nil)
		if err != nil {
			t.Fatalf("Commit(bob, empty base): %v", err)
		}
		forged := forgedCommitWithExtra(t, base, ProposalOrRef{Proposal: update}, m.bob.sigPriv)

		err = m.aliceGroup.ProcessReceivedCommit(forged, treesync.LeafIndex(m.bobGroup.ownLeafIndex), m.aliceGroup.myLeafEncryptionKey)
		if !errors.Is(err, ErrInvalidProposal) {
			t.Fatalf("alice.ProcessReceivedCommit(bob's commit with his own Update by value): err = %v, want ErrInvalidProposal", err)
		}
		if got := m.aliceGroup.epoch.AsUint64(); got != 1 {
			t.Fatalf("refused commit advanced alice to epoch %d, want 1", got)
		}
	})

	t.Run("reception/own_update_by_reference_refused", func(t *testing.T) {
		m := newUpdateProposalTestMembers(t)
		update, pm := newSignedUpdateMessage(t, m.bobGroup, m.bob.sigPriv)
		for _, g := range []*Group{m.aliceGroup, m.charlieGroup} {
			if err := g.ProcessPublicMessage(pm); err != nil {
				t.Fatalf("ProcessPublicMessage(bob update): %v", err)
			}
		}
		ref := publicMessageProposalRef(pm, m.bobGroup.cipherSuite)
		m.bobGroup.RegisterProposalRef(update, ref)
		m.bobGroup.ClearProposals()
		base, err := m.bobGroup.Commit(m.bob.sigPriv, m.bob.sigPub, nil)
		if err != nil {
			t.Fatalf("Commit(bob, empty base): %v", err)
		}
		forged := forgedCommitWithExtra(t, base, ProposalOrRef{ProposalRef: ref}, m.bob.sigPriv)

		err = m.aliceGroup.ProcessReceivedCommit(forged, treesync.LeafIndex(m.bobGroup.ownLeafIndex), m.aliceGroup.myLeafEncryptionKey)
		if !errors.Is(err, ErrInvalidProposal) || !strings.Contains(err.Error(), "generated by the committer") {
			t.Fatalf("alice.ProcessReceivedCommit(bob's commit with his own Update by reference): err = %v, want ErrInvalidProposal (generated by the committer)", err)
		}
		if got := m.aliceGroup.epoch.AsUint64(); got != 1 {
			t.Fatalf("refused commit advanced alice to epoch %d, want 1", got)
		}
	})

	t.Run("control/other_member_update_by_reference_accepted", func(t *testing.T) {
		m := newUpdateProposalTestMembers(t)
		_, pm := newSignedUpdateMessage(t, m.aliceGroup, m.alice.sigPriv)
		for _, g := range []*Group{m.bobGroup, m.charlieGroup} {
			if err := g.ProcessPublicMessage(pm); err != nil {
				t.Fatalf("ProcessPublicMessage(alice update): %v", err)
			}
		}
		sc, err := m.bobGroup.Commit(m.bob.sigPriv, m.bob.sigPub, nil)
		if err != nil {
			t.Fatalf("Commit(bob) with alice's Update by reference: %v", err)
		}
		if err := m.charlieGroup.ProcessReceivedCommit(sc.authenticatedContent, treesync.LeafIndex(m.bobGroup.ownLeafIndex), m.charlieGroup.myLeafEncryptionKey); err != nil {
			t.Fatalf("charlie.ProcessReceivedCommit(bob's commit with alice's Update by reference): %v", err)
		}
	})
}

// TestCommitCannotRemoveItsCommitter checks that a Commit must not remove its own committer (RFC 9420
// §12.2). Such a list is invalid, so the committer cannot create the Commit and a receiver rejects it. A
// member that leaves is removed by a Remove proposal that another member commits (see Client.LeaveGroup), so:
//   - the committer cannot create a Commit that removes its own leaf;
//   - a receiver rejects a Commit with a Remove of its committer, even when the signature and the
//     confirmation_tag match the tree that the removal produces, and the group is left unchanged.
func TestCommitCannotRemoveItsCommitter(t *testing.T) {
	t.Run("committer/commit_removing_own_leaf_is_refused", func(t *testing.T) {
		_, bob, _, bobPriv := setupTwoMemberGroup(t)
		sigPriv := ciphersuite.NewSignaturePrivateKey(bobPriv.SignatureKey)

		if _, err := bob.RemoveMember(bob.ownLeafIndex); err != nil {
			t.Fatalf("SETUP: RemoveMember(own leaf): %v", err)
		}
		epochBefore := bob.Epoch()
		staged, err := bob.Commit(sigPriv, sigPriv.PublicKey(), nil)
		if !errors.Is(err, ErrInvalidProposal) {
			t.Fatalf("Commit that removes the committer: err = %v, want ErrInvalidProposal (RFC 9420 §12.2)", err)
		}
		if staged != nil {
			t.Fatal("Commit that removes the committer returned a StagedCommit")
		}
		if bob.Epoch() != epochBefore {
			t.Fatalf("epoch after refused commit = %d, want %d", bob.Epoch().AsUint64(), epochBefore.AsUint64())
		}
	})

	t.Run("receiver/commit_removing_its_committer_is_rejected", func(t *testing.T) {
		alice, bob, _, bobPriv := setupTwoMemberGroup(t)
		sigPriv := ciphersuite.NewSignaturePrivateKey(bobPriv.SignatureKey)

		forged := selfRemoveCommit(t, bob, sigPriv)
		epochBefore := alice.Epoch()
		err := alice.ProcessReceivedCommit(forged, treesync.LeafIndex(bob.ownLeafIndex), alice.MyLeafEncryptionKey())
		if !errors.Is(err, ErrInvalidProposal) {
			t.Fatalf("Commit removing its committer: err = %v, want ErrInvalidProposal (RFC 9420 §12.2)", err)
		}
		if alice.Epoch() != epochBefore {
			t.Fatalf("epoch after rejected commit = %d, want %d", alice.Epoch().AsUint64(), epochBefore.AsUint64())
		}
	})
}

// selfRemoveCommit has committer build a Commit whose only proposal is a Remove of the committer's own
// leaf, carried by value, with the path field absent. The signature and the confirmation_tag are computed
// for the tree that the removal produces, the way a receiver builds it: the direct path of the removed leaf
// is blanked and the trailing blank leaves are truncated. A receiver can therefore refuse the Commit only
// because of the Remove itself (RFC 9420 §12.2).
func selfRemoveCommit(t *testing.T, committer *Group, sigPriv *ciphersuite.SignaturePrivateKey) *framing.AuthenticatedContent {
	t.Helper()
	cs := committer.cipherSuite

	commit := &Commit{Proposals: []ProposalOrRef{{Proposal: NewRemoveProposal(committer.ownLeafIndex)}}}
	ac := &framing.AuthenticatedContent{
		WireFormat: framing.WireFormatPublicMessage,
		Content: framing.FramedContent{
			GroupID: committer.groupID.AsSlice(),
			Epoch:   committer.epoch.AsUint64(),
			Sender:  framing.Sender{Type: framing.SenderTypeMember, LeafIndex: uint32(committer.ownLeafIndex)},
			Body:    framing.CommitBody{Data: commit.Marshal()},
		},
		GroupContext: committer.groupContext.Marshal(),
	}
	sig, err := ciphersuite.SignWithLabel(sigPriv, "FramedContentTBS", ac.MarshalTBS())
	if err != nil {
		t.Fatalf("SignWithLabel(self-remove commit): %v", err)
	}
	ac.Auth.Signature = sig

	cthi, err := framing.NewConfirmedTranscriptHashInput(ac)
	if err != nil {
		t.Fatalf("NewConfirmedTranscriptHashInput(self-remove commit): %v", err)
	}
	confirmedHash, err := cthi.Compute(cs, committer.interimTranscriptHash)
	if err != nil {
		t.Fatalf("confirmed transcript hash (self-remove commit): %v", err)
	}

	// The tree after the removal, built as processReceivedCommit builds it.
	treeAfter := committer.ratchetTree.Clone()
	for _, nodeIdx := range treeAfter.DirectPath(treesync.LeafIndex(committer.ownLeafIndex)) {
		treeAfter.BlankNode(nodeIdx)
	}
	treeAfter.TruncateTrailingBlanks()

	newGC := &GroupContext{
		Version:                 committer.groupContext.Version,
		CipherSuite:             committer.groupContext.CipherSuite,
		GroupID:                 committer.groupContext.GroupID,
		Epoch:                   NewGroupEpoch(committer.epoch.AsUint64() + 1),
		TreeHash:                treeAfter.TreeHash(),
		ConfirmedTranscriptHash: confirmedHash,
		Extensions:              committer.groupContext.Extensions,
	}
	newGCBytes := newGC.Marshal()
	ks := schedule.NewKeySchedule(cs, committer.epochSecrets.InitSecret.Clone())
	ks.SetCommitSecret(ciphersuite.ZeroSecretCS(cs))
	if _, err := ks.ComputeJoinerSecret(newGCBytes); err != nil {
		t.Fatalf("ComputeJoinerSecret(self-remove commit): %v", err)
	}
	if _, err := ks.ComputePskSecret(nil); err != nil {
		t.Fatalf("ComputePskSecret(self-remove commit): %v", err)
	}
	if _, err := ks.ComputeEpochSecret(newGCBytes); err != nil {
		t.Fatalf("ComputeEpochSecret(self-remove commit): %v", err)
	}
	epochSecrets, err := ks.DeriveEpochSecrets()
	if err != nil {
		t.Fatalf("DeriveEpochSecrets(self-remove commit): %v", err)
	}
	ac.Auth.ConfirmationTag = schedule.ComputeConfirmationTag(cs, epochSecrets.ConfirmationKey.AsSlice(), confirmedHash)
	return ac
}

// newSignedUpdateMessage has the member of g create an Update with SelfUpdate and sign it as a
// PublicMessage. It returns the proposal and the parsed message.
func newSignedUpdateMessage(t *testing.T, g *Group, sig *ciphersuite.SignaturePrivateKey) (*Proposal, *framing.PublicMessage) {
	t.Helper()
	update, err := g.SelfUpdate(sig)
	if err != nil {
		t.Fatalf("SelfUpdate: %v", err)
	}
	raw, err := g.SignProposalAsPublicMessage(update, sig)
	if err != nil {
		t.Fatalf("SignProposalAsPublicMessage: %v", err)
	}
	msg, err := framing.UnmarshalMLSMessage(raw)
	if err != nil {
		t.Fatalf("UnmarshalMLSMessage: %v", err)
	}
	pm, ok := msg.AsPublic()
	if !ok {
		t.Fatal("update is not a PublicMessage")
	}
	return update, pm
}

// publicMessageProposalRef returns the ProposalRef of a proposal received as pm, computed as the receivers do.
func publicMessageProposalRef(pm *framing.PublicMessage, cs ciphersuite.CipherSuite) []byte {
	ac := &framing.AuthenticatedContent{WireFormat: framing.WireFormatPublicMessage, Content: pm.Content, Auth: pm.Auth}
	return ComputeProposalRef(ac.Marshal(), cs)
}

// TestCommitRejectsCommitterUpdateByReference checks that a commit cannot
// include an Update generated by its own committer, even by reference.
// An Update from another member remains valid when included by reference.
func TestCommitRejectsCommitterUpdateByReference(t *testing.T) {
	t.Run("reject/committer_refuses_own_update_by_reference", func(t *testing.T) {
		m := newUpdateProposalTestMembers(t)
		update, pm := newSignedUpdateMessage(t, m.bobGroup, m.bob.sigPriv)
		for _, g := range []*Group{m.aliceGroup, m.charlieGroup} {
			if err := g.ProcessPublicMessage(pm); err != nil {
				t.Fatalf("ProcessPublicMessage(bob update): %v", err)
			}
		}
		m.bobGroup.RegisterProposalRef(update, publicMessageProposalRef(pm, m.bobGroup.cipherSuite))

		_, err := m.bobGroup.Commit(m.bob.sigPriv, m.bob.sigPub, nil)
		if !errors.Is(err, ErrInvalidProposal) || !strings.Contains(err.Error(), "generated by the committer") {
			t.Fatalf("Commit(bob) with his own Update by reference: err = %v, want ErrInvalidProposal", err)
		}
	})

	// The honest API refuses to build this commit, so the test builds it by hand: bob's empty commit
	// with the reference appended and re-signed. alice's proposal filter runs before the UpdatePath is
	// processed, so the path does not have to match the tree.
	t.Run("reject/receiver_refuses_commit_with_own_update_by_reference", func(t *testing.T) {
		m := newUpdateProposalTestMembers(t)
		update, pm := newSignedUpdateMessage(t, m.bobGroup, m.bob.sigPriv)
		for _, g := range []*Group{m.aliceGroup, m.charlieGroup} {
			if err := g.ProcessPublicMessage(pm); err != nil {
				t.Fatalf("ProcessPublicMessage(bob update): %v", err)
			}
		}
		ref := publicMessageProposalRef(pm, m.bobGroup.cipherSuite)
		m.bobGroup.RegisterProposalRef(update, ref)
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
		if !errors.Is(err, ErrInvalidProposal) || !strings.Contains(err.Error(), "generated by the committer") {
			t.Fatalf("alice.ProcessReceivedCommit(bob's commit with his own Update by reference): err = %v, want ErrInvalidProposal", err)
		}
		if got := m.aliceGroup.epoch.AsUint64(); got != 1 {
			t.Fatalf("refused commit advanced alice to epoch %d, want 1", got)
		}
	})

	t.Run("control/member_update_by_reference_accepted", func(t *testing.T) {
		m := newUpdateProposalTestMembers(t)
		_, pm := newSignedUpdateMessage(t, m.aliceGroup, m.alice.sigPriv)
		for _, g := range []*Group{m.bobGroup, m.charlieGroup} {
			if err := g.ProcessPublicMessage(pm); err != nil {
				t.Fatalf("ProcessPublicMessage(alice update): %v", err)
			}
		}

		sc, err := m.bobGroup.Commit(m.bob.sigPriv, m.bob.sigPub, nil)
		if err != nil {
			t.Fatalf("Commit(bob) with alice's Update by reference: %v", err)
		}
		if err := m.charlieGroup.ProcessReceivedCommit(sc.authenticatedContent, treesync.LeafIndex(m.bobGroup.ownLeafIndex), m.charlieGroup.myLeafEncryptionKey); err != nil {
			t.Fatalf("charlie.ProcessReceivedCommit(bob's commit with alice's Update by reference): %v", err)
		}
	})
}

// TestStoredRemoveOfCommitterDoesNotBlockAddCommit checks that a stored Remove of the committer does not stop
// it from committing (RFC 9420 §12.2 and §12.4). Bob's Remove of alice is stored at every member, and alice
// then commits an Add of dave. A list that includes that Remove is invalid (§12.2), so alice leaves it out,
// which §12.4 allows, and commits the Add. bob and charlie process the Commit, dave joins from the Welcome,
// and the stored proposals are gone in the new epoch.
func TestStoredRemoveOfCommitterDoesNotBlockAddCommit(t *testing.T) {
	alice := newJoinTestMember(t, "Alice")
	bob := newJoinTestMember(t, "Bob")
	charlie := newJoinTestMember(t, "Charlie")
	dave := newJoinTestMember(t, "Dave")
	ag := createJoinTestGroup(t, alice)
	for _, u := range []joinTestMember{bob, charlie} {
		if _, err := ag.AddMember(u.kp); err != nil {
			t.Fatalf("AddMember(%s): %v", u.name, err)
		}
	}
	joined := joinThroughWelcome(t, ag, alice, bob, charlie)
	bg, cg := joined[0], joined[1]

	// Bob's Remove of alice is stored at alice, and at the members that received it.
	for _, g := range []*Group{ag, bg, cg} {
		g.proposals.AddProposal(&Proposal{
			Type:   ProposalTypeRemove,
			Remove: &RemoveProposal{Removed: ag.ownLeafIndex},
		}, bg.ownLeafIndex)
	}

	if _, err := ag.AddMember(dave.kp); err != nil {
		t.Fatalf("AddMember(Dave): %v", err)
	}
	staged, err := ag.Commit(alice.sig, alice.sig.PublicKey(), nil)
	if err != nil {
		t.Fatalf("Alice cannot commit an Add while Bob's Remove(Alice) is stored (RFC 9420 §12.4): %v", err)
	}
	var adds, removes int
	for _, p := range staged.proposals {
		switch p.Type {
		case ProposalTypeAdd:
			adds++
		case ProposalTypeRemove:
			removes++
		}
	}
	if adds != 1 || removes != 0 {
		t.Fatalf("proposals in the Commit: %d Add, %d Remove; want 1 Add and no Remove (RFC 9420 §12.2)", adds, removes)
	}

	ac := staged.AuthenticatedContent()
	joinerSecret := staged.JoinerSecret()
	if err := ag.MergeCommit(staged); err != nil {
		t.Fatalf("MergeCommit by Alice: %v", err)
	}
	welcome, err := ag.CreateWelcomeWithOpts([]*keypackages.KeyPackage{dave.kp}, alice.sig,
		WithJoinerSecret(joinerSecret), WithStagedCommit(staged))
	if err != nil {
		t.Fatalf("CreateWelcome by Alice: %v", err)
	}
	dg, err := JoinFromWelcome(welcome, dave.kp, dave.priv, nil)
	if err != nil {
		t.Fatalf("JoinFromWelcome(Dave): %v", err)
	}

	receiveCommitFrom(t, bg, "Bob", ac, ag.ownLeafIndex)
	receiveCommitFrom(t, cg, "Charlie", ac, ag.ownLeafIndex)
	assertSameExport(t, ag, bg)
	assertSameExport(t, ag, cg)
	assertSameExport(t, ag, dg)
	for name, g := range map[string]*Group{"Alice": ag, "Bob": bg, "Charlie": cg} {
		if n := len(g.proposals.Proposals); n != 0 {
			t.Errorf("%s keeps %d stored proposals after the epoch changed", name, n)
		}
	}
}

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

// requiredTestExtension is an extension type outside the default capabilities.
const requiredTestExtension = 0xF001

// newTestUserWithExtension returns a user whose KeyPackage capabilities also list ext, signed again
// so the KeyPackage stays valid.
func newTestUserWithExtension(t *testing.T, name string, ext uint16) *testUser {
	t.Helper()
	u := newTestUser(t, name)
	ln := u.kp.LeafNode
	ln.Capabilities.Extensions = append(ln.Capabilities.Extensions, ext)
	w := tls.NewWriter()
	w.WriteVLBytes(ln.Signature)
	enc := ln.Marshal()
	sig, err := ciphersuite.SignWithLabel(u.sigPriv, "LeafNodeTBS", enc[:len(enc)-len(w.Bytes())])
	if err != nil {
		t.Fatalf("signing the LeafNode: %v", err)
	}
	ln.Signature = sig.AsSlice()
	sig, err = ciphersuite.SignWithLabel(u.sigPriv, "KeyPackageTBS", u.kp.MarshalTBS())
	if err != nil {
		t.Fatalf("signing the KeyPackage: %v", err)
	}
	u.kp.Signature = sig.AsSlice()
	if err := u.kp.Verify(keypackages.MLS128DHKEMP256); err != nil {
		t.Fatalf("the re-signed KeyPackage does not verify: %v", err)
	}
	return u
}

// newGroupWithMembers creates a group of creator, adds members in one Commit, and returns the groups
// of all of them, the creator's first.
func newGroupWithMembers(t *testing.T, creator *testUser, members ...*testUser) []*Group {
	t.Helper()
	gid, err := NewGroupIDRandom()
	if err != nil {
		t.Fatalf("NewGroupIDRandom: %v", err)
	}
	g, err := NewGroup(gid, ciphersuite.MLS128DHKEMP256, creator.kp, creator.priv)
	if err != nil {
		t.Fatalf("NewGroup: %v", err)
	}
	kps := make([]*keypackages.KeyPackage, len(members))
	for i, u := range members {
		kps[i] = u.kp
		if _, err := g.AddMember(u.kp); err != nil {
			t.Fatalf("AddMember: %v", err)
		}
	}
	sc, err := g.Commit(creator.sigPriv, creator.sigPub, nil)
	if err != nil {
		t.Fatalf("Commit: %v", err)
	}
	if err := g.MergeCommit(sc); err != nil {
		t.Fatalf("MergeCommit: %v", err)
	}
	welcome, err := g.CreateWelcomeWithOpts(kps, creator.sigPriv, WithJoinerSecret(sc.JoinerSecret()), WithStagedCommit(sc))
	if err != nil {
		t.Fatalf("CreateWelcome: %v", err)
	}
	groups := []*Group{g}
	for _, u := range members {
		groups = append(groups, joinUpdateProposalTestGroup(t, welcome, g, u))
	}
	return groups
}

// requireExtension returns a GroupContextExtensions proposal whose required_capabilities lists ext.
func requireExtension(ext uint16) *Proposal {
	rc := extensions.NewRequiredCapabilities()
	rc.AddExtension(extensions.ExtensionType(ext))
	return &Proposal{Type: ProposalTypeGroupContextExtensions, GroupContextExtensions: &ContextExtensionsProposal{
		Extensions: []Extension{{Type: extensions.ExtensionTypeRequiredCapabilities, Data: rc.Marshal()}},
	}}
}

// newSignedUpdate returns an Update proposal of the member of g, signed by user, with a new
// encryption_key and the current LeafNode capabilities plus the extensions in addExts.
func newSignedUpdate(t *testing.T, g *Group, user *testUser, addExts ...uint16) *Proposal {
	t.Helper()
	return newSignedUpdateWithLeaf(t, g, user, func(leaf *treesync.LeafNodeData) {
		leaf.Capabilities.Extensions = append(leaf.Capabilities.Extensions, addExts...)
	})
}

// newSignedUpdateWithLeaf returns an Update proposal of the member of g, signed by user, whose LeafNode
// has a new encryption_key, the current credential and a copy of the current capabilities, changed
// by edit.
func newSignedUpdateWithLeaf(t *testing.T, g *Group, user *testUser, edit func(*treesync.LeafNodeData)) *Proposal {
	t.Helper()
	current := g.ratchetTree.GetLeaf(treesync.LeafIndex(g.ownLeafIndex)).LeafData
	key, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	caps := *current.Capabilities
	caps.Extensions = slices.Clone(caps.Extensions)
	caps.Credentials = slices.Clone(caps.Credentials)
	leaf := &treesync.LeafNodeData{
		EncryptionKey:   key.PublicKey().Bytes(),
		SignatureKeyRaw: append([]byte(nil), current.SigKeyBytes()...),
		Credential:      current.Credential,
		Capabilities:    &caps,
		LeafNodeSource:  2,
	}
	edit(leaf)
	sig, err := ciphersuite.SignWithLabel(user.sigPriv, "LeafNodeTBS",
		leaf.MarshalTBSWithContext(g.groupContext.GroupID.AsSlice(), uint32(g.ownLeafIndex)))
	if err != nil {
		t.Fatalf("signing the LeafNode: %v", err)
	}
	return &Proposal{Type: ProposalTypeUpdate, Update: &UpdateProposal{LeafNode: &keypackages.LeafNode{
		EncryptionKey:     leaf.EncryptionKey,
		SignatureKeyBytes: leaf.SignatureKeyRaw,
		Credential:        leaf.Credential,
		Capabilities:      treeSyncToKeyPackageCapabilities(leaf.Capabilities),
		Signature:         sig.AsSlice(),
		LeafNodeSource:    2,
	}}}
}

func newGroupProposalFilter(g *Group) *ProposalFilter {
	return NewProposalFilter(g.groupContext, g.ownLeafIndex, g.members, g.cipherSuite, g.ratchetTree)
}

// TestGCERequiredCapabilitiesApplyToTheAddsOfTheSameList checks that the required_capabilities of a
// GroupContextExtensions proposal also apply to an Add of the same list, on receipt and when
// committing (RFC 9420 §12.1.7). The Adds were checked against the old required_capabilities, so a
// member that lacks the newly required extension was added.
func TestGCERequiredCapabilitiesApplyToTheAddsOfTheSameList(t *testing.T) {
	alice := newTestUserWithExtension(t, "alice", requiredTestExtension)
	bob := newTestUserWithExtension(t, "bob", requiredTestExtension)
	carol := newTestUser(t, "carol")
	groups := newGroupWithMembers(t, alice, bob)
	aliceGroup, bobGroup := groups[0], groups[1]

	pf := newGroupProposalFilter(bobGroup)
	if _, err := pf.FilterAndValidateProposals([]FilteredProposal{{Proposal: requireExtension(requiredTestExtension), Sender: 0}}, nil); err != nil {
		t.Fatalf("control: the GroupContextExtensions proposal alone: %v", err)
	}
	if _, err := pf.FilterAndValidateProposals([]FilteredProposal{{Proposal: NewAddProposal(carol.kp), Sender: 0}}, nil); err != nil {
		t.Fatalf("control: the Add of carol alone: %v", err)
	}
	list := []FilteredProposal{
		{Proposal: NewAddProposal(carol.kp), Sender: 0},
		{Proposal: requireExtension(requiredTestExtension), Sender: 0},
	}
	if _, err := pf.FilterAndValidateProposals(list, nil); !errors.Is(err, ErrInvalidProposal) {
		t.Errorf("receiver: Add of a member without the newly required extension: got %v, want ErrInvalidProposal", err)
	}

	aliceGroup.proposals.AddProposal(requireExtension(requiredTestExtension), 0)
	if _, err := aliceGroup.AddMember(carol.kp); err != nil {
		t.Fatalf("AddMember(carol): %v", err)
	}
	if _, err := aliceGroup.Commit(alice.sigPriv, alice.sigPub, nil); !errors.Is(err, ErrInvalidProposal) {
		t.Errorf("committer: Commit adding a member without the newly required extension: got %v, want ErrInvalidProposal", err)
	}
}

// TestGCEWithoutRequiredCapabilitiesLiftsThemForTheAddsOfTheSameList checks that a
// GroupContextExtensions proposal without required_capabilities removes the requirement for an Add
// of the same list, since the new extensions replace the old ones (RFC 9420 §12.1.7). The Add was
// checked against the old required_capabilities and refused.
func TestGCEWithoutRequiredCapabilitiesLiftsThemForTheAddsOfTheSameList(t *testing.T) {
	alice := newTestUserWithExtension(t, "alice", requiredTestExtension)
	bob := newTestUserWithExtension(t, "bob", requiredTestExtension)
	carol := newTestUser(t, "carol")
	aliceGroup := newGroupWithMembers(t, alice, bob)[0]

	aliceGroup.proposals.AddProposal(requireExtension(requiredTestExtension), 0)
	sc, err := aliceGroup.Commit(alice.sigPriv, alice.sigPub, nil)
	if err != nil {
		t.Fatalf("Commit requiring the extension: %v", err)
	}
	if err := aliceGroup.MergeCommit(sc); err != nil {
		t.Fatalf("MergeCommit: %v", err)
	}

	pf := newGroupProposalFilter(aliceGroup)
	if _, err := pf.FilterAndValidateProposals([]FilteredProposal{{Proposal: NewAddProposal(carol.kp), Sender: 0}}, nil); !errors.Is(err, ErrInvalidProposal) {
		t.Fatalf("control: Add of carol while the extension is required: got %v, want ErrInvalidProposal", err)
	}
	lift := &Proposal{Type: ProposalTypeGroupContextExtensions, GroupContextExtensions: &ContextExtensionsProposal{Extensions: []Extension{}}}
	list := []FilteredProposal{
		{Proposal: NewAddProposal(carol.kp), Sender: 0},
		{Proposal: lift, Sender: 0},
	}
	if _, err := pf.FilterAndValidateProposals(list, nil); err != nil {
		t.Errorf("Add of carol with a GroupContextExtensions proposal that drops the requirement: %v", err)
	}
}

// TestGCERequiredCapabilitiesApplyToTheUpdatesOfTheSameList checks that a member updated in the same
// list is checked through its Update against the new required_capabilities, and not through the leaf
// that the Update replaces (RFC 9420 §12.1.7).
func TestGCERequiredCapabilitiesApplyToTheUpdatesOfTheSameList(t *testing.T) {
	alice := newTestUserWithExtension(t, "alice", requiredTestExtension)
	bob := newTestUser(t, "bob")
	groups := newGroupWithMembers(t, alice, bob)
	aliceGroup, bobGroup := groups[0], groups[1]
	bobLeaf := bobGroup.ownLeafIndex
	pf := newGroupProposalFilter(aliceGroup)

	if _, err := pf.FilterAndValidateProposals([]FilteredProposal{{Proposal: requireExtension(requiredTestExtension), Sender: 0}}, nil); !errors.Is(err, ErrInvalidProposal) {
		t.Fatalf("control: GroupContextExtensions that bob's leaf does not support: got %v, want ErrInvalidProposal", err)
	}

	withExtension := []FilteredProposal{
		{Proposal: newSignedUpdate(t, bobGroup, bob, requiredTestExtension), Sender: bobLeaf},
		{Proposal: requireExtension(requiredTestExtension), Sender: 0},
	}
	if _, err := pf.FilterAndValidateProposals(withExtension, nil); err != nil {
		t.Errorf("bob's Update adds the newly required extension: %v", err)
	}

	withoutExtension := []FilteredProposal{
		{Proposal: newSignedUpdate(t, bobGroup, bob), Sender: bobLeaf},
		{Proposal: requireExtension(requiredTestExtension), Sender: 0},
	}
	if _, err := pf.FilterAndValidateProposals(withoutExtension, nil); !errors.Is(err, ErrInvalidProposal) {
		t.Errorf("bob's Update lacks the newly required extension: got %v, want ErrInvalidProposal", err)
	}
}

// TestGCERequiredCapabilitiesIgnoreTheMembersThatTheCommitRemoves checks that a member removed by the
// same Commit does not block a GroupContextExtensions proposal, and that a receiver accepts the Commit
// (RFC 9420 §12.1.7). The removed member used to be checked too.
func TestGCERequiredCapabilitiesIgnoreTheMembersThatTheCommitRemoves(t *testing.T) {
	alice := newTestUserWithExtension(t, "alice", requiredTestExtension)
	bob := newTestUser(t, "bob")
	carol := newTestUserWithExtension(t, "carol", requiredTestExtension)
	groups := newGroupWithMembers(t, alice, bob, carol)
	aliceGroup, bobGroup, carolGroup := groups[0], groups[1], groups[2]

	pf := newGroupProposalFilter(carolGroup)
	if _, err := pf.FilterAndValidateProposals([]FilteredProposal{{Proposal: requireExtension(requiredTestExtension), Sender: 0}}, nil); !errors.Is(err, ErrInvalidProposal) {
		t.Fatalf("control: GroupContextExtensions that bob does not support: got %v, want ErrInvalidProposal", err)
	}

	if _, err := aliceGroup.RemoveMember(bobGroup.ownLeafIndex); err != nil {
		t.Fatalf("RemoveMember(bob): %v", err)
	}
	aliceGroup.proposals.AddProposal(requireExtension(requiredTestExtension), 0)
	sc, err := aliceGroup.Commit(alice.sigPriv, alice.sigPub, nil)
	if err != nil {
		t.Fatalf("Commit(Remove bob, GroupContextExtensions): %v", err)
	}
	if err := receiveCommit(carolGroup, aliceGroup, sc); err != nil {
		t.Fatalf("carol receiving the Commit: %v", err)
	}
}

// TestGCEWithUnparseableRequiredCapabilitiesIsRefused checks that a list whose
// GroupContextExtensions proposal carries a required_capabilities that does not parse is refused
// before its other proposals are checked against it (RFC 9420 §12.1.7).
func TestGCEWithUnparseableRequiredCapabilitiesIsRefused(t *testing.T) {
	alice := newTestUser(t, "alice")
	aliceGroup := newGroupWithMembers(t, alice, newTestUser(t, "bob"))[0]
	broken := &Proposal{Type: ProposalTypeGroupContextExtensions, GroupContextExtensions: &ContextExtensionsProposal{
		Extensions: []Extension{{Type: extensions.ExtensionTypeRequiredCapabilities, Data: []byte{0xFF}}},
	}}
	list := []FilteredProposal{
		{Proposal: NewAddProposal(newTestUser(t, "carol").kp), Sender: 0},
		{Proposal: broken, Sender: 0},
	}
	if _, err := newGroupProposalFilter(aliceGroup).FilterAndValidateProposals(list, nil); !errors.Is(err, ErrInvalidProposal) {
		t.Fatalf("GroupContextExtensions with an unparseable required_capabilities: got %v, want ErrInvalidProposal", err)
	}
}

// TestGCEProposalListRejectsNilProposal checks that a nil entry in a proposal list returns ErrNilProposal.
func TestGCEProposalListRejectsNilProposal(t *testing.T) {
	g, _ := createTestGroup(t)
	list := []FilteredProposal{
		{Sender: g.ownLeafIndex},
		{
			Proposal: &Proposal{
				Type:                   ProposalTypeGroupContextExtensions,
				GroupContextExtensions: &ContextExtensionsProposal{},
			},
			Sender: g.ownLeafIndex,
		},
	}
	if _, err := newGroupProposalFilter(g).FilterAndValidateProposals(list, nil); !errors.Is(err, ErrNilProposal) {
		t.Fatalf("proposal list with a nil entry: got %v, want ErrNilProposal", err)
	}
}

// setOwnLeafCredential replaces the credential of g's own leaf, and of its member entry, so the next
// UpdatePath that g generates carries cred. Only tests that build a malformed commit use it.
func setOwnLeafCredential(t *testing.T, g *Group, cred *credentials.Credential) {
	t.Helper()
	leaf := g.ratchetTree.GetLeaf(treesync.LeafIndex(g.ownLeafIndex))
	if leaf == nil || leaf.LeafData == nil {
		t.Fatal("own leaf not found")
	}
	ld := *leaf.LeafData
	ld.Credential = cred
	leaf.LeafData = &ld
	g.setMemberCredential(g.ownLeafIndex, cred)
}

// TestMemberCommitCredentialSignatureKeyBinding checks certificate/signature-key binding in the UpdatePath of a member commit.
func TestMemberCommitCredentialSignatureKeyBinding(t *testing.T) {
	t.Run("control/matching_path_credential", func(t *testing.T) {
		aliceGroup, bobGroup, _, bob := newCredentialBindingTestGroups(t)
		sc, err := bobGroup.Commit(bob.sigPriv, bob.sigPub, nil)
		if err != nil {
			t.Fatalf("Commit(bob): %v", err)
		}
		if err := aliceGroup.ProcessReceivedCommit(sc.authenticatedContent, treesync.LeafIndex(bobGroup.ownLeafIndex), aliceGroup.myLeafEncryptionKey); err != nil {
			t.Fatalf("ProcessReceivedCommit(bob, matching certificate): %v", err)
		}
	})

	t.Run("reject/path_certificate_of_other_key", func(t *testing.T) {
		aliceGroup, bobGroup, _, bob := newCredentialBindingTestGroups(t)
		bobLeaf := bobGroup.ownLeafIndex
		// bob's generator copies the credential of his own leaf into the UpdatePath LeafNode.
		setOwnLeafCredential(t, bobGroup, credentials.NewX509Credential([][]byte{newCredentialBindingTestCertificate(t, newCredentialBindingTestKey(t))}))
		sc, err := bobGroup.Commit(bob.sigPriv, bob.sigPub, nil)
		if err != nil {
			t.Fatalf("Commit(bob) with the certificate of another key: %v", err)
		}
		epochBefore := aliceGroup.epoch.AsUint64()

		err = aliceGroup.ProcessReceivedCommit(sc.authenticatedContent, treesync.LeafIndex(bobLeaf), aliceGroup.myLeafEncryptionKey)
		if !errors.Is(err, ErrInvalidProposal) || !strings.Contains(err.Error(), credentialBindingMismatchText) {
			t.Fatalf("ProcessReceivedCommit(UpdatePath with a certificate of another key): err = %v, want ErrInvalidProposal with the X.509 binding rejection", err)
		}
		if got := aliceGroup.epoch.AsUint64(); got != epochBefore {
			t.Fatalf("rejected commit changed alice's epoch: %d -> %d", epochBefore, got)
		}
	})
}

// TestMemberCommitPathLeafRules checks that the new LeafNode of the UpdatePath of a member commit meets the
// same restrictions as a LeafNode of an Update proposal, apart from leaf_node_source (RFC 9420 sections 7.4
// and 7.3). The committer copies its own capabilities and credential into that LeafNode and signs it, so a
// valid signature alone does not show that the leaf supports the cipher suite and the protocol version of the
// group, or a credential type that the other members support. Receivers refuse such a commit before they
// decrypt its path.
func TestMemberCommitPathLeafRules(t *testing.T) {
	t.Run("valid path leaf is accepted", func(t *testing.T) {
		aliceGroup, bobGroup, _, bob := newCredentialBindingTestGroups(t)
		sc, err := bobGroup.Commit(bob.sigPriv, bob.sigPub, nil)
		if err != nil {
			t.Fatalf("Commit(bob): %v", err)
		}
		if err := aliceGroup.ProcessReceivedCommit(sc.authenticatedContent, treesync.LeafIndex(bobGroup.ownLeafIndex), aliceGroup.myLeafEncryptionKey); err != nil {
			t.Fatalf("ProcessReceivedCommit(valid UpdatePath leaf): %v", err)
		}
	})

	t.Run("path leaf without the group cipher suite is refused", func(t *testing.T) {
		aliceGroup, bobGroup, _, bob := newCredentialBindingTestGroups(t)
		own := ownLeafData(t, bobGroup)
		caps := copyLeafCapabilities(own.Capabilities)
		caps.CipherSuites = []uint16{uint16(ciphersuite.MLS128DHKEMX25519)}
		own.Capabilities = caps
		sc, err := bobGroup.Commit(bob.sigPriv, bob.sigPub, nil)
		if err != nil {
			t.Fatalf("Commit(bob) with a leaf that lacks the group cipher suite: %v", err)
		}
		leaf := commitPathLeaf(t, sc)
		if slices.Contains(leaf.Capabilities.CipherSuites, uint16(ciphersuite.MLS128DHKEMP256)) {
			t.Fatalf("UpdatePath leaf still lists the group cipher suite: %v", leaf.Capabilities.CipherSuites)
		}
		expectCommitRefused(t, aliceGroup, bobGroup, sc, "UpdatePath leaf without the group cipher suite")
	})

	t.Run("path leaf without MLS 1.0 is refused", func(t *testing.T) {
		aliceGroup, bobGroup, _, bob := newCredentialBindingTestGroups(t)
		own := ownLeafData(t, bobGroup)
		caps := copyLeafCapabilities(own.Capabilities)
		caps.ProtocolVersions = []uint16{0x0002}
		own.Capabilities = caps
		sc, err := bobGroup.Commit(bob.sigPriv, bob.sigPub, nil)
		if err != nil {
			t.Fatalf("Commit(bob) with a leaf that lacks MLS 1.0: %v", err)
		}
		leaf := commitPathLeaf(t, sc)
		if slices.Contains(leaf.Capabilities.ProtocolVersions, uint16(0x0001)) {
			t.Fatalf("UpdatePath leaf still lists MLS 1.0: %v", leaf.Capabilities.ProtocolVersions)
		}
		expectCommitRefused(t, aliceGroup, bobGroup, sc, "UpdatePath leaf without MLS 1.0")
	})

	t.Run("path credential listed by every member is accepted", func(t *testing.T) {
		aliceGroup, bobGroup, _, bob := newCredentialBindingTestGroups(t)
		switchToBasicCredential(t, bobGroup)
		sc, err := bobGroup.Commit(bob.sigPriv, bob.sigPub, nil)
		if err != nil {
			t.Fatalf("Commit(bob) with a Basic credential: %v", err)
		}
		if err := aliceGroup.ProcessReceivedCommit(sc.authenticatedContent, treesync.LeafIndex(bobGroup.ownLeafIndex), aliceGroup.myLeafEncryptionKey); err != nil {
			t.Fatalf("ProcessReceivedCommit(Basic credential listed by all members): %v", err)
		}
	})

	t.Run("path credential not supported by the other members is refused", func(t *testing.T) {
		aliceGroup, bobGroup, _, bob := newCredentialBindingTestGroups(t)
		// The LeafNodes of the pair list Basic (the default capabilities) and X509. alice's leaf is narrowed to
		// X509 in both trees, so Basic is not supported by all members, and the two trees stay equal (their
		// hashes enter the provisional GroupContext of the path). bob's leaf lists both types, so the only
		// violation is the credential type that alice does not list.
		narrowLeafCredentials(t, treesync.LeafIndex(aliceGroup.ownLeafIndex), []uint16{uint16(credentials.X509Credential)}, aliceGroup, bobGroup)
		switchToBasicCredential(t, bobGroup)
		sc, err := bobGroup.Commit(bob.sigPriv, bob.sigPub, nil)
		if err != nil {
			t.Fatalf("Commit(bob) with a credential unsupported by alice: %v", err)
		}
		leaf := commitPathLeaf(t, sc)
		if leaf.Credential == nil || leaf.Credential.CredentialType != credentials.BasicCredential {
			t.Fatalf("UpdatePath leaf does not carry the Basic credential")
		}
		expectCommitRefused(t, aliceGroup, bobGroup, sc, "UpdatePath credential unsupported by the other members")
	})

	t.Run("the leaf the path replaces is not compared", func(t *testing.T) {
		aliceGroup, bobGroup, _, bob := newCredentialBindingTestGroups(t)
		// Both trees hold bob's leaf with X509 only. bob then switches to a Basic credential and lists both
		// types. The leaf he replaces is not compared: alice's own leaf supports Basic.
		narrowLeafCredentials(t, treesync.LeafIndex(bobGroup.ownLeafIndex), []uint16{uint16(credentials.X509Credential)}, aliceGroup, bobGroup)
		switchToBasicCredential(t, bobGroup)
		sc, err := bobGroup.Commit(bob.sigPriv, bob.sigPub, nil)
		if err != nil {
			t.Fatalf("Commit(bob) switching to a Basic credential: %v", err)
		}
		if err := aliceGroup.ProcessReceivedCommit(sc.authenticatedContent, treesync.LeafIndex(bobGroup.ownLeafIndex), aliceGroup.myLeafEncryptionKey); err != nil {
			t.Fatalf("ProcessReceivedCommit(credential switch with a replaced leaf): %v", err)
		}
	})

	t.Run("path leaf that lists the required credential is accepted", func(t *testing.T) {
		aliceGroup, bobGroup, _, bob := newCredentialBindingTestGroups(t)
		requireCredentialTypes(t, []credentials.CredentialType{credentials.BasicCredential}, aliceGroup, bobGroup)
		sc, err := bobGroup.Commit(bob.sigPriv, bob.sigPub, nil)
		if err != nil {
			t.Fatalf("Commit(bob) with the required credential listed: %v", err)
		}
		if err := aliceGroup.ProcessReceivedCommit(sc.authenticatedContent, treesync.LeafIndex(bobGroup.ownLeafIndex), aliceGroup.myLeafEncryptionKey); err != nil {
			t.Fatalf("ProcessReceivedCommit(required credential listed): %v", err)
		}
	})

	t.Run("path leaf without the required credential is refused", func(t *testing.T) {
		aliceGroup, bobGroup, _, bob := newCredentialBindingTestGroups(t)
		// The group requires Basic (RFC 9420 sections 7.3 and 11.1). bob's own leaf drops Basic and keeps X509,
		// which every member supports, so only the required_capabilities check can refuse the path.
		requireCredentialTypes(t, []credentials.CredentialType{credentials.BasicCredential}, aliceGroup, bobGroup)
		own := ownLeafData(t, bobGroup)
		caps := copyLeafCapabilities(own.Capabilities)
		caps.Credentials = []uint16{uint16(credentials.X509Credential)}
		own.Capabilities = caps
		sc, err := bobGroup.Commit(bob.sigPriv, bob.sigPub, nil)
		if err != nil {
			t.Fatalf("Commit(bob) with a leaf that lacks the required credential: %v", err)
		}
		leaf := commitPathLeaf(t, sc)
		if slices.Contains(leaf.Capabilities.Credentials, uint16(credentials.BasicCredential)) {
			t.Fatalf("UpdatePath leaf still lists the required Basic credential: %v", leaf.Capabilities.Credentials)
		}
		expectCommitRefused(t, aliceGroup, bobGroup, sc, "UpdatePath leaf without the required credential")
	})
}

// requireCredentialTypes adds a required_capabilities extension (RFC 9420 section 11.1) that requires the
// given credential types to the GroupContext of every group given.
func requireCredentialTypes(t *testing.T, credTypes []credentials.CredentialType, groups ...*Group) {
	t.Helper()
	data := (&extensions.RequiredCapabilitiesExtension{Credentials: credTypes}).Marshal()
	for _, g := range groups {
		g.groupContext.Extensions = append(g.groupContext.Extensions, Extension{
			Type: extensions.ExtensionTypeRequiredCapabilities,
			Data: data,
		})
	}
}

// narrowLeafCredentials sets the credential types listed in the capabilities of leaf in every group given.
// The same change is applied to each tree, so the trees keep equal leaves and equal hashes.
func narrowLeafCredentials(t *testing.T, leaf treesync.LeafIndex, credTypes []uint16, groups ...*Group) {
	t.Helper()
	for _, g := range groups {
		node := g.ratchetTree.GetLeaf(leaf)
		if node == nil || node.LeafData == nil {
			t.Fatalf("leaf %d missing from the ratchet tree", leaf)
		}
		caps := copyLeafCapabilities(node.LeafData.Capabilities)
		caps.Credentials = append([]uint16(nil), credTypes...)
		node.LeafData.Capabilities = caps
	}
}

// switchToBasicCredential gives bob a Basic credential in the committer's member entry and in its own leaf,
// and lists both credential types in the leaf capabilities that the UpdatePath copies.
func switchToBasicCredential(t *testing.T, bobGroup *Group) {
	t.Helper()
	basic := credentials.NewBasicCredentialFromString("bob-basic")
	bobGroup.members[bobGroup.ownLeafIndex].Credential = basic
	own := ownLeafData(t, bobGroup)
	own.Credential = basic
	caps := copyLeafCapabilities(own.Capabilities)
	caps.Credentials = []uint16{uint16(credentials.BasicCredential), uint16(credentials.X509Credential)}
	own.Capabilities = caps
}

// commitPathLeaf returns the LeafNode of the UpdatePath carried by the commit sc.
func commitPathLeaf(t *testing.T, sc *StagedCommit) *treesync.LeafNodeData {
	t.Helper()
	if sc.commit == nil || sc.commit.Path == nil || sc.commit.Path.LeafNode == nil || sc.commit.Path.LeafNode.Capabilities == nil {
		t.Fatalf("commit carries no UpdatePath leaf with capabilities")
	}
	return sc.commit.Path.LeafNode
}

// ownLeafData returns the LeafNodeData of g's own leaf. createUpdatePath copies the capabilities and the
// credential of this leaf into the UpdatePath LeafNode.
func ownLeafData(t *testing.T, g *Group) *treesync.LeafNodeData {
	t.Helper()
	node := g.ratchetTree.GetLeaf(treesync.LeafIndex(g.ownLeafIndex))
	if node == nil || node.LeafData == nil {
		t.Fatalf("own leaf %d missing from the ratchet tree", g.ownLeafIndex)
	}
	return node.LeafData
}

// copyLeafCapabilities returns a deep copy of caps so that each sub-case changes a single field.
func copyLeafCapabilities(caps *treesync.LeafNodeCapabilities) *treesync.LeafNodeCapabilities {
	return &treesync.LeafNodeCapabilities{
		ProtocolVersions: append([]uint16(nil), caps.ProtocolVersions...),
		CipherSuites:     append([]uint16(nil), caps.CipherSuites...),
		Extensions:       append([]uint16(nil), caps.Extensions...),
		Proposals:        append([]uint16(nil), caps.Proposals...),
		Credentials:      append([]uint16(nil), caps.Credentials...),
	}
}

// expectCommitRefused checks that alice refuses sc with ErrInvalidProposal and keeps her epoch.
func expectCommitRefused(t *testing.T, aliceGroup, bobGroup *Group, sc *StagedCommit, what string) {
	t.Helper()
	epochBefore := aliceGroup.epoch.AsUint64()
	err := aliceGroup.ProcessReceivedCommit(sc.authenticatedContent, treesync.LeafIndex(bobGroup.ownLeafIndex), aliceGroup.myLeafEncryptionKey)
	if !errors.Is(err, ErrInvalidProposal) {
		t.Fatalf("ProcessReceivedCommit(%s): err = %v, want ErrInvalidProposal", what, err)
	}
	if got := aliceGroup.epoch.AsUint64(); got != epochBefore {
		t.Fatalf("refused commit (%s) changed alice's epoch: %d -> %d", what, epochBefore, got)
	}
}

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

// TestUpdatePathKeysMustBeUniqueAmongOtherParents checks that parent keys outside the direct path
// are compared with the UpdatePath keys, while the direct path can hold those same keys.
func TestUpdatePathKeysMustBeUniqueAmongOtherParents(t *testing.T) {
	tree := treesync.NewRatchetTree(4)
	path := tree.DirectPath(0)
	for _, i := range []treesync.NodeIndex{1, 3, 5} {
		key, err := ecdh.P256().GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tree.Nodes[i] = treesync.Node{State: treesync.NodeStatePresent, EncryptionKey: key.PublicKey()}
	}
	pathKeys := map[string]bool{
		string(tree.Nodes[1].EncryptionKey.Bytes()): true,
		string(tree.Nodes[3].EncryptionKey.Bytes()): true,
	}
	if err := validateUpdatePathParentKeys(tree, path, pathKeys); err != nil {
		t.Fatalf("keys held by the sender's direct path: %v", err)
	}

	pathKeys[string(tree.Nodes[5].EncryptionKey.Bytes())] = true
	if err := validateUpdatePathParentKeys(tree, path, pathKeys); !errors.Is(err, ErrInvalidProposal) {
		t.Fatalf("key held by a parent outside the direct path: got %v, want ErrInvalidProposal", err)
	}
	tree.Nodes[5].State = treesync.NodeStateBlank
	if err := validateUpdatePathParentKeys(tree, path, pathKeys); err != nil {
		t.Fatalf("blank parent: %v", err)
	}
	tree.Nodes[5] = treesync.Node{State: treesync.NodeStatePresent}
	if err := validateUpdatePathParentKeys(tree, path, pathKeys); err != nil {
		t.Fatalf("parent without a key: %v", err)
	}
}

// randomBytes32 returns 32 random bytes.
func randomBytes32(t *testing.T) []byte {
	t.Helper()
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}

// TestUpdatePathKeyMustNotRepeatAParentNodeKey checks that a receiver refuses an UpdatePath that copies the
// key of a parent node outside the sender's direct path. RFC 9420 §12.4.2 requires that no public key of an
// UpdatePath appear in any node of the new tree; only the leaves were compared, and a key copied into a level
// below the receiver cannot be caught through the derivation of the path secrets.
func TestUpdatePathKeyMustNotRepeatAParentNodeKey(t *testing.T) {
	alice := newTestUser(t, "alice")
	gid, err := NewGroupIDRandom()
	if err != nil {
		t.Fatal(err)
	}
	g, err := NewGroup(gid, ciphersuite.MLS128DHKEMP256, alice.kp, alice.priv)
	if err != nil {
		t.Fatalf("NewGroup: %v", err)
	}
	for _, n := range []string{"bob", "carol", "dave"} {
		if _, err := g.AddMember(newTestUser(t, n).kp); err != nil {
			t.Fatalf("AddMember(%s): %v", n, err)
		}
	}
	// Two commits of alice: the second one sets the keys of nodes 1 and 3, her direct path.
	for i := 0; i < 2; i++ {
		sc, err := g.Commit(alice.sigPriv, alice.sigPub, nil)
		if err != nil {
			t.Fatalf("Commit: %v", err)
		}
		if err := g.MergeCommit(sc); err != nil {
			t.Fatalf("MergeCommit: %v", err)
		}
	}
	if g.ratchetTree.Nodes[1].State != treesync.NodeStatePresent || g.ratchetTree.Nodes[1].EncryptionKey == nil {
		t.Fatal("precondition: parent node 1 is blank")
	}
	cs := g.cipherSuite

	// decryptPath builds a commit path of leaf 2 whose node 5 carries key and whose node 3 carries a key
	// derived from a chosen path secret, encrypts the secrets as a committer would, and has alice
	// (leaf 0, above node 5) process it.
	decryptPath := func(key []byte) error {
		tree := g.ratchetTree.Clone().ExpandToPowerOf2()
		ld := *tree.GetLeaf(2).LeafData
		leafPriv, err := ciphersuite.DeriveKeyPair(cs, randomBytes32(t))
		if err != nil {
			t.Fatal(err)
		}
		ld.EncryptionKey = leafPriv.PublicKey().Bytes()
		ps := randomBytes32(t)
		ns, err := ciphersuite.NewSecretForCS(cs, ps).DeriveSecret(cs, "node")
		if err != nil {
			t.Fatal(err)
		}
		n3priv, err := ciphersuite.DeriveKeyPair(cs, ns.AsSlice())
		if err != nil {
			t.Fatal(err)
		}
		path := &UpdatePath{LeafNode: &ld, Nodes: []UpdatePathNode{
			{EncryptionKey: key},
			{EncryptionKey: n3priv.PublicKey().Bytes()},
		}}
		prov := buildProvisionalTree(tree, 2, path, cs)
		gc := g.provisionalGroupContextBytesFromTree(prov, nil)
		ct, err := ciphersuite.EncryptWithLabel(prov.GetLeaf(3).LeafData.EncryptionKey, "UpdatePathNode", gc, randomBytes32(t), cs)
		if err != nil {
			t.Fatal(err)
		}
		path.Nodes[0].EncryptedPathSecrets = []ciphersuite.HPKECiphertext{*ct}
		for _, r := range prov.ResolutionWithExclusions(1, map[treesync.LeafIndex]bool{}) {
			var pub []byte
			if treesync.IsLeaf(r) {
				pub = prov.Nodes[r].LeafData.EncryptionKey
			} else {
				pub = prov.Nodes[r].EncryptionKey.Bytes()
			}
			ct, err := ciphersuite.EncryptWithLabel(pub, "UpdatePathNode", gc, ps, cs)
			if err != nil {
				t.Fatal(err)
			}
			path.Nodes[1].EncryptedPathSecrets = append(path.Nodes[1].EncryptedPathSecrets, *ct)
		}
		_, err = g.decryptPathSecret(prov, 2, path, g.myLeafEncryptionKey, gc, map[treesync.LeafIndex]bool{}, map[treesync.NodeIndex][]byte{})
		return err
	}

	// Control: a copy of a leaf key was already refused.
	if err := decryptPath(g.ratchetTree.GetLeaf(1).LeafData.EncryptionKey); err == nil || !strings.Contains(err.Error(), "leaf key") {
		t.Fatalf("control: copy of leaf 1's key: err=%v, want the leaf uniqueness error", err)
	}
	if err := decryptPath(g.ratchetTree.Nodes[1].EncryptionKey.Bytes()); !errors.Is(err, ErrInvalidProposal) {
		t.Errorf("copy of parent node 1's key: err=%v, want ErrInvalidProposal", err)
	}
}

package group

import (
	"bytes"
	"encoding/json"
	"errors"
	"testing"

	"github.com/thomas-vilte/mls-go/ciphersuite"
	"github.com/thomas-vilte/mls-go/credentials"
	"github.com/thomas-vilte/mls-go/framing"
	"github.com/thomas-vilte/mls-go/keypackages"
	"github.com/thomas-vilte/mls-go/schedule"
	"github.com/thomas-vilte/mls-go/treesync"
)

func TestGroupCreation(t *testing.T) {
	// Create a KeyPackage
	credWithKey, _, err := credentials.GenerateCredentialWithKey([]byte("TestUser"))
	if err != nil {
		t.Fatalf("GenerateCredentialWithKey failed: %v", err)
	}

	keyPackage, kpPrivKeys, err := keypackages.Generate(credWithKey, keypackages.MLS128DHKEMP256)
	if err != nil {
		t.Fatalf("Generate KeyPackage failed: %v", err)
	}

	// Create group
	groupID, err := NewGroupIDRandom()
	if err != nil {
		t.Fatalf("NewGroupIDRandom failed: %v", err)
	}

	group, err := NewGroup(
		groupID,
		ciphersuite.MLS128DHKEMP256,
		keyPackage,
		kpPrivKeys,
	)
	if err != nil {
		t.Fatalf("NewGroup failed: %v", err)
	}

	// Verify group state
	if group.groupID == nil {
		t.Error("GroupID should not be nil")
	}
	if group.epoch.AsUint64() != 0 {
		t.Errorf("Epoch should be 0, got %d", group.epoch.AsUint64())
	}
	if group.ratchetTree == nil {
		t.Error("RatchetTree should not be nil")
	}
	if group.epochSecrets == nil {
		t.Error("EpochSecrets should not be nil")
	}
	if group.MemberCount() != 1 {
		t.Errorf("Should have 1 member, got %d", group.MemberCount())
	}
}

func TestGroupAddMember(t *testing.T) {
	// Create initial group
	credWithKey, _, err := credentials.GenerateCredentialWithKey([]byte("Creator"))
	if err != nil {
		t.Fatalf("GenerateCredentialWithKey failed: %v", err)
	}

	keyPackage, kpPrivKeys, err := keypackages.Generate(credWithKey, keypackages.MLS128DHKEMP256)
	if err != nil {
		t.Fatalf("Generate KeyPackage failed: %v", err)
	}

	groupID, _ := NewGroupIDRandom()
	group, err := NewGroup(groupID, ciphersuite.MLS128DHKEMP256, keyPackage, kpPrivKeys)
	if err != nil {
		t.Fatalf("NewGroup failed: %v", err)
	}

	// Create new member's KeyPackage
	newCred, _, err := credentials.GenerateCredentialWithKey([]byte("NewMember"))
	if err != nil {
		t.Fatalf("GenerateCredentialWithKey failed: %v", err)
	}

	newKeyPackage, _, err := keypackages.Generate(newCred, keypackages.MLS128DHKEMP256)
	if err != nil {
		t.Fatalf("Generate KeyPackage failed: %v", err)
	}

	// Add member
	proposal, err := group.AddMember(newKeyPackage)
	if err != nil {
		t.Fatalf("AddMember failed: %v", err)
	}

	if proposal == nil {
		t.Fatal("Proposal should not be nil")
	}

	if proposal.Type != ProposalTypeAdd {
		t.Errorf("Proposal type should be Add, got %d", proposal.Type)
	}

	// Verify proposal was stored
	if len(group.proposals.Proposals) != 1 {
		t.Errorf("Should have 1 proposal, got %d", len(group.proposals.Proposals))
	}
}

func TestGroupAccessors_ReturnCopies(t *testing.T) {
	credWithKey, _, err := credentials.GenerateCredentialWithKey([]byte("AccessorUser"))
	if err != nil {
		t.Fatalf("GenerateCredentialWithKey failed: %v", err)
	}

	keyPackage, kpPrivKeys, err := keypackages.Generate(credWithKey, keypackages.MLS128DHKEMP256)
	if err != nil {
		t.Fatalf("Generate KeyPackage failed: %v", err)
	}

	groupID, err := NewGroupIDRandom()
	if err != nil {
		t.Fatalf("NewGroupIDRandom failed: %v", err)
	}

	g, err := NewGroup(groupID, ciphersuite.MLS128DHKEMP256, keyPackage, kpPrivKeys)
	if err != nil {
		t.Fatalf("NewGroup failed: %v", err)
	}

	g.SetPaddingSize(32)
	if g.PaddingSize() != 32 {
		t.Fatalf("PaddingSize() = %d, want 32", g.PaddingSize())
	}

	groupIDCopy := g.ID()
	if groupIDCopy == nil || !bytes.Equal(groupIDCopy.AsSlice(), g.groupID.AsSlice()) {
		t.Fatal("GroupID() returned wrong value")
	}
	groupIDCopy.Value[0] ^= 0xFF
	if bytes.Equal(groupIDCopy.AsSlice(), g.groupID.AsSlice()) {
		t.Fatal("GroupID() should return a copy")
	}

	contextCopy := g.GroupContext()
	if contextCopy == nil || !bytes.Equal(contextCopy.GroupID.AsSlice(), g.groupContext.GroupID.AsSlice()) {
		t.Fatal("GroupContext() returned wrong value")
	}
	contextCopy.GroupID.Value[0] ^= 0xFF
	if bytes.Equal(contextCopy.GroupID.AsSlice(), g.groupContext.GroupID.AsSlice()) {
		t.Fatal("GroupContext() should return a deep copy")
	}

	if g.CipherSuite() != g.cipherSuite {
		t.Fatal("CipherSuite() returned wrong value")
	}
	if g.Epoch() != g.epoch {
		t.Fatal("Epoch() returned wrong value")
	}
	if g.OwnLeafIndex() != g.ownLeafIndex {
		t.Fatal("OwnLeafIndex() returned wrong value")
	}
}

func TestGroupRemoveMember(t *testing.T) {
	// Create initial group
	credWithKey, _, err := credentials.GenerateCredentialWithKey([]byte("Creator"))
	if err != nil {
		t.Fatalf("GenerateCredentialWithKey failed: %v", err)
	}

	keyPackage, kpPrivKeys, err := keypackages.Generate(credWithKey, keypackages.MLS128DHKEMP256)
	if err != nil {
		t.Fatalf("Generate KeyPackage failed: %v", err)
	}

	groupID, _ := NewGroupIDRandom()
	group, err := NewGroup(groupID, ciphersuite.MLS128DHKEMP256, keyPackage, kpPrivKeys)
	if err != nil {
		t.Fatalf("NewGroup failed: %v", err)
	}

	// Remove member (leaf 0)
	proposal, err := group.RemoveMember(NewLeafNodeIndex(0))
	if err != nil {
		t.Fatalf("RemoveMember failed: %v", err)
	}

	if proposal == nil {
		t.Fatal("Proposal should not be nil")
	}

	if proposal.Type != ProposalTypeRemove {
		t.Errorf("Proposal type should be Remove, got %d", proposal.Type)
	}
}

func TestGroupRevokeProposal(t *testing.T) {
	credWithKey, _, err := credentials.GenerateCredentialWithKey([]byte("Creator"))
	if err != nil {
		t.Fatalf("GenerateCredentialWithKey failed: %v", err)
	}

	keyPackage, kpPrivKeys, err := keypackages.Generate(credWithKey, keypackages.MLS128DHKEMP256)
	if err != nil {
		t.Fatalf("Generate KeyPackage failed: %v", err)
	}

	groupID, _ := NewGroupIDRandom()
	g, err := NewGroup(groupID, ciphersuite.MLS128DHKEMP256, keyPackage, kpPrivKeys)
	if err != nil {
		t.Fatalf("NewGroup failed: %v", err)
	}

	newCred, _, err := credentials.GenerateCredentialWithKey([]byte("NewMember"))
	if err != nil {
		t.Fatalf("GenerateCredentialWithKey failed: %v", err)
	}
	newKeyPackage, _, err := keypackages.Generate(newCred, keypackages.MLS128DHKEMP256)
	if err != nil {
		t.Fatalf("Generate KeyPackage failed: %v", err)
	}

	proposal, err := g.AddMember(newKeyPackage)
	if err != nil {
		t.Fatalf("AddMember failed: %v", err)
	}
	ref := []byte("proposal-ref-1")
	g.StoreProposalWithRef(proposal, g.OwnLeafIndex(), ref)

	if got := len(g.Proposals().Proposals); got != 2 {
		t.Fatalf("proposal count before revoke = %d, want 2", got)
	}
	if !g.RevokeProposal(ref) {
		t.Fatal("RevokeProposal returned false, want true")
	}
	if got := len(g.Proposals().Proposals); got != 1 {
		t.Fatalf("proposal count after revoke = %d, want 1", got)
	}
	if _, ok := g.proposalByRef[string(ref)]; ok {
		t.Fatal("proposalByRef still contains revoked proposal")
	}
	if g.RevokeProposal([]byte("missing-ref")) {
		t.Fatal("RevokeProposal returned true for missing ref")
	}
}

func TestGroupCommit(t *testing.T) {
	// Create initial group
	credWithKey, _, err := credentials.GenerateCredentialWithKey([]byte("Creator"))
	if err != nil {
		t.Fatalf("GenerateCredentialWithKey failed: %v", err)
	}

	keyPackage, kpPrivKeys, err := keypackages.Generate(credWithKey, keypackages.MLS128DHKEMP256)
	if err != nil {
		t.Fatalf("Generate KeyPackage failed: %v", err)
	}

	groupID, _ := NewGroupIDRandom()
	group, err := NewGroup(groupID, ciphersuite.MLS128DHKEMP256, keyPackage, kpPrivKeys)
	if err != nil {
		t.Fatalf("NewGroup failed: %v", err)
	}

	// Add a proposal
	newCred, _, _ := credentials.GenerateCredentialWithKey([]byte("NewMember"))
	newKeyPackage, _, _ := keypackages.Generate(newCred, keypackages.MLS128DHKEMP256)
	_, _ = group.AddMember(newKeyPackage)

	// Commit
	sigPriv := ciphersuite.NewSignaturePrivateKey(kpPrivKeys.SignatureKey)
	sigPub := sigPriv.PublicKey()
	stagedCommit, err := group.Commit(sigPriv, sigPub, nil)
	if err != nil {
		t.Fatalf("Commit failed: %v", err)
	}

	if stagedCommit == nil {
		t.Fatal("StagedCommit should not be nil")
	}
	if group.State() != StatePendingCommit {
		t.Errorf("Group state should be StatePendingCommit, got %d", group.State())
	}

	// Merge commit
	err = group.MergeCommit(stagedCommit)
	if err != nil {
		t.Fatalf("MergeCommit failed: %v", err)
	}

	if group.State() != StateOperational {
		t.Errorf("Group state should be StateOperational, got %d", group.State())
	}
	if group.epoch.AsUint64() != 1 {
		t.Errorf("Epoch should be 1 after commit, got %d", group.epoch.AsUint64())
	}
}

func TestProposalStore(t *testing.T) {
	ps := NewProposalStore()

	if ps == nil {
		t.Fatal("NewProposalStore returned nil")
	}

	// Add proposal
	proposal := &Proposal{Type: ProposalTypeAdd}
	ps.AddProposal(proposal, NewLeafNodeIndex(0))

	if len(ps.Proposals) != 1 {
		t.Errorf("Should have 1 proposal, got %d", len(ps.Proposals))
	}

	// Clear
	ps.Clear()

	if len(ps.Proposals) != 0 {
		t.Errorf("Should have 0 proposals after clear, got %d", len(ps.Proposals))
	}
}

func TestGroupState(t *testing.T) {
	// Create initial group
	credWithKey, _, err := credentials.GenerateCredentialWithKey([]byte("Creator"))
	if err != nil {
		t.Fatalf("GenerateCredentialWithKey failed: %v", err)
	}

	keyPackage, kpPrivKeys, err := keypackages.Generate(credWithKey, keypackages.MLS128DHKEMP256)
	if err != nil {
		t.Fatalf("Generate KeyPackage failed: %v", err)
	}

	groupID, _ := NewGroupIDRandom()
	group, err := NewGroup(groupID, ciphersuite.MLS128DHKEMP256, keyPackage, kpPrivKeys)
	if err != nil {
		t.Fatalf("NewGroup failed: %v", err)
	}

	// Verify initial state
	if group.State() != StateOperational {
		t.Errorf("Initial state should be StateOperational, got %d", group.State())
	}

	// Create commit to change state
	newCred, _, _ := credentials.GenerateCredentialWithKey([]byte("NewMember"))
	newKeyPackage, _, _ := keypackages.Generate(newCred, keypackages.MLS128DHKEMP256)
	_, _ = group.AddMember(newKeyPackage)
	sigPriv := ciphersuite.NewSignaturePrivateKey(kpPrivKeys.SignatureKey)
	sigPub := sigPriv.PublicKey()
	_, _ = group.Commit(sigPriv, sigPub, nil)

	if group.State() != StatePendingCommit {
		t.Errorf("State should be StatePendingCommit, got %d", group.State())
	}
}

func TestDiscardPendingCommit_ZeroesPendingLeafKey(t *testing.T) {
	t.Parallel()

	group, _, kpPrivKeys, _ := setupTwoMemberGroup(t)

	newCred, _, err := credentials.GenerateCredentialWithKey([]byte("NewMember"))
	if err != nil {
		t.Fatalf("GenerateCredentialWithKey(new member) failed: %v", err)
	}
	newKeyPackage, _, err := keypackages.Generate(newCred, keypackages.MLS128DHKEMP256)
	if err != nil {
		t.Fatalf("Generate KeyPackage(new member) failed: %v", err)
	}
	if _, err := group.AddMember(newKeyPackage); err != nil {
		t.Fatalf("AddMember failed: %v", err)
	}

	sigPriv := ciphersuite.NewSignaturePrivateKey(kpPrivKeys.SignatureKey)
	if _, err := group.Commit(sigPriv, sigPriv.PublicKey(), nil); err != nil {
		t.Fatalf("Commit failed: %v", err)
	}
	if group.State() != StatePendingCommit {
		t.Fatalf("State should be StatePendingCommit, got %d", group.State())
	}
	if len(group.pendingLeafKey) == 0 {
		t.Fatal("pendingLeafKey should be populated for a staged commit")
	}

	backing := group.pendingLeafKey
	if err := group.DiscardPendingCommit(); err != nil {
		t.Fatalf("DiscardPendingCommit failed: %v", err)
	}
	if group.pendingLeafKey != nil {
		t.Fatal("pendingLeafKey should be nil after discard")
	}
	for i, b := range backing {
		if b != 0 {
			t.Fatalf("pendingLeafKey byte %d not zeroed: got %d", i, b)
		}
	}
}

func TestClearProposals_ZeroesPendingUpdatePrivKey(t *testing.T) {
	t.Parallel()

	group, _, kpPrivKeys, _ := setupTwoMemberGroup(t)
	sigPriv := ciphersuite.NewSignaturePrivateKey(kpPrivKeys.SignatureKey)

	if _, err := group.SelfUpdate(sigPriv); err != nil {
		t.Fatalf("SelfUpdate failed: %v", err)
	}
	if len(group.pendingUpdatePrivKey) == 0 {
		t.Fatal("pendingUpdatePrivKey should be populated after SelfUpdate")
	}

	backing := group.pendingUpdatePrivKey
	group.ClearProposals()
	if group.pendingUpdatePrivKey != nil {
		t.Fatal("pendingUpdatePrivKey should be nil after ClearProposals")
	}
	for i, b := range backing {
		if b != 0 {
			t.Fatalf("pendingUpdatePrivKey byte %d not zeroed: got %d", i, b)
		}
	}
}

func TestSelfUpdate_ZeroesReplacedPendingUpdatePrivKey(t *testing.T) {
	t.Parallel()

	group, _, kpPrivKeys, _ := setupTwoMemberGroup(t)
	sigPriv := ciphersuite.NewSignaturePrivateKey(kpPrivKeys.SignatureKey)

	if _, err := group.SelfUpdate(sigPriv); err != nil {
		t.Fatalf("first SelfUpdate failed: %v", err)
	}
	if len(group.pendingUpdatePrivKey) == 0 {
		t.Fatal("pendingUpdatePrivKey should be populated after first SelfUpdate")
	}
	oldBacking := group.pendingUpdatePrivKey

	if _, err := group.SelfUpdate(sigPriv); err != nil {
		t.Fatalf("second SelfUpdate failed: %v", err)
	}
	if len(group.pendingUpdatePrivKey) == 0 {
		t.Fatal("pendingUpdatePrivKey should be populated after second SelfUpdate")
	}
	if &group.pendingUpdatePrivKey[0] == &oldBacking[0] {
		t.Fatal("pendingUpdatePrivKey should be replaced with a new backing slice")
	}
	for i, b := range oldBacking {
		if b != 0 {
			t.Fatalf("replaced pendingUpdatePrivKey byte %d not zeroed: got %d", i, b)
		}
	}
}

func TestSetPathNodePrivKey_ZeroesReplacedValue(t *testing.T) {
	t.Parallel()

	g := &Group{}
	nodeIdx := treesync.NodeIndex(7)
	first := []byte{1, 2, 3, 4}
	g.setPathNodePrivKey(nodeIdx, first)
	backing := g.pathNodePrivKeys[nodeIdx]

	second := []byte{9, 8, 7, 6}
	g.setPathNodePrivKey(nodeIdx, second)

	if got := g.pathNodePrivKeys[nodeIdx]; !bytes.Equal(got, second) {
		t.Fatalf("pathNodePrivKeys[%d] = %v, want %v", nodeIdx, got, second)
	}
	for i, b := range backing {
		if b != 0 {
			t.Fatalf("replaced pathNodePrivKeys byte %d not zeroed: got %d", i, b)
		}
	}
}

func TestDeletePathNodePrivKey_ZeroesValue(t *testing.T) {
	t.Parallel()

	g := &Group{}
	nodeIdx := treesync.NodeIndex(11)
	key := []byte{4, 3, 2, 1}
	g.setPathNodePrivKey(nodeIdx, key)
	backing := g.pathNodePrivKeys[nodeIdx]

	g.deletePathNodePrivKey(nodeIdx)
	if _, ok := g.pathNodePrivKeys[nodeIdx]; ok {
		t.Fatalf("pathNodePrivKeys[%d] should be deleted", nodeIdx)
	}
	for i, b := range backing {
		if b != 0 {
			t.Fatalf("deleted pathNodePrivKeys byte %d not zeroed: got %d", i, b)
		}
	}
}

func TestProcessPublicMessage_StoresProposal(t *testing.T) {
	credWithKey, _, err := credentials.GenerateCredentialWithKey([]byte("Creator"))
	if err != nil {
		t.Fatalf("GenerateCredentialWithKey failed: %v", err)
	}

	keyPackage, kpPrivKeys, err := keypackages.Generate(credWithKey, keypackages.MLS128DHKEMP256)
	if err != nil {
		t.Fatalf("Generate KeyPackage failed: %v", err)
	}

	groupID, _ := NewGroupIDRandom()
	group, err := NewGroup(groupID, ciphersuite.MLS128DHKEMP256, keyPackage, kpPrivKeys)
	if err != nil {
		t.Fatalf("NewGroup failed: %v", err)
	}

	proposal := NewRemoveProposal(group.ownLeafIndex)
	pmContent := framing.FramedContent{
		GroupID: group.groupID.AsSlice(),
		Epoch:   group.epoch.AsUint64(),
		Sender:  framing.Sender{Type: framing.SenderTypeMember, LeafIndex: uint32(group.ownLeafIndex)},
		Body:    framing.ProposalBody{Data: ProposalMarshal(proposal)},
	}

	sigPriv := ciphersuite.NewSignaturePrivateKey(kpPrivKeys.SignatureKey)
	pm, err := framing.NewPublicMessage(
		pmContent,
		sigPriv,
		group.groupContext.Marshal(),
		group.epochSecrets.MembershipKey,
		group.cipherSuite,
	)
	if err != nil {
		t.Fatalf("NewPublicMessage failed: %v", err)
	}

	if err := group.ProcessPublicMessage(pm); err != nil {
		t.Fatalf("ProcessPublicMessage failed: %v", err)
	}

	if len(group.proposals.Proposals) != 1 {
		t.Fatalf("stored proposals = %d, want 1", len(group.proposals.Proposals))
	}
}

func TestProcessPublicMessage_RejectsCommitWithPath(t *testing.T) {
	credWithKey, _, err := credentials.GenerateCredentialWithKey([]byte("Creator"))
	if err != nil {
		t.Fatalf("GenerateCredentialWithKey failed: %v", err)
	}

	keyPackage, kpPrivKeys, err := keypackages.Generate(credWithKey, keypackages.MLS128DHKEMP256)
	if err != nil {
		t.Fatalf("Generate KeyPackage failed: %v", err)
	}

	groupID, _ := NewGroupIDRandom()
	group, err := NewGroup(groupID, ciphersuite.MLS128DHKEMP256, keyPackage, kpPrivKeys)
	if err != nil {
		t.Fatalf("NewGroup failed: %v", err)
	}

	pmContent := framing.FramedContent{
		GroupID: group.groupID.AsSlice(),
		Epoch:   group.epoch.AsUint64(),
		Sender:  framing.Sender{Type: framing.SenderTypeMember, LeafIndex: uint32(group.ownLeafIndex)},
		Body: framing.CommitBody{Data: (&Commit{
			Path: &UpdatePath{LeafNode: &treesync.LeafNodeData{
				EncryptionKey:  []byte{1},
				SignatureKey:   keyPackage.LeafNode.SignatureKey,
				Credential:     keyPackage.LeafNode.Credential,
				Capabilities:   &treesync.LeafNodeCapabilities{},
				Lifetime:       &treesync.LeafNodeLifetime{},
				LeafNodeSource: 3,
				Signature:      []byte{1},
			}},
		}).Marshal()},
	}

	sigPriv := ciphersuite.NewSignaturePrivateKey(kpPrivKeys.SignatureKey)
	pm, err := framing.NewPublicMessage(
		pmContent,
		sigPriv,
		group.groupContext.Marshal(),
		group.epochSecrets.MembershipKey,
		group.cipherSuite,
	)
	if err != nil {
		t.Fatalf("NewPublicMessage failed: %v", err)
	}

	err = group.ProcessPublicMessage(pm)
	if err == nil {
		t.Fatal("expected error for commit with path")
	}
}

// sealPrivateProposal seals proposal as a PrivateMessage from sender's leaf, with a copy of the epoch's secret
// tree.
func sealPrivateProposal(t *testing.T, sender *Group, sigPriv *ciphersuite.SignaturePrivateKey, proposal *Proposal) *framing.PrivateMessage {
	t.Helper()
	pm, err := framing.Encrypt(framing.EncryptParams{
		Content: framing.FramedContent{
			GroupID:           sender.groupID.AsSlice(),
			Epoch:             sender.epoch.AsUint64(),
			Sender:            framing.Sender{Type: framing.SenderTypeMember, LeafIndex: uint32(sender.ownLeafIndex)},
			AuthenticatedData: []byte{},
			Body:              framing.ProposalBody{Data: ProposalMarshal(proposal)},
		},
		SenderLeafIndex:  uint32(sender.ownLeafIndex),
		CipherSuite:      sender.cipherSuite,
		SenderDataSecret: sender.epochSecrets.SenderDataSecret,
		SecretTree:       copyOfSecretTree(t, sender),
		SigKey:           sigPriv,
		GroupContext:     sender.groupContext.Marshal(),
	})
	if err != nil {
		t.Fatalf("Encrypt failed: %v", err)
	}
	return pm
}

// TestProcessPrivateMessage_Proposal checks that a proposal sent as a PrivateMessage by another member is stored,
// and that the sender refuses its own copy with framing.ErrOwnMessage.
func TestProcessPrivateMessage_Proposal(t *testing.T) {
	aliceGroup, bobGroup, alice, _ := makeTwoMemberGroups(t)
	pm := sealPrivateProposal(t, aliceGroup, alice.sigPriv, NewRemoveProposal(bobGroup.ownLeafIndex))
	if err := bobGroup.ProcessPrivateMessage(pm); err != nil {
		t.Fatalf("ProcessPrivateMessage failed: %v", err)
	}
	if len(bobGroup.proposals.Proposals) == 0 {
		t.Error("proposal was not stored")
	}
	if err := aliceGroup.ProcessPrivateMessage(pm); !errors.Is(err, framing.ErrOwnMessage) {
		t.Fatalf("sender ProcessPrivateMessage(own message): err = %v, want framing.ErrOwnMessage", err)
	}
}

// TestProcessPrivateMessage_AddProposal checks that an Add proposal sent as a PrivateMessage by another member is
// stored.
func TestProcessPrivateMessage_AddProposal(t *testing.T) {
	aliceGroup, bobGroup, alice, _ := makeTwoMemberGroups(t)
	newCred, _, err := credentials.GenerateCredentialWithKey([]byte("NewMember"))
	if err != nil {
		t.Fatalf("GenerateCredentialWithKey failed: %v", err)
	}
	newKp, _, err := keypackages.Generate(newCred, keypackages.MLS128DHKEMP256)
	if err != nil {
		t.Fatalf("Generate KeyPackage failed: %v", err)
	}
	pm := sealPrivateProposal(t, aliceGroup, alice.sigPriv, NewAddProposal(newKp))
	if err := bobGroup.ProcessPrivateMessage(pm); err != nil {
		t.Fatalf("ProcessPrivateMessage failed: %v", err)
	}
	if len(bobGroup.proposals.Proposals) == 0 {
		t.Error("proposal was not stored")
	}
}

// TestProcessPrivateMessage_Commit verifies that un commit enviado como PrivateMessage
// TestProcessPrivateMessage_Commit verifies that a private commit message is
// processed correctly: the receiver decrypts it, verifies the signature,
// applies the commit, and advances to the next epoch.
func TestProcessPrivateMessage_Commit(t *testing.T) {
	aliceGroup, bobGroup, alice, _ := makeTwoMemberGroups(t)

	// Alice adds Charlie so the UpdatePath is non-trivial.
	charlie := newTestUser(t, "charlie-pm-commit")
	if _, err := aliceGroup.AddMember(charlie.kp); err != nil {
		t.Fatalf("AddMember: %v", err)
	}

	// Alice creates the commit in epoch 1.
	sc, err := aliceGroup.CommitWithFormat(alice.sigPriv, alice.sigPub, nil, framing.WireFormatPrivateMessage)
	if err != nil {
		t.Fatalf("Commit: %v", err)
	}

	// Encrypt the commit as a PrivateMessage using Alice's epoch 1 secrets.
	// Tanto alice como bob comparten los sames EpochSecrets y SecretTree (ver makeTwoMemberGroups).
	pm, err := framing.Encrypt(framing.EncryptParams{
		AuthContent:      sc.authenticatedContent,
		SenderLeafIndex:  uint32(aliceGroup.ownLeafIndex),
		CipherSuite:      aliceGroup.cipherSuite,
		PaddingSize:      0,
		SenderDataSecret: aliceGroup.epochSecrets.SenderDataSecret,
		SecretTree:       aliceGroup.secretTree,
	})
	if err != nil {
		t.Fatalf("Encrypt commit as PrivateMessage: %v", err)
	}

	// Alice merges her own commit and moves to epoch 2.
	if err := aliceGroup.MergeCommit(sc); err != nil {
		t.Fatalf("MergeCommit(alice): %v", err)
	}
	if aliceGroup.epoch.AsUint64() != 2 {
		t.Fatalf("alice epoch = %d, want 2", aliceGroup.epoch.AsUint64())
	}

	// Bob processes the PrivateMessage commit and must also move to epoch 2.
	if err := bobGroup.ProcessPrivateMessage(pm); err != nil {
		t.Fatalf("ProcessPrivateMessage(bob): %v", err)
	}
	if bobGroup.epoch.AsUint64() != 2 {
		t.Fatalf("bob epoch = %d, want 2", bobGroup.epoch.AsUint64())
	}
}

// TestProcessPrivateMessage_WrongEpoch verifies that messages from another epoch are rejected.
func TestProcessPrivateMessage_WrongEpoch(t *testing.T) {
	aliceGroup, _, alice, _ := makeTwoMemberGroups(t)

	// Create a valid epoch 1 message and then falsify the wire epoch.
	content := framing.FramedContent{
		GroupID:           aliceGroup.groupID.AsSlice(),
		Epoch:             aliceGroup.epoch.AsUint64(),
		Sender:            framing.Sender{Type: framing.SenderTypeMember, LeafIndex: uint32(aliceGroup.ownLeafIndex)},
		AuthenticatedData: []byte{},
		Body:              framing.ProposalBody{Data: ProposalMarshal(NewRemoveProposal(aliceGroup.ownLeafIndex))},
	}
	pm, err := framing.Encrypt(framing.EncryptParams{
		Content:          content,
		SenderLeafIndex:  uint32(aliceGroup.ownLeafIndex),
		CipherSuite:      aliceGroup.cipherSuite,
		PaddingSize:      0,
		SenderDataSecret: aliceGroup.epochSecrets.SenderDataSecret,
		SecretTree:       aliceGroup.secretTree,
		SigKey:           alice.sigPriv,
		GroupContext:     aliceGroup.groupContext.Marshal(),
	})
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}

	// Alterar la época en los fields en claro del PrivateMessage.
	pm.Epoch = 99

	if err := aliceGroup.ProcessPrivateMessage(pm); err == nil {
		t.Fatal("expected error for wrong epoch, got nil")
	}
}

// TestProcessPrivateMessage_InvalidSignature verifies that messages with an
// invalid signature are rejected. The content is encrypted with a signing key
// that does not match the sender's key in the tree, so FramedContentTBS
// verification must fail.
func TestProcessPrivateMessage_InvalidSignature(t *testing.T) {
	aliceGroup, bobGroup, _, _ := makeTwoMemberGroups(t)

	// Create an impostor signing key that does not belong to any member.
	impostor := newTestUser(t, "impostor")

	// Create un proposal desde el punto de vista de alice (leaf 0), pero firmado
	// with the impostor key. Bob's tree still contains Alice's public key
	// en leaf 0, por lo que la verificación failsrá.
	content := framing.FramedContent{
		GroupID:           bobGroup.groupID.AsSlice(),
		Epoch:             bobGroup.epoch.AsUint64(),
		Sender:            framing.Sender{Type: framing.SenderTypeMember, LeafIndex: uint32(aliceGroup.ownLeafIndex)},
		AuthenticatedData: []byte{},
		Body:              framing.ProposalBody{Data: ProposalMarshal(NewRemoveProposal(aliceGroup.ownLeafIndex))},
	}
	pm, err := framing.Encrypt(framing.EncryptParams{
		Content:          content,
		SenderLeafIndex:  uint32(aliceGroup.ownLeafIndex),
		CipherSuite:      bobGroup.cipherSuite,
		PaddingSize:      0,
		SenderDataSecret: bobGroup.epochSecrets.SenderDataSecret,
		SecretTree:       bobGroup.secretTree,
		SigKey:           impostor.sigPriv, // invalid signature
		GroupContext:     bobGroup.groupContext.Marshal(),
	})
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}

	if err := bobGroup.ProcessPrivateMessage(pm); err == nil {
		t.Fatal("expected signature verification failure, got nil")
	}
}

// TestProcessPrivateMessage_NilMessage tests that nil message returns error.
func TestProcessPrivateMessage_NilMessage(t *testing.T) {
	credWithKey, _, err := credentials.GenerateCredentialWithKey([]byte("Creator"))
	if err != nil {
		t.Fatalf("GenerateCredentialWithKey failed: %v", err)
	}

	keyPackage, kpPrivKeys, err := keypackages.Generate(credWithKey, keypackages.MLS128DHKEMP256)
	if err != nil {
		t.Fatalf("Generate KeyPackage failed: %v", err)
	}

	groupID, _ := NewGroupIDRandom()
	group, err := NewGroup(groupID, ciphersuite.MLS128DHKEMP256, keyPackage, kpPrivKeys)
	if err != nil {
		t.Fatalf("NewGroup failed: %v", err)
	}

	if err := group.ProcessPrivateMessage(nil); err == nil {
		t.Error("expected error for nil message")
	}
}

// TestProcessPrivateMessage_NoSecrets tests error when secrets not available.
func TestProcessPrivateMessage_NoSecrets(t *testing.T) {
	credWithKey, _, err := credentials.GenerateCredentialWithKey([]byte("Creator"))
	if err != nil {
		t.Fatalf("GenerateCredentialWithKey failed: %v", err)
	}

	keyPackage, kpPrivKeys, err := keypackages.Generate(credWithKey, keypackages.MLS128DHKEMP256)
	if err != nil {
		t.Fatalf("Generate KeyPackage failed: %v", err)
	}

	groupID, _ := NewGroupIDRandom()
	group, err := NewGroup(groupID, ciphersuite.MLS128DHKEMP256, keyPackage, kpPrivKeys)
	if err != nil {
		t.Fatalf("NewGroup failed: %v", err)
	}

	// Clear secrets
	group.epochSecrets.SenderDataSecret = nil

	pm := &framing.PrivateMessage{
		GroupID: group.groupID.AsSlice(),
		Epoch:   group.epoch.AsUint64(),
	}

	if err := group.ProcessPrivateMessage(pm); err == nil {
		t.Error("expected error when secrets not available")
	}
}

func TestBranch(t *testing.T) {
	// Create a 3-member group
	cred1, _, err := credentials.GenerateCredentialWithKey([]byte("Alice"))
	if err != nil {
		t.Fatalf("GenerateCredentialWithKey: %v", err)
	}
	kp1, kpPriv1, err := keypackages.Generate(cred1, keypackages.MLS128DHKEMP256)
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}

	groupID, _ := NewGroupIDRandom()
	g, err := NewGroup(groupID, ciphersuite.MLS128DHKEMP256, kp1, kpPriv1)
	if err != nil {
		t.Fatalf("NewGroup: %v", err)
	}

	// Add Bob
	cred2, _, _ := credentials.GenerateCredentialWithKey([]byte("Bob"))
	kp2, _, _ := keypackages.Generate(cred2, keypackages.MLS128DHKEMP256)
	_, err = g.AddMember(kp2)
	if err != nil {
		t.Fatalf("AddMember bob: %v", err)
	}
	sigPriv1 := ciphersuite.NewSignaturePrivateKey(kpPriv1.SignatureKey)
	stagedCommit, err := g.Commit(sigPriv1, sigPriv1.PublicKey(), nil)
	if err != nil {
		t.Fatalf("Commit: %v", err)
	}
	err = g.MergeCommit(stagedCommit)
	if err != nil {
		t.Fatalf("MergeCommit: %v", err)
	}

	// Add Charlie
	cred3, _, _ := credentials.GenerateCredentialWithKey([]byte("Charlie"))
	kp3, _, _ := keypackages.Generate(cred3, keypackages.MLS128DHKEMP256)
	_, err = g.AddMember(kp3)
	if err != nil {
		t.Fatalf("AddMember charlie: %v", err)
	}
	stagedCommit, err = g.Commit(sigPriv1, sigPriv1.PublicKey(), nil)
	if err != nil {
		t.Fatalf("Commit: %v", err)
	}
	err = g.MergeCommit(stagedCommit)
	if err != nil {
		t.Fatalf("MergeCommit: %v", err)
	}

	if g.MemberCount() != 3 {
		t.Fatalf("expected 3 members, got %d", g.MemberCount())
	}

	// Branch: create sub-group with Alice (own identity) + Charlie
	credBranch1, _, _ := credentials.GenerateCredentialWithKey([]byte("Alice-Branch"))
	kpBranch1, kpPrivBranch1, err := keypackages.Generate(credBranch1, keypackages.MLS128DHKEMP256)
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	credBranch2, _, _ := credentials.GenerateCredentialWithKey([]byte("Charlie-Branch"))
	kpBranch2, _, err := keypackages.Generate(credBranch2, keypackages.MLS128DHKEMP256)
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}

	branchGroup, err := Branch(g, kpBranch1, kpPrivBranch1, []*keypackages.KeyPackage{kpBranch2})
	if err != nil {
		t.Fatalf("Branch: %v", err)
	}

	// The branch group should have 1 member (committer) + 1 pending Add proposal
	if branchGroup.MemberCount() != 1 {
		t.Fatalf("expected 1 member in branch group, got %d", branchGroup.MemberCount())
	}

	proposals := branchGroup.Proposals()
	if len(proposals.Proposals) != 2 { // 1 Branch PSK + 1 Add
		t.Fatalf("expected 2 proposals (branch PSK + add), got %d", len(proposals.Proposals))
	}

	// First proposal should be Branch PSK
	var foundBranch bool
	var foundAdd bool
	for _, sp := range proposals.Proposals {
		if sp.Proposal.Type == ProposalTypePreSharedKey {
			foundBranch = true
			if sp.Proposal.PreSharedKey.PskID.Usage != uint8(schedule.ResumptionUsageBranch) {
				t.Errorf("expected Branch PSK usage, got %d", sp.Proposal.PreSharedKey.PskID.Usage)
			}
		}
		if sp.Proposal.Type == ProposalTypeAdd {
			foundAdd = true
		}
	}
	if !foundBranch {
		t.Error("branch PSK proposal not found")
	}
	if !foundAdd {
		t.Error("add proposal not found")
	}

	// Branch group should have a resumption PSK cached
	oldGC := g.GroupContext()
	resumptionKey := ResumptionPskCacheKey(oldGC.GroupID.AsSlice(), oldGC.Epoch.AsUint64())
	if _, ok := branchGroup.resumptionPsks[resumptionKey]; !ok {
		t.Error("resumption PSK not loaded in branch group")
	}
}

func TestBranch_NilGroup(t *testing.T) {
	t.Parallel()
	cred, _, _ := credentials.GenerateCredentialWithKey([]byte("A"))
	kp, kpPriv, _ := keypackages.Generate(cred, keypackages.MLS128DHKEMP256)
	_, err := Branch(nil, kp, kpPriv, nil)
	if err == nil {
		t.Fatal("expected error for nil group")
	}
}

func TestBranch_NilOwnKeyPackage(t *testing.T) {
	t.Parallel()
	cred, _, err := credentials.GenerateCredentialWithKey([]byte("A"))
	if err != nil {
		t.Fatalf("GenerateCredentialWithKey: %v", err)
	}
	kp, kpPriv, err := keypackages.Generate(cred, keypackages.MLS128DHKEMP256)
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	groupID, _ := NewGroupIDRandom()
	g, err := NewGroup(groupID, ciphersuite.MLS128DHKEMP256, kp, kpPriv)
	if err != nil {
		t.Fatalf("NewGroup: %v", err)
	}
	_, err = Branch(g, nil, nil, nil)
	if err == nil {
		t.Fatal("expected error for nil own key package")
	}
}

// TestBranch_NoOtherMembers verifies a branch with only the caller (no other
// subgroup members yet) is valid — RFC §11.3 doesn't require more than one
// initial member; others can be added later via separate proposals.
func TestBranch_NoOtherMembers(t *testing.T) {
	t.Parallel()
	cred, _, err := credentials.GenerateCredentialWithKey([]byte("A"))
	if err != nil {
		t.Fatalf("GenerateCredentialWithKey: %v", err)
	}
	kp, kpPriv, err := keypackages.Generate(cred, keypackages.MLS128DHKEMP256)
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	groupID, _ := NewGroupIDRandom()
	g, err := NewGroup(groupID, ciphersuite.MLS128DHKEMP256, kp, kpPriv)
	if err != nil {
		t.Fatalf("NewGroup: %v", err)
	}
	credBranch, _, err := credentials.GenerateCredentialWithKey([]byte("A-Branch"))
	if err != nil {
		t.Fatalf("GenerateCredentialWithKey: %v", err)
	}
	kpBranch, kpPrivBranch, err := keypackages.Generate(credBranch, keypackages.MLS128DHKEMP256)
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	branchGroup, err := Branch(g, kpBranch, kpPrivBranch, nil)
	if err != nil {
		t.Fatalf("Branch: %v", err)
	}
	if branchGroup.MemberCount() != 1 {
		t.Fatalf("expected 1 member, got %d", branchGroup.MemberCount())
	}
}

func setupSoloGroupForBranch(t *testing.T) *Group {
	t.Helper()
	cred, _, err := credentials.GenerateCredentialWithKey([]byte("A"))
	if err != nil {
		t.Fatalf("GenerateCredentialWithKey: %v", err)
	}
	kp, kpPriv, err := keypackages.Generate(cred, keypackages.MLS128DHKEMP256)
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	groupID, _ := NewGroupIDRandom()
	g, err := NewGroup(groupID, ciphersuite.MLS128DHKEMP256, kp, kpPriv)
	if err != nil {
		t.Fatalf("NewGroup: %v", err)
	}
	return g
}

func TestBranch_OwnKeyPackageNilCredential(t *testing.T) {
	t.Parallel()
	g := setupSoloGroupForBranch(t)

	credBranch, _, err := credentials.GenerateCredentialWithKey([]byte("A-Branch"))
	if err != nil {
		t.Fatalf("GenerateCredentialWithKey: %v", err)
	}
	kpBranch, kpPrivBranch, err := keypackages.Generate(credBranch, keypackages.MLS128DHKEMP256)
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	kpBranch.LeafNode.Credential = nil

	_, err = Branch(g, kpBranch, kpPrivBranch, nil)
	if err == nil {
		t.Fatal("expected error for own key package with nil credential")
	}
}

func TestBranch_OtherMemberNilKeyPackage(t *testing.T) {
	t.Parallel()
	g := setupSoloGroupForBranch(t)

	credBranch, _, err := credentials.GenerateCredentialWithKey([]byte("A-Branch"))
	if err != nil {
		t.Fatalf("GenerateCredentialWithKey: %v", err)
	}
	kpBranch, kpPrivBranch, err := keypackages.Generate(credBranch, keypackages.MLS128DHKEMP256)
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}

	_, err = Branch(g, kpBranch, kpPrivBranch, []*keypackages.KeyPackage{nil})
	if err == nil {
		t.Fatal("expected error for nil other member key package")
	}
}

func TestBranch_OtherMemberNilCredential(t *testing.T) {
	t.Parallel()
	g := setupSoloGroupForBranch(t)

	credBranch, _, err := credentials.GenerateCredentialWithKey([]byte("A-Branch"))
	if err != nil {
		t.Fatalf("GenerateCredentialWithKey: %v", err)
	}
	kpBranch, kpPrivBranch, err := keypackages.Generate(credBranch, keypackages.MLS128DHKEMP256)
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}

	credOther, _, err := credentials.GenerateCredentialWithKey([]byte("Other-Branch"))
	if err != nil {
		t.Fatalf("GenerateCredentialWithKey: %v", err)
	}
	kpOther, _, err := keypackages.Generate(credOther, keypackages.MLS128DHKEMP256)
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	kpOther.LeafNode.Credential = nil

	_, err = Branch(g, kpBranch, kpPrivBranch, []*keypackages.KeyPackage{kpOther})
	if err == nil {
		t.Fatal("expected error for other member with nil credential")
	}
}

// epochZeroSuites covers the signature schemes and hash functions that NewGroup
// supports (SHA-256 and SHA-512 key schedules).
var epochZeroSuites = []struct {
	name string
	cs   ciphersuite.CipherSuite
}{
	{"CS1", ciphersuite.MLS128DHKEMX25519},
	{"CS2", ciphersuite.MLS128DHKEMP256},
	{"CS3", ciphersuite.MLS128DHKEMX25519ChaCha20},
	{"CS5", ciphersuite.MLS256DHKEMP521AES256GCM},
}

// newEpochZeroMember creates a KeyPackage, its private keys and the signature key for a
// member called name, for the cipher suite cs.
func newEpochZeroMember(t *testing.T, name string, cs ciphersuite.CipherSuite) (*keypackages.KeyPackage, *keypackages.KeyPackagePrivateKeys, *ciphersuite.SignaturePrivateKey) {
	t.Helper()
	cred, sigPriv, err := credentials.GenerateCredentialWithKeyForCS([]byte(name), cs)
	if err != nil {
		t.Fatalf("GenerateCredentialWithKeyForCS(%s, %v): %v", name, cs, err)
	}
	kp, priv, err := keypackages.Generate(cred, cs)
	if err != nil {
		t.Fatalf("keypackages.Generate(%s, %v): %v", name, cs, err)
	}
	return kp, priv, sigPriv
}

// rebuildEpochFromPublicValues runs the RFC 9420 §8 derivation with only public or
// attacker-known inputs: the init_secret of the previous epoch, a zero
// commit_secret, no PSK and the GroupContext of the epoch. Before epoch 0 used a random epoch_secret,
// NewGroup used exactly these inputs for epoch 0 (init_secret = 0^Nh).
func rebuildEpochFromPublicValues(t *testing.T, cs ciphersuite.CipherSuite, initSecret *ciphersuite.Secret, groupContext []byte) *schedule.EpochSecrets {
	t.Helper()
	ks := schedule.NewKeySchedule(cs, initSecret)
	ks.SetCommitSecret(ciphersuite.ZeroSecretCS(cs))
	if _, err := ks.ComputeJoinerSecret(groupContext); err != nil {
		t.Fatalf("ComputeJoinerSecret: %v", err)
	}
	if _, err := ks.ComputePskSecret(nil); err != nil {
		t.Fatalf("ComputePskSecret: %v", err)
	}
	if _, err := ks.ComputeEpochSecret(groupContext); err != nil {
		t.Fatalf("ComputeEpochSecret: %v", err)
	}
	es, err := ks.DeriveEpochSecrets()
	if err != nil {
		t.Fatalf("DeriveEpochSecrets: %v", err)
	}
	return es
}

// compareEpochSecrets splits the nine epoch secrets of a and b into the names of
// the ones that are equal and the ones that differ.
func compareEpochSecrets(a, b *schedule.EpochSecrets) (equal, differ []string) {
	pairs := []struct {
		name string
		x, y *ciphersuite.Secret
	}{
		{"sender_data_secret", a.SenderDataSecret, b.SenderDataSecret},
		{"encryption_secret", a.EncryptionSecret, b.EncryptionSecret},
		{"exporter_secret", a.ExporterSecret, b.ExporterSecret},
		{"authentication_secret", a.AuthenticationSecret, b.AuthenticationSecret},
		{"confirmation_key", a.ConfirmationKey, b.ConfirmationKey},
		{"membership_key", a.MembershipKey, b.MembershipKey},
		{"external_secret", a.ExternalSecret, b.ExternalSecret},
		{"resumption_secret", a.ResumptionSecret, b.ResumptionSecret},
		{"init_secret", a.InitSecret, b.InitSecret},
	}
	for _, p := range pairs {
		if p.x.Equal(p.y) {
			equal = append(equal, p.name)
		} else {
			differ = append(differ, p.name)
		}
	}
	return equal, differ
}

// TestNewGroupEpochZeroSecretsAreNotPublic checks that the epoch 0 secrets of a new group cannot be rebuilt
// from public data. NewGroup used to derive epoch 0 from a zero init_secret and commit_secret and no PSK, so
// anyone who knows the GroupContext could compute the secrets. RFC 9420 §11 requires the creator's
// epoch_secret to be "a fresh random value of size KDF.Nh".
func TestNewGroupEpochZeroSecretsAreNotPublic(t *testing.T) {
	for _, tc := range epochZeroSuites {
		t.Run(tc.name, func(t *testing.T) {
			kp, priv, _ := newEpochZeroMember(t, "alice", tc.cs)
			groupID, err := NewGroupIDRandom()
			if err != nil {
				t.Fatalf("NewGroupIDRandom: %v", err)
			}

			g1, err := NewGroup(groupID, tc.cs, kp, priv)
			if err != nil {
				t.Fatalf("NewGroup #1: %v", err)
			}
			g2, err := NewGroup(groupID, tc.cs, kp, priv)
			if err != nil {
				t.Fatalf("NewGroup #2: %v", err)
			}

			// Same public inputs: the two epoch 0 secret sets must still differ.
			if equal, _ := compareEpochSecrets(g1.EpochSecrets(), g2.EpochSecrets()); len(equal) > 0 {
				t.Fatalf("two groups created from the same inputs share epoch 0 secrets: %v", equal)
			}

			// No epoch 0 secret may match the rebuild from zeros over the public GroupContext.
			fromZeros := rebuildEpochFromPublicValues(t, tc.cs, ciphersuite.ZeroSecretCS(tc.cs), g1.groupContext.Marshal())
			if equal, _ := compareEpochSecrets(g1.EpochSecrets(), fromZeros); len(equal) > 0 {
				t.Fatalf("epoch 0 secrets reconstructible from zeros: %v", equal)
			}
		})
	}
}

// TestEpochOneSecretsAreNotPublic checks the epoch after the first Add. That Commit has no UpdatePath because
// the group has one member, so its commit_secret is zero by RFC 9420 §12.4.2. Its epoch 1 secrets still depend
// on the epoch 0 init_secret, so they must not be rebuildable from public data either.
func TestEpochOneSecretsAreNotPublic(t *testing.T) {
	for _, tc := range epochZeroSuites {
		t.Run(tc.name, func(t *testing.T) {
			aliceKP, alicePriv, aliceSig := newEpochZeroMember(t, "alice", tc.cs)
			bobKP, _, _ := newEpochZeroMember(t, "bob", tc.cs)
			groupID, err := NewGroupIDRandom()
			if err != nil {
				t.Fatalf("NewGroupIDRandom: %v", err)
			}

			g, err := NewGroup(groupID, tc.cs, aliceKP, alicePriv)
			if err != nil {
				t.Fatalf("NewGroup: %v", err)
			}
			fromZeros0 := rebuildEpochFromPublicValues(t, tc.cs, ciphersuite.ZeroSecretCS(tc.cs), g.groupContext.Marshal())

			if _, err := g.AddMember(bobKP); err != nil {
				t.Fatalf("AddMember: %v", err)
			}
			sc, err := g.Commit(aliceSig, aliceSig.PublicKey(), nil)
			if err != nil {
				t.Fatalf("Commit: %v", err)
			}
			if err := g.MergeCommit(sc); err != nil {
				t.Fatalf("MergeCommit: %v", err)
			}
			if g.epoch.AsUint64() != 1 {
				t.Fatalf("epoch = %d, want 1", g.epoch.AsUint64())
			}

			// An observer knows the epoch 0 init_secret (rebuilt from zeros) and the epoch 1 GroupContext.
			fromZeros1 := rebuildEpochFromPublicValues(t, tc.cs, fromZeros0.InitSecret, g.groupContext.Marshal())
			if equal, _ := compareEpochSecrets(g.EpochSecrets(), fromZeros1); len(equal) > 0 {
				t.Fatalf("epoch 1 secrets reconstructible from public data: %v", equal)
			}
		})
	}
}

// TestJoinFlowAfterRandomEpochZero checks that Add, Commit, Welcome and Join still work with a random epoch 0
// secret, and that the joiner derives the same epoch 1 secrets as the committer without any manual alignment.
func TestJoinFlowAfterRandomEpochZero(t *testing.T) {
	alice := newTestUser(t, "alice")
	bob := newTestUser(t, "bob")
	groupID, err := NewGroupIDRandom()
	if err != nil {
		t.Fatalf("NewGroupIDRandom: %v", err)
	}

	aliceGroup, err := NewGroup(groupID, ciphersuite.MLS128DHKEMP256, alice.kp, alice.priv)
	if err != nil {
		t.Fatalf("NewGroup: %v", err)
	}
	if _, err := aliceGroup.AddMember(bob.kp); err != nil {
		t.Fatalf("AddMember: %v", err)
	}
	sc, err := aliceGroup.Commit(alice.sigPriv, alice.sigPub, nil)
	if err != nil {
		t.Fatalf("Commit: %v", err)
	}
	joinerSecret := sc.JoinerSecret()
	if err := aliceGroup.MergeCommit(sc); err != nil {
		t.Fatalf("MergeCommit: %v", err)
	}
	welcome, err := aliceGroup.CreateWelcomeWithOpts(
		[]*keypackages.KeyPackage{bob.kp},
		alice.sigPriv,
		WithJoinerSecret(joinerSecret),
		WithStagedCommit(sc),
	)
	if err != nil {
		t.Fatalf("CreateWelcome: %v", err)
	}
	bobGroup, err := JoinFromWelcome(welcome, bob.kp, bob.priv, nil)
	if err != nil {
		t.Fatalf("JoinFromWelcome: %v", err)
	}

	if _, differ := compareEpochSecrets(aliceGroup.EpochSecrets(), bobGroup.EpochSecrets()); len(differ) > 0 {
		t.Fatalf("joiner epoch 1 secrets differ from the committer's: %v", differ)
	}

	msg := []byte("hello bob after epoch 0")
	pm, err := aliceGroup.SendMessage(msg, alice.sigPriv)
	if err != nil {
		t.Fatalf("SendMessage: %v", err)
	}
	got, err := bobGroup.ReceiveMessage(pm, aliceGroup.ownLeafIndex)
	if err != nil {
		t.Fatalf("ReceiveMessage: %v", err)
	}
	if !bytes.Equal(got, msg) {
		t.Fatalf("plaintext mismatch: got %q want %q", got, msg)
	}
}

// TestExternalJoinAtEpochZero checks that an external joiner can still commit to a GroupInfo for epoch 0.
// RFC 9420 §11 lets the creator publish it right after NewGroup. Its external_pub comes from the epoch 0
// external_secret, which is now random, and both sides must end in the same epoch.
func TestExternalJoinAtEpochZero(t *testing.T) {
	alice := newTestUser(t, "alice")
	charlie := newTestUser(t, "charlie")
	groupID, err := NewGroupIDRandom()
	if err != nil {
		t.Fatalf("NewGroupIDRandom: %v", err)
	}

	aliceGroup, err := NewGroup(groupID, ciphersuite.MLS128DHKEMP256, alice.kp, alice.priv)
	if err != nil {
		t.Fatalf("NewGroup: %v", err)
	}
	groupInfo, err := aliceGroup.GetGroupInfo(alice.sigPriv)
	if err != nil {
		t.Fatalf("GetGroupInfo(epoch 0): %v", err)
	}
	charlieGroup, sc, err := ExternalCommit(
		groupInfo,
		aliceGroup.cipherSuite,
		charlie.sigPriv,
		charlie.sigPub,
		nil,
		charlie.kp.LeafNode.Credential,
	)
	if err != nil {
		t.Fatalf("ExternalCommit(epoch 0 GroupInfo): %v", err)
	}
	if err := aliceGroup.MergeCommit(sc); err != nil {
		t.Fatalf("MergeCommit(external): %v", err)
	}
	if aliceGroup.epoch.AsUint64() != 1 || charlieGroup.epoch.AsUint64() != 1 {
		t.Fatalf("epochs alice=%d charlie=%d, want 1 and 1", aliceGroup.epoch.AsUint64(), charlieGroup.epoch.AsUint64())
	}

	msg := []byte("hello charlie")
	pm, err := aliceGroup.SendMessage(msg, alice.sigPriv)
	if err != nil {
		t.Fatalf("SendMessage: %v", err)
	}
	got, err := charlieGroup.ReceiveMessage(pm, aliceGroup.ownLeafIndex)
	if err != nil {
		t.Fatalf("ReceiveMessage(charlie): %v", err)
	}
	if !bytes.Equal(got, msg) {
		t.Fatalf("plaintext mismatch: got %q want %q", got, msg)
	}
}

// expectedTranscript returns the confirmation tag and interim transcript hash that RFC 9420 §8.2 assigns to
// g's current epoch: MAC(confirmation_key, confirmed_transcript_hash), then
// Hash(confirmed_transcript_hash || VL(confirmation_tag)).
func expectedTranscript(g *Group) (tag, interim []byte) {
	cth := g.groupContext.ConfirmedTranscriptHash
	tag = schedule.ComputeConfirmationTag(g.cipherSuite, g.epochSecrets.ConfirmationKey.AsSlice(), cth)
	interim = schedule.ComputeInterimTranscriptHash(g.cipherSuite, cth, tag)
	return tag, interim
}

func checkTranscript(t *testing.T, label string, g *Group) {
	t.Helper()
	tag, interim := expectedTranscript(g)
	if got := g.ConfirmationTag(); len(got) == 0 || !bytes.Equal(got, tag) {
		t.Fatalf("%s: ConfirmationTag() = %x, want %x", label, got, tag)
	}
	if got := g.InterimTranscriptHash(); !bytes.Equal(got, interim) {
		t.Fatalf("%s: InterimTranscriptHash() = %x, want %x", label, got, interim)
	}
}

// editState decodes a marshaled state, applies edit to its JSON fields and encodes it again.
func editState(t *testing.T, data []byte, edit func(fields map[string]json.RawMessage)) []byte {
	t.Helper()
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		t.Fatalf("decoding state JSON: %v", err)
	}
	edit(fields)
	out, err := json.Marshal(fields)
	if err != nil {
		t.Fatalf("encoding state JSON: %v", err)
	}
	return out
}

func rawJSON(t *testing.T, v any) json.RawMessage {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("encoding JSON value: %v", err)
	}
	return raw
}

// newEpochZeroGroup creates a one-member group at epoch 0 and returns it with its marshaled state.
func newEpochZeroGroup(t *testing.T, name string) (*Group, *testUser, []byte) {
	t.Helper()
	alice := newTestUser(t, name)
	g, err := NewGroup(NewGroupID([]byte(name+"-group")), ciphersuite.MLS128DHKEMP256, alice.kp, alice.priv)
	if err != nil {
		t.Fatalf("NewGroup: %v", err)
	}
	data, err := g.MarshalState()
	if err != nil {
		t.Fatalf("MarshalState: %v", err)
	}
	return g, alice, data
}

// TestNewGroupEpochZeroTranscriptFollowsRFC checks that NewGroup computes the confirmation tag over the empty
// confirmed transcript hash and the interim transcript hash from it (RFC 9420 §11), and that the GroupInfo of
// epoch 0 carries that tag.
func TestNewGroupEpochZeroTranscriptFollowsRFC(t *testing.T) {
	g, alice, _ := newEpochZeroGroup(t, "alice")
	checkTranscript(t, "NewGroup", g)

	info, err := g.GetGroupInfo(alice.sigPriv)
	if err != nil {
		t.Fatalf("GetGroupInfo: %v", err)
	}
	if !bytes.Equal(info.ConfirmationTag, g.ConfirmationTag()) {
		t.Fatalf("GroupInfo.ConfirmationTag = %x, want %x", info.ConfirmationTag, g.ConfirmationTag())
	}
}

// TestReInitEpochZeroTranscriptFollowsRFC checks that the group NewGroupFromReInit creates also starts epoch 0
// with the RFC 9420 §11 confirmation tag and interim transcript hash.
func TestReInitEpochZeroTranscriptFollowsRFC(t *testing.T) {
	kp, priv := makeSingleKP(t)
	g, err := NewGroupFromReInit(
		makeReInitProposal([]byte("reinit-group")),
		ciphersuite.NewSecret(bytes.Repeat([]byte{0x44}, 32)),
		[]byte("old-group-id"),
		0,
		kp, priv,
	)
	if err != nil {
		t.Fatalf("NewGroupFromReInit: %v", err)
	}
	checkTranscript(t, "NewGroupFromReInit", g)
}

// TestCurrentStateWithoutConfirmationTagIsRefused checks that a state of the current format without a
// confirmation tag is refused: the tag is the integrity check of the epoch secrets.
func TestCurrentStateWithoutConfirmationTagIsRefused(t *testing.T) {
	_, _, data := newEpochZeroGroup(t, "alice")
	stripped := editState(t, data, func(f map[string]json.RawMessage) {
		f["confirmation_tag"] = json.RawMessage("null")
	})
	if _, err := UnmarshalGroupState(stripped); !errors.Is(err, ErrInvalidGroupState) {
		t.Fatalf("UnmarshalGroupState(state without tag) = %v, want ErrInvalidGroupState", err)
	}
}

// TestStateWithInconsistentInterimHashIsRefused checks that a stored interim transcript hash that does not
// follow from the confirmed transcript hash and the confirmation tag is refused.
func TestStateWithInconsistentInterimHashIsRefused(t *testing.T) {
	g, _, data := newEpochZeroGroup(t, "alice")
	bad := append([]byte(nil), g.InterimTranscriptHash()...)
	bad[0] ^= 0xFF
	tampered := editState(t, data, func(f map[string]json.RawMessage) {
		f["interim_transcript_hash"] = rawJSON(t, bad)
	})
	if _, err := UnmarshalGroupState(tampered); !errors.Is(err, ErrInvalidGroupState) {
		t.Fatalf("UnmarshalGroupState(inconsistent interim hash) = %v, want ErrInvalidGroupState", err)
	}
}

// TestStateWithNewerVersionIsRefused checks that a state written by a newer format version is refused
// instead of being read with the rules of this one.
func TestStateWithNewerVersionIsRefused(t *testing.T) {
	_, _, data := newEpochZeroGroup(t, "alice")
	newer := editState(t, data, func(f map[string]json.RawMessage) {
		f["state_version"] = rawJSON(t, stateVersion+1)
	})
	if _, err := UnmarshalGroupState(newer); !errors.Is(err, ErrInvalidGroupState) {
		t.Fatalf("UnmarshalGroupState(newer state version) = %v, want ErrInvalidGroupState", err)
	}
}

// TestLegacyEpochZeroStateIsMigrated checks that an epoch 0 state saved by an earlier version, with no
// format version, no confirmation tag and the old interim hash Hash(VL("")), is migrated to the RFC values
// when loaded instead of being refused.
func TestLegacyEpochZeroStateIsMigrated(t *testing.T) {
	g, _, data := newEpochZeroGroup(t, "alice")
	legacyInterim := schedule.ComputeInterimTranscriptHash(g.cipherSuite, nil, nil)
	legacy := editState(t, data, func(f map[string]json.RawMessage) {
		delete(f, "state_version")
		f["confirmation_tag"] = json.RawMessage("null")
		f["interim_transcript_hash"] = rawJSON(t, legacyInterim)
	})
	restored, err := UnmarshalGroupState(legacy)
	if err != nil {
		t.Fatalf("UnmarshalGroupState(legacy epoch 0 state): %v", err)
	}
	checkTranscript(t, "legacy epoch 0 state", restored)
}

// TestLegacyExternalJoinerStateIsMigrated checks that an external joiner state saved by an earlier version,
// with no format version and no confirmation tag, is migrated: its interim hash was already computed from the
// real tag, so loading recomputes the tag and keeps the interim hash.
func TestLegacyExternalJoinerStateIsMigrated(t *testing.T) {
	_, joiner, _, sc := joinByExternalCommit(t)
	data, err := joiner.MarshalState()
	if err != nil {
		t.Fatalf("MarshalState: %v", err)
	}
	legacy := editState(t, data, func(f map[string]json.RawMessage) {
		delete(f, "state_version")
		f["confirmation_tag"] = json.RawMessage("null")
	})
	restored, err := UnmarshalGroupState(legacy)
	if err != nil {
		t.Fatalf("UnmarshalGroupState(legacy external joiner state): %v", err)
	}
	if want := sc.authenticatedContent.Auth.ConfirmationTag; !bytes.Equal(restored.ConfirmationTag(), want) {
		t.Fatalf("migrated tag = %x, want the commit's %x", restored.ConfirmationTag(), want)
	}
	checkTranscript(t, "legacy external joiner state", restored)
}

// TestGroupInfoWithEmptyConfirmationTagIsRefused checks that UnmarshalGroupInfo refuses a GroupInfo whose
// confirmation tag is empty. Every epoch has a tag of Nh bytes (RFC 9420 §8.2, §11), so an external joiner
// fails before it stores a commit the group would reject.
func TestGroupInfoWithEmptyConfirmationTagIsRefused(t *testing.T) {
	aliceGroup, _, alice, _ := makeTwoMemberGroups(t)
	info, err := aliceGroup.GetGroupInfo(alice.sigPriv)
	if err != nil {
		t.Fatalf("GetGroupInfo: %v", err)
	}
	if _, err := UnmarshalGroupInfo(info.Marshal()); err != nil {
		t.Fatalf("UnmarshalGroupInfo(genuine GroupInfo): %v", err)
	}
	info.ConfirmationTag = nil
	if _, err := UnmarshalGroupInfo(info.Marshal()); err == nil {
		t.Fatal("UnmarshalGroupInfo accepted a GroupInfo with an empty confirmation tag")
	}
}

// newKeyPackageForSuite returns a KeyPackage of a new client for cs, its private keys and its
// signature key.
func newKeyPackageForSuite(t *testing.T, name string, cs ciphersuite.CipherSuite) (*keypackages.KeyPackage, *keypackages.KeyPackagePrivateKeys, *ciphersuite.SignaturePrivateKey) {
	t.Helper()
	cwk, sig, err := credentials.GenerateCredentialWithKeyForCS([]byte(name), cs)
	if err != nil {
		t.Fatalf("GenerateCredentialWithKeyForCS: %v", err)
	}
	kp, priv, err := keypackages.Generate(cwk, cs)
	if err != nil {
		t.Fatalf("keypackages.Generate: %v", err)
	}
	return kp, priv, sig
}

// resignKeyPackage signs the LeafNode and the KeyPackage again after one of their fields was edited.
func resignKeyPackage(t *testing.T, kp *keypackages.KeyPackage, sig *ciphersuite.SignaturePrivateKey) {
	t.Helper()
	leaf := keyPackageLeafToTreeSync(kp.LeafNode)
	leafSig, err := ciphersuite.SignWithLabel(sig, "LeafNodeTBS", leaf.MarshalTBSWithContext(nil, 0))
	if err != nil {
		t.Fatalf("signing the LeafNode: %v", err)
	}
	kp.LeafNode.Signature = leafSig.AsSlice()
	kp.Raw = nil
	kpSig, err := ciphersuite.SignWithLabel(sig, "KeyPackageTBS", kp.MarshalTBS())
	if err != nil {
		t.Fatalf("signing the KeyPackage: %v", err)
	}
	kp.Signature = kpSig.AsSlice()
}

// newGroupForSuite creates a group of a new client for cs and returns it with the creator's
// signature key.
func newGroupForSuite(t *testing.T, cs ciphersuite.CipherSuite) (*Group, *ciphersuite.SignaturePrivateKey) {
	t.Helper()
	kp, priv, sig := newKeyPackageForSuite(t, "alice", cs)
	gid, err := NewGroupIDRandom()
	if err != nil {
		t.Fatalf("NewGroupIDRandom: %v", err)
	}
	g, err := NewGroup(gid, cs, kp, priv)
	if err != nil {
		t.Fatalf("NewGroup: %v", err)
	}
	return g, sig
}

// TestAddRefusesAKeyPackageOfAnotherCipherSuite checks that a KeyPackage whose cipher_suite is not
// the one of the group cannot be added, even when its capabilities list the group suite (RFC 9420
// §10.1). It was added, and the Welcome for it could not be opened.
func TestAddRefusesAKeyPackageOfAnotherCipherSuite(t *testing.T) {
	cs := ciphersuite.MLS128DHKEMX25519
	other := ciphersuite.MLS128DHKEMX25519ChaCha20
	g, _ := newGroupForSuite(t, cs)

	bobKP, _, bobSig := newKeyPackageForSuite(t, "bob", other)
	bobKP.LeafNode.Capabilities.CipherSuites = []ciphersuite.CipherSuite{other, cs}
	resignKeyPackage(t, bobKP, bobSig)
	if err := bobKP.Verify(other); err != nil {
		t.Fatalf("the re-signed KeyPackage does not verify: %v", err)
	}

	if err := ValidateAddKeyPackage(bobKP, cs); !errors.Is(err, ErrInvalidProposal) {
		t.Errorf("ValidateAddKeyPackage: got %v, want ErrInvalidProposal", err)
	}
	if _, err := g.AddMember(bobKP); !errors.Is(err, ErrInvalidProposal) {
		t.Errorf("AddMember: got %v, want ErrInvalidProposal", err)
	}
	list := []FilteredProposal{{Proposal: NewAddProposal(bobKP), Sender: 0}}
	if _, err := newGroupProposalFilter(g).FilterAndValidateProposals(list, nil); !errors.Is(err, ErrInvalidProposal) {
		t.Errorf("received Add proposal: got %v, want ErrInvalidProposal", err)
	}

	carolKP, _, _ := newKeyPackageForSuite(t, "carol", cs)
	if _, err := g.AddMember(carolKP); err != nil {
		t.Errorf("control: AddMember with a KeyPackage of the group suite: %v", err)
	}
}

// TestJoinFromWelcomeRefusesAGroupVersionOtherThanMLS10 checks that a joiner refuses a GroupInfo
// whose GroupContext version is not mls10, the only version this library implements (RFC 9420 §8.1,
// §11.1). The group was joined.
func TestJoinFromWelcomeRefusesAGroupVersionOtherThanMLS10(t *testing.T) {
	alice, bob := newTestUser(t, "alice"), newTestUser(t, "bob")
	gid, err := NewGroupIDRandom()
	if err != nil {
		t.Fatalf("NewGroupIDRandom: %v", err)
	}
	g, err := NewGroup(gid, ciphersuite.MLS128DHKEMP256, alice.kp, alice.priv)
	if err != nil {
		t.Fatalf("NewGroup: %v", err)
	}
	g.groupContext.Version = 0x0002
	if _, err := g.AddMember(bob.kp); err != nil {
		t.Fatalf("AddMember: %v", err)
	}
	sc, err := g.Commit(alice.sigPriv, alice.sigPub, nil)
	if err != nil {
		t.Fatalf("Commit: %v", err)
	}
	if err := g.MergeCommit(sc); err != nil {
		t.Fatalf("MergeCommit: %v", err)
	}
	w, err := g.CreateWelcomeWithOpts([]*keypackages.KeyPackage{bob.kp}, alice.sigPriv,
		WithJoinerSecret(sc.JoinerSecret()), WithStagedCommit(sc))
	if err != nil {
		t.Fatalf("CreateWelcome: %v", err)
	}
	if _, err := JoinFromWelcome(w, bob.kp, bob.priv, nil); !errors.Is(err, ErrUnsupportedProtocolVersion) {
		t.Errorf("JoinFromWelcome with GroupContext version 2: got %v, want ErrUnsupportedProtocolVersion", err)
	}
}

// TestExternalCommitUsesTheVersionAndCipherSuiteOfTheGroupInfo checks that ExternalCommit refuses a
// GroupInfo whose version is not mls10 and a cipher suite argument that differs from the GroupInfo
// one (RFC 9420 §11.1, §12.4.3.2). The argument was used, and produced a Commit that no member could
// process.
func TestExternalCommitUsesTheVersionAndCipherSuiteOfTheGroupInfo(t *testing.T) {
	cs := ciphersuite.MLS128DHKEMX25519
	g, aliceSig := newGroupForSuite(t, cs)
	gi, err := g.GetGroupInfo(aliceSig)
	if err != nil {
		t.Fatalf("GetGroupInfo: %v", err)
	}
	charlieKP, _, charlieSig := newKeyPackageForSuite(t, "charlie", cs)
	join := func(gi *Info, cs ciphersuite.CipherSuite) error {
		_, _, err := ExternalCommit(gi, cs, charlieSig, charlieSig.PublicKey(), nil, charlieKP.LeafNode.Credential)
		return err
	}

	other := ciphersuite.MLS128DHKEMX25519ChaCha20
	if err := join(gi, other); err == nil {
		t.Errorf("ExternalCommit with cipher suite %d for a group of suite %d: got nil, want an error", other, cs)
	}
	if err := join(gi, cs); err != nil {
		t.Errorf("control: ExternalCommit with the group cipher suite: %v", err)
	}

	g.groupContext.Version = 0x0002
	gi2, err := g.GetGroupInfo(aliceSig)
	if err != nil {
		t.Fatalf("GetGroupInfo with version 2: %v", err)
	}
	if err := join(gi2, cs); !errors.Is(err, ErrUnsupportedProtocolVersion) {
		t.Errorf("ExternalCommit with GroupContext version 2: got %v, want ErrUnsupportedProtocolVersion", err)
	}
}

// TestReInitToAnUnsupportedVersionIsInvalid checks that a ReInit proposal naming a protocol version
// other than mls10 is invalid, since this library cannot create that group (RFC 9420 §12.1.5).
func TestReInitToAnUnsupportedVersionIsInvalid(t *testing.T) {
	g, _ := createTestGroup(t)
	pf := newGroupProposalFilter(g)
	reinit := func(v keypackages.ProtocolVersion) []FilteredProposal {
		p := NewReInitProposal([]byte("new-group"), v, keypackages.MLS128DHKEMP256, nil)
		return []FilteredProposal{{Proposal: p, Sender: 0}}
	}
	if _, err := pf.FilterAndValidateProposals(reinit(keypackages.MLS10), nil); err != nil {
		t.Fatalf("control: ReInit to mls10: %v", err)
	}
	_, err := pf.FilterAndValidateProposals(reinit(0x0002), nil)
	if !errors.Is(err, ErrUnsupportedProtocolVersion) || !errors.Is(err, ErrInvalidProposal) {
		t.Errorf("ReInit to version 2: got %v, want ErrUnsupportedProtocolVersion and ErrInvalidProposal", err)
	}
}

func TestNewGroup_CS1_Ed25519(t *testing.T) {
	cred, sigPriv, err := credentials.GenerateCredentialWithKeyForCS([]byte("alice"), ciphersuite.MLS128DHKEMX25519)
	if err != nil {
		t.Fatalf("GenerateCredentialWithKeyForCS CS1: %v", err)
	}
	kp, priv, err := keypackages.Generate(cred, keypackages.MLS128DHKEMX25519)
	if err != nil {
		t.Fatalf("Generate CS1: %v", err)
	}
	gid, _ := NewGroupIDRandom()
	g, err := NewGroup(gid, ciphersuite.MLS128DHKEMX25519, kp, priv)
	if err != nil {
		t.Fatalf("NewGroup CS1: %v", err)
	}

	// Add Bob and commit
	credBob, _, err := credentials.GenerateCredentialWithKeyForCS([]byte("bob"), ciphersuite.MLS128DHKEMX25519)
	if err != nil {
		t.Fatalf("GenerateCredentialWithKeyForCS CS1 bob: %v", err)
	}
	kpBob, _, err := keypackages.Generate(credBob, keypackages.MLS128DHKEMX25519)
	if err != nil {
		t.Fatalf("Generate CS1 bob: %v", err)
	}
	if _, err := g.AddMember(kpBob); err != nil {
		t.Fatalf("AddMember CS1: %v", err)
	}
	sigPub := sigPriv.PublicKey()
	sc, err := g.Commit(sigPriv, sigPub, nil)
	if err != nil {
		t.Fatalf("Commit CS1: %v", err)
	}
	if err := g.MergeCommit(sc); err != nil {
		t.Fatalf("MergeCommit CS1: %v", err)
	}
	if g.MemberCount() != 2 {
		t.Errorf("MemberCount = %d, want 2", g.MemberCount())
	}

	// Export should work
	key, err := g.Export("test", []byte("ctx"), 32)
	if err != nil {
		t.Fatalf("Export CS1: %v", err)
	}
	if len(key) != 32 {
		t.Errorf("Export len = %d, want 32", len(key))
	}
}

func TestNewGroup_CS3_ChaCha20Ed25519(t *testing.T) {
	cred, sigPriv, err := credentials.GenerateCredentialWithKeyForCS([]byte("alice"), ciphersuite.MLS128DHKEMX25519ChaCha20)
	if err != nil {
		t.Fatalf("GenerateCredentialWithKeyForCS CS3: %v", err)
	}
	kp, priv, err := keypackages.Generate(cred, keypackages.MLS128DHKEMX25519ChaCha20)
	if err != nil {
		t.Fatalf("Generate CS3: %v", err)
	}
	gid, _ := NewGroupIDRandom()
	g, err := NewGroup(gid, ciphersuite.MLS128DHKEMX25519ChaCha20, kp, priv)
	if err != nil {
		t.Fatalf("NewGroup CS3: %v", err)
	}

	// Add Bob and commit
	credBob, _, err := credentials.GenerateCredentialWithKeyForCS([]byte("bob"), ciphersuite.MLS128DHKEMX25519ChaCha20)
	if err != nil {
		t.Fatalf("GenerateCredentialWithKeyForCS CS3 bob: %v", err)
	}
	kpBob, _, err := keypackages.Generate(credBob, keypackages.MLS128DHKEMX25519ChaCha20)
	if err != nil {
		t.Fatalf("Generate CS3 bob: %v", err)
	}
	if _, err := g.AddMember(kpBob); err != nil {
		t.Fatalf("AddMember CS3: %v", err)
	}
	sigPub := sigPriv.PublicKey()
	sc, err := g.Commit(sigPriv, sigPub, nil)
	if err != nil {
		t.Fatalf("Commit CS3: %v", err)
	}
	if err := g.MergeCommit(sc); err != nil {
		t.Fatalf("MergeCommit CS3: %v", err)
	}
	if g.MemberCount() != 2 {
		t.Errorf("MemberCount = %d, want 2", g.MemberCount())
	}
}

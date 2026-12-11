package group

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/thomas-vilte/mls-go/ciphersuite"
	"github.com/thomas-vilte/mls-go/credentials"
	"github.com/thomas-vilte/mls-go/keypackages"
	"github.com/thomas-vilte/mls-go/schedule"
	"github.com/thomas-vilte/mls-go/treesync"
)

func createTestGroup(t *testing.T) (*Group, *keypackages.KeyPackage) {
	cred, _, err := credentials.GenerateCredentialWithKey([]byte("test"))
	if err != nil {
		t.Fatalf("GenerateCredentialWithKey failed: %v", err)
	}
	kp, kpPrivKeys, err := keypackages.Generate(cred, keypackages.MLS128DHKEMP256)
	if err != nil {
		t.Fatalf("Generate KeyPackage failed: %v", err)
	}

	groupID, err := NewGroupIDRandom()
	if err != nil {
		t.Fatalf("NewGroupIDRandom failed: %v", err)
	}
	group, err := NewGroup(groupID, ciphersuite.MLS128DHKEMP256, kp, kpPrivKeys)
	if err != nil {
		t.Fatalf("NewGroup failed: %v", err)
	}
	return group, kp
}

// createValidUpdateProposal creates a valid Update proposal with correct signature.
func createValidUpdateProposal(t *testing.T, g *Group, sender LeafNodeIndex) *Proposal {
	cred, _, err := credentials.GenerateCredentialWithKey([]byte("updater"))
	if err != nil {
		t.Fatalf("GenerateCredentialWithKey failed: %v", err)
	}

	leafNode := &keypackages.LeafNode{
		EncryptionKey:     []byte("new-encryption-key-32bytes-long"),
		SignatureKey:      cred.SignatureKey,
		Credential:        cred.Credential,
		Capabilities:      keypackages.DefaultCapabilities(),
		Lifetime:          nil,
		Extensions:        []keypackages.Extension{},
		LeafNodeSource:    2, // update
		ParentHash:        []byte("parent-hash"),
		SignatureKeyBytes: nil,
	}

	lnData := keyPackageLeafToTreeSync(leafNode)

	tbs := lnData.MarshalTBSWithContext(g.groupContext.GroupID.AsSlice(), uint32(sender))
	sigPrivKey := ciphersuite.NewSignaturePrivateKey(cred.PrivateKey)
	sig, err := ciphersuite.SignWithLabel(sigPrivKey, "LeafNodeTBS", tbs)
	if err != nil {
		t.Fatalf("SignWithLabel failed: %v", err)
	}
	leafNode.Signature = sig.AsSlice()

	return NewUpdateProposal(leafNode)
}

func TestProposalFilter_ValidateSingleProposal(t *testing.T) {
	group, kp := createTestGroup(t)
	group.members[1] = &Member{LeafIndex: 1, Active: true}
	_, _ = group.ratchetTree.AddLeaf(treesync.LeafNodeData{
		EncryptionKey: []byte{1},
		SignatureKey:  kp.LeafNode.SignatureKey,
		Credential:    kp.LeafNode.Credential,
		Capabilities:  toTreeSyncCapabilities(kp.LeafNode.Capabilities),
		Signature:     []byte{1},
	})

	pf := NewProposalFilter(
		group.groupContext,
		group.ownLeafIndex,
		group.members,
		group.cipherSuite,
		group.ratchetTree,
	)

	tests := []struct {
		name      string
		proposal  FilteredProposal
		wantError bool
	}{
		{
			name: "valid add proposal",
			proposal: FilteredProposal{
				Proposal: NewAddProposal(kp),
				Sender:   1,
			},
			wantError: false,
		},
		{
			name: "committer cannot update itself",
			proposal: FilteredProposal{
				Proposal: NewUpdateProposal(kp.LeafNode),
				Sender:   group.ownLeafIndex,
			},
			wantError: true,
		},
		{
			// RFC 9420 §12.2: a Remove that removes the committer makes the list invalid, whoever
			// sent it. A member leaves with a Remove proposal that another member commits.
			name: "committer cannot be removed by a Remove proposal",
			proposal: FilteredProposal{
				Proposal: NewRemoveProposal(group.ownLeafIndex),
				Sender:   1,
			},
			wantError: true,
		},
		{
			name: "valid update from other member",
			proposal: FilteredProposal{
				Proposal: createValidUpdateProposal(t, group, 1),
				Sender:   1,
			},
			wantError: false,
		},
	}

	allCapabilities := &keypackages.Capabilities{
		ProtocolVersions: []keypackages.ProtocolVersion{keypackages.MLS10},
		CipherSuites:     []keypackages.CipherSuite{keypackages.MLS128DHKEMP256},
		Extensions:       []uint16{},
		Proposals:        []uint16{1, 2, 3, 4, 5, 6, 7},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := pf.validateSingleProposal(tt.proposal, allCapabilities, nil)
			if tt.wantError && err == nil {
				t.Errorf("expected error but got nil")
			}
			if !tt.wantError && err != nil {
				t.Errorf("unexpected error: %v", err)
			}
		})
	}
}

func TestProposalFilter_CheckDuplicates(t *testing.T) {
	group, kp := createTestGroup(t)
	secondUpdater := newTestUser(t, "second-updater").kp
	group.members[1] = &Member{LeafIndex: 1, Active: true}
	group.members[2] = &Member{LeafIndex: 2, Active: true}
	_, _ = group.ratchetTree.AddLeaf(treesync.LeafNodeData{
		EncryptionKey: []byte{1}, SignatureKey: kp.LeafNode.SignatureKey, Credential: kp.LeafNode.Credential,
		Capabilities: toTreeSyncCapabilities(kp.LeafNode.Capabilities), Signature: []byte{1},
	})
	_, _ = group.ratchetTree.AddLeaf(treesync.LeafNodeData{
		EncryptionKey: []byte{2}, SignatureKey: kp.LeafNode.SignatureKey, Credential: kp.LeafNode.Credential,
		Capabilities: toTreeSyncCapabilities(kp.LeafNode.Capabilities), Signature: []byte{1},
	})

	pf := NewProposalFilter(
		group.groupContext,
		group.ownLeafIndex,
		group.members,
		group.cipherSuite,
		group.ratchetTree,
	)

	tests := []struct {
		name      string
		proposals []FilteredProposal
		wantError bool
	}{
		{
			name: "duplicate update from same sender",
			proposals: []FilteredProposal{
				{Proposal: NewUpdateProposal(kp.LeafNode), Sender: 1},
				{Proposal: NewUpdateProposal(kp.LeafNode), Sender: 1},
			},
			wantError: true,
		},
		{
			name: "duplicate remove for same index",
			proposals: []FilteredProposal{
				{Proposal: NewRemoveProposal(1), Sender: 0},
				{Proposal: NewRemoveProposal(1), Sender: 0},
			},
			wantError: true,
		},
		{
			name: "duplicate add for same key package",
			proposals: []FilteredProposal{
				{Proposal: NewAddProposal(kp), Sender: 0},
				{Proposal: NewAddProposal(kp), Sender: 0},
			},
			wantError: true,
		},
		{
			// RFC 9420 §12.2: an Update and a Remove may not apply to the same leaf.
			name: "update and remove for same leaf",
			proposals: []FilteredProposal{
				{Proposal: NewUpdateProposal(kp.LeafNode), Sender: 1},
				{Proposal: NewRemoveProposal(1), Sender: 0},
			},
			wantError: true,
		},
		{
			// RFC 9420 §7.3: the keys of an Update are unique among the members, so the two senders update
			// to different LeafNodes.
			name: "no duplicates - valid",
			proposals: []FilteredProposal{
				{Proposal: NewUpdateProposal(kp.LeafNode), Sender: 1},
				{Proposal: NewUpdateProposal(secondUpdater.LeafNode), Sender: 2},
			},
			wantError: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := pf.checkDuplicates(tt.proposals)
			if tt.wantError && err == nil {
				t.Errorf("expected error but got nil")
			}
			if !tt.wantError && err != nil {
				t.Errorf("unexpected error: %v", err)
			}
		})
	}
}

func TestProposalFilter_ValidateCombinations(t *testing.T) {
	group, kp := createTestGroup(t)

	pf := NewProposalFilter(
		group.groupContext,
		group.ownLeafIndex,
		group.members,
		group.cipherSuite,
		group.ratchetTree,
	)

	tests := []struct {
		name      string
		proposals []FilteredProposal
		wantError bool
	}{
		{
			name: "reinit incompatible with add",
			proposals: []FilteredProposal{
				{Proposal: NewReInitProposal([]byte("new"), 1, keypackages.MLS128DHKEMP256, nil), Sender: 0},
				{Proposal: NewAddProposal(kp), Sender: 0},
			},
			wantError: true,
		},
		{
			name: "reinit incompatible with psk",
			proposals: []FilteredProposal{
				{Proposal: NewReInitProposal([]byte("new"), 1, keypackages.MLS128DHKEMP256, nil), Sender: 0},
				{Proposal: NewPreSharedKeyProposal(1, []byte("psk")), Sender: 0},
			},
			wantError: true,
		},
		{
			name: "reinit incompatible with another reinit",
			proposals: []FilteredProposal{
				{Proposal: NewReInitProposal([]byte("first"), 1, keypackages.MLS128DHKEMP256, nil), Sender: 0},
				{Proposal: NewReInitProposal([]byte("second"), 1, keypackages.MLS128DHKEMP256, nil), Sender: 0},
			},
			wantError: true,
		},
		{
			name: "reinit alone is valid",
			proposals: []FilteredProposal{
				{Proposal: NewReInitProposal([]byte("new"), 1, keypackages.MLS128DHKEMP256, nil), Sender: 0},
			},
			wantError: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := pf.validateProposalCombinations(tt.proposals)
			if tt.wantError && !errors.Is(err, ErrInvalidProposal) {
				t.Errorf("got %v, want ErrInvalidProposal", err)
			}
			if !tt.wantError && err != nil {
				t.Errorf("unexpected error: %v", err)
			}
		})
	}
}

// TestFilterProposalsForCommitSelectsReInit checks that the local committer prefers
// other proposals over a ReInit and keeps only the first of several ReInit proposals.
func TestFilterProposalsForCommitSelectsReInit(t *testing.T) {
	first := NewReInitProposal([]byte("first"), 1, keypackages.MLS128DHKEMP256, nil)
	second := NewReInitProposal([]byte("second"), 1, keypackages.MLS128DHKEMP256, nil)
	extensions := NewGroupContextExtensionsProposal(nil)
	tests := []struct {
		name    string
		pending []*Proposal
		want    *Proposal
	}{
		{name: "other proposal takes priority", pending: []*Proposal{first, extensions}, want: extensions},
		{name: "only the first reinit is selected", pending: []*Proposal{first, second}, want: first},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g, _ := createTestGroup(t)
			for _, p := range tt.pending {
				g.proposals.AddProposal(p, g.ownLeafIndex)
			}

			got, err := g.FilterProposalsForCommit(nil)
			if err != nil {
				t.Fatalf("FilterProposalsForCommit: %v", err)
			}
			if len(got) != 1 {
				t.Fatalf("got %d proposals, want 1", len(got))
			}
			if got[0].Proposal != tt.want {
				t.Errorf("got proposal %v, want %v", got[0].Proposal, tt.want)
			}
		})
	}
}

func TestProposalFilter_SortProposals(t *testing.T) {
	group, kp := createTestGroup(t)
	committer := group.ownLeafIndex

	pf := NewProposalFilter(
		group.groupContext,
		committer,
		group.members,
		group.cipherSuite,
		group.ratchetTree,
	)

	proposals := []FilteredProposal{
		{Proposal: NewAddProposal(kp), Sender: 0},
		{Proposal: NewRemoveProposal(1), Sender: 0},
		{Proposal: NewUpdateProposal(kp.LeafNode), Sender: 1},
		{Proposal: NewGroupContextExtensionsProposal(nil), Sender: 0},
		{Proposal: NewUpdateProposal(kp.LeafNode), Sender: committer}, // Committer update
		{Proposal: NewPreSharedKeyProposal(1, []byte("psk")), Sender: 0},
	}

	sorted := pf.sortProposals(proposals)

	t.Logf("Sorted order:")
	for i, p := range sorted {
		t.Logf("  %d: type=%d sender=%d", i, p.Proposal.Type, p.Sender)
	}

	// Verify orden RFC §12.4.2: GroupContextExtensions, Update, Remove, Add, PreSharedKey
	// Note: There are 2 Updates, so the actual order is: GCE, Update, Update, Remove, Add, PSK
	expectedOrder := []ProposalType{
		ProposalTypeGroupContextExtensions, // 7
		ProposalTypeUpdate,                 // 2
		ProposalTypeUpdate,                 // 2 (committer)
		ProposalTypeRemove,                 // 3
		ProposalTypeAdd,                    // 1
		ProposalTypePreSharedKey,           // 4
	}

	for i, expected := range expectedOrder {
		if i >= len(sorted) {
			t.Errorf("position %d: expected %v but sorted has only %d elements", i, expected, len(sorted))
			continue
		}
		if sorted[i].Proposal.Type != expected {
			t.Errorf("position %d: expected %v, got %v",
				i, expected, sorted[i].Proposal.Type)
		}
	}

	// Verify that the committer's update is at the end of the updates
	var updateIndices []int
	for i, p := range sorted {
		if p.Proposal.Type == ProposalTypeUpdate {
			updateIndices = append(updateIndices, i)
		}
	}

	// There should be 2 updates
	if len(updateIndices) != 2 {
		t.Errorf("expected 2 updates, got %d", len(updateIndices))
	} else {
		// El second update should ser del committer
		committerUpdate := sorted[updateIndices[1]]
		if committerUpdate.Sender != committer {
			t.Errorf("expected committer update at position %d, got sender %d", updateIndices[1], committerUpdate.Sender)
		}
	}
}

func TestProposalFilter_FilterAndValidateProposals(t *testing.T) {
	group, kp := createTestGroup(t)

	newCred, _, err := credentials.GenerateCredentialWithKey([]byte("new"))
	if err != nil {
		t.Fatalf("GenerateCredentialWithKey failed: %v", err)
	}
	newKp, _, err := keypackages.Generate(newCred, keypackages.MLS128DHKEMP256)
	if err != nil {
		t.Fatalf("Generate KeyPackage failed: %v", err)
	}
	if _, err := group.AddMember(newKp); err != nil {
		t.Fatalf("AddMember failed: %v", err)
	}
	// Apply the add proposal manually so it's in members
	if err := group.applyAddProposal(&AddProposal{KeyPackage: newKp}); err != nil {
		t.Fatalf("applyAddProposal failed: %v", err)
	}
	group.members[1] = &Member{LeafIndex: 1, Active: true}

	// Generate a third key package with unique keys for the Add proposal.
	thirdCred, _, err := credentials.GenerateCredentialWithKey([]byte("third"))
	if err != nil {
		t.Fatalf("GenerateCredentialWithKey (third) failed: %v", err)
	}
	thirdKp, _, err := keypackages.Generate(thirdCred, keypackages.MLS128DHKEMP256)
	if err != nil {
		t.Fatalf("Generate KeyPackage (third) failed: %v", err)
	}

	// A member at leaf 2 to remove: RFC 9420 §12.2 does not allow the Update and the Remove of one leaf.
	fourthCred, _, err := credentials.GenerateCredentialWithKey([]byte("fourth"))
	if err != nil {
		t.Fatalf("GenerateCredentialWithKey (fourth) failed: %v", err)
	}
	fourthKp, _, err := keypackages.Generate(fourthCred, keypackages.MLS128DHKEMP256)
	if err != nil {
		t.Fatalf("Generate KeyPackage (fourth) failed: %v", err)
	}
	if err := group.applyAddProposal(&AddProposal{KeyPackage: fourthKp}); err != nil {
		t.Fatalf("applyAddProposal (fourth) failed: %v", err)
	}
	group.members[2] = &Member{LeafIndex: 2, Active: true}

	pf := NewProposalFilter(
		group.groupContext,
		group.ownLeafIndex,
		group.members,
		group.cipherSuite,
		group.ratchetTree,
	)

	// Valid proposals: Add with new key package (unique keys), Remove of one member, Update from another.
	proposals := []FilteredProposal{
		{Proposal: NewAddProposal(thirdKp), Sender: 0},
		{Proposal: NewRemoveProposal(2), Sender: 0},
		{Proposal: createValidUpdateProposal(t, group, 1), Sender: 1},
	}
	_ = kp

	allCapabilities := &keypackages.Capabilities{
		ProtocolVersions: []keypackages.ProtocolVersion{keypackages.MLS10},
		CipherSuites:     []keypackages.CipherSuite{keypackages.MLS128DHKEMP256},
		Extensions:       []uint16{},
		Proposals:        []uint16{1, 2, 3, 4, 5, 6, 7},
	}

	filtered, err := pf.FilterAndValidateProposals(proposals, allCapabilities)
	if err != nil {
		t.Fatalf("FilterAndValidateProposals failed: %v", err)
	}

	// Verify orden
	expectedOrder := []ProposalType{
		ProposalTypeUpdate,
		ProposalTypeRemove,
		ProposalTypeAdd,
	}

	for i, expected := range expectedOrder {
		if filtered[i].Proposal.Type != expected {
			t.Errorf("position %d: expected %v, got %v",
				i, expected, filtered[i].Proposal.Type)
		}
	}
}

func TestProposalFilter_AddInvalidSignature(t *testing.T) {
	group, kp := createTestGroup(t)
	_ = kp

	// Create a valid KeyPackage
	cred, _, err := credentials.GenerateCredentialWithKey([]byte("newmember"))
	if err != nil {
		t.Fatalf("GenerateCredentialWithKey failed: %v", err)
	}
	newKp, _, err := keypackages.Generate(cred, keypackages.MLS128DHKEMP256)
	if err != nil {
		t.Fatalf("Generate KeyPackage failed: %v", err)
	}

	newKp.Signature[0] ^= 0xFF

	pf := NewProposalFilter(
		group.groupContext,
		group.ownLeafIndex,
		group.members,
		group.cipherSuite,
		group.ratchetTree,
	)

	caps := &keypackages.Capabilities{
		ProtocolVersions: []keypackages.ProtocolVersion{keypackages.MLS10},
		CipherSuites:     []keypackages.CipherSuite{keypackages.MLS128DHKEMP256},
		Proposals:        []uint16{1, 2, 3, 4, 5, 6, 7},
	}

	proposals := []FilteredProposal{
		{Proposal: NewAddProposal(newKp), Sender: 0},
	}

	_, err = pf.FilterAndValidateProposals(proposals, caps)
	if err == nil {
		t.Fatal("expected error for invalid KeyPackage signature, got nil")
	}

	// Verify that the error mentions invalid signature
	if !strings.Contains(err.Error(), "signature") {
		t.Errorf("expected error to mention signature, got: %v", err)
	}
}

func TestProposalFilter_UpdateInvalidSignature(t *testing.T) {
	group, kp := createTestGroup(t)

	cred, _, err := credentials.GenerateCredentialWithKey([]byte("existing"))
	if err != nil {
		t.Fatalf("GenerateCredentialWithKey failed: %v", err)
	}
	existingKp, _, err := keypackages.Generate(cred, keypackages.MLS128DHKEMP256)
	if err != nil {
		t.Fatalf("Generate KeyPackage failed: %v", err)
	}

	// Add the member to the tree
	group.members[1] = &Member{LeafIndex: 1, Active: true}
	leafData := keyPackageLeafToTreeSync(existingKp.LeafNode)
	_, _ = group.ratchetTree.AddLeaf(*leafData)

	// Create an Update proposal with invalid signature LeafNode
	updateLeafNode := kp.LeafNode
	// RFC §7.3: Update proposals must have leaf_node_source = 2 (update)
	updateLeafNode.LeafNodeSource = 2
	updateLeafNode.Signature[0] ^= 0xFF

	pf := NewProposalFilter(
		group.groupContext,
		group.ownLeafIndex,
		group.members,
		group.cipherSuite,
		group.ratchetTree,
	)

	caps := &keypackages.Capabilities{
		ProtocolVersions: []keypackages.ProtocolVersion{keypackages.MLS10},
		CipherSuites:     []keypackages.CipherSuite{keypackages.MLS128DHKEMP256},
		Proposals:        []uint16{1, 2, 3, 4, 5, 6, 7},
	}

	proposals := []FilteredProposal{
		{Proposal: NewUpdateProposal(updateLeafNode), Sender: 1},
	}

	_, err = pf.FilterAndValidateProposals(proposals, caps)
	if err == nil {
		t.Fatal("expected error for invalid Update LeafNode signature, got nil")
	}

	// Verify that the error mentions invalid signature
	if !strings.Contains(err.Error(), "signature") {
		t.Errorf("expected error to mention signature, got: %v", err)
	}
}

func TestProposalFilter_KeyUniqueness(t *testing.T) {
	group, existingKp := createTestGroup(t)
	_ = existingKp

	mkPF := func() *ProposalFilter {
		return NewProposalFilter(
			group.groupContext,
			group.ownLeafIndex,
			group.members,
			group.cipherSuite,
			group.ratchetTree,
		)
	}
	caps := &keypackages.Capabilities{
		ProtocolVersions: []keypackages.ProtocolVersion{keypackages.MLS10},
		CipherSuites:     []keypackages.CipherSuite{keypackages.MLS128DHKEMP256},
		Proposals:        []uint16{1, 2, 3, 4, 5, 6, 7},
	}

	genKP := func(name string) *keypackages.KeyPackage {
		cred, _, err := credentials.GenerateCredentialWithKey([]byte(name))
		if err != nil {
			t.Fatalf("GenerateCredentialWithKey(%q): %v", name, err)
		}
		kp, _, err := keypackages.Generate(cred, keypackages.MLS128DHKEMP256)
		if err != nil {
			t.Fatalf("Generate(%q): %v", name, err)
		}
		return kp
	}

	t.Run("duplicate_encryption_key_between_adds", func(t *testing.T) {
		kp1 := genKP("a")
		kp2 := genKP("b")
		// Force same encryption key
		kp2.LeafNode.EncryptionKey = kp1.LeafNode.EncryptionKey
		proposals := []FilteredProposal{
			{Proposal: NewAddProposal(kp1), Sender: 0},
			{Proposal: NewAddProposal(kp2), Sender: 0},
		}
		_, err := mkPF().FilterAndValidateProposals(proposals, caps)
		if err == nil {
			t.Fatal("expected error for duplicate encryption key, got nil")
		}
	})

	t.Run("encryption_key_already_in_tree", func(t *testing.T) {
		// existingKp has the encryption key that is already in the tree (leaf 0).
		proposals := []FilteredProposal{
			{Proposal: NewAddProposal(existingKp), Sender: 0},
		}
		_, err := mkPF().FilterAndValidateProposals(proposals, caps)
		if err == nil {
			t.Fatal("expected error for encryption key already in tree, got nil")
		}
	})

	t.Run("duplicate_init_key_between_adds", func(t *testing.T) {
		kp1 := genKP("c")
		kp2 := genKP("d")
		// Force same init key
		kp2.InitKey = kp1.InitKey
		proposals := []FilteredProposal{
			{Proposal: NewAddProposal(kp1), Sender: 0},
			{Proposal: NewAddProposal(kp2), Sender: 0},
		}
		_, err := mkPF().FilterAndValidateProposals(proposals, caps)
		if err == nil {
			t.Fatal("expected error for duplicate init key, got nil")
		}
	})

	t.Run("duplicate_signature_key_between_adds", func(t *testing.T) {
		kp1 := genKP("e")
		kp2 := genKP("f")
		// Force same signature key
		kp2.LeafNode.SignatureKey = kp1.LeafNode.SignatureKey
		kp2.LeafNode.SignatureKeyBytes = kp1.LeafNode.SignatureKeyBytes
		proposals := []FilteredProposal{
			{Proposal: NewAddProposal(kp1), Sender: 0},
			{Proposal: NewAddProposal(kp2), Sender: 0},
		}
		_, err := mkPF().FilterAndValidateProposals(proposals, caps)
		if err == nil {
			t.Fatal("expected error for duplicate signature key, got nil")
		}
	})

	t.Run("duplicate_psk_id", func(t *testing.T) {
		psk := &Proposal{
			Type: ProposalTypePreSharedKey,
			PreSharedKey: &PreSharedKeyProposal{
				PskID: PskID{ID: []byte("my-psk"), PskType: 1},
			},
		}
		proposals := []FilteredProposal{
			{Proposal: psk, Sender: 0},
			{Proposal: psk, Sender: 0},
		}
		_, err := mkPF().FilterAndValidateProposals(proposals, caps)
		if err == nil {
			t.Fatal("expected error for duplicate PSK ID, got nil")
		}
	})

	t.Run("unique_keys_valid", func(t *testing.T) {
		kp1 := genKP("g")
		kp2 := genKP("h")
		proposals := []FilteredProposal{
			{Proposal: NewAddProposal(kp1), Sender: 0},
			{Proposal: NewAddProposal(kp2), Sender: 0},
		}
		_, err := mkPF().FilterAndValidateProposals(proposals, caps)
		if err != nil {
			t.Fatalf("expected success for unique keys, got: %v", err)
		}
	})
}

func TestExternalSenderCannotSendUpdateProposal(t *testing.T) {
	group, _ := createTestGroup(t)
	pf := NewProposalFilter(
		group.groupContext,
		group.ownLeafIndex,
		group.members,
		group.cipherSuite,
		group.ratchetTree,
	)
	fp := FilteredProposal{
		Proposal:   createValidUpdateProposal(t, group, group.ownLeafIndex),
		Sender:     0,
		IsExternal: true,
	}
	err := pf.validateSingleProposal(fp, nil, nil)
	if err == nil {
		t.Fatal("expected external update proposal to be rejected")
	}
}

func TestProposalFilterUsesFullPSKID(t *testing.T) {
	g, _ := createTestGroup(t)
	pf := NewProposalFilter(g.groupContext, g.ownLeafIndex, g.members, g.cipherSuite, g.ratchetTree)
	pskID := []byte("external")
	nonce := bytes.Repeat([]byte{1}, g.cipherSuite.HashLength())
	first := NewPreSharedKeyProposal(uint8(schedule.PskTypeExternal), pskID)
	first.PreSharedKey.PskID.Nonce = nonce
	second := NewPreSharedKeyProposal(uint8(schedule.PskTypeExternal), pskID)
	second.PreSharedKey.PskID.Nonce = bytes.Repeat([]byte{2}, g.cipherSuite.HashLength())

	t.Run("distinct nonces", func(t *testing.T) {
		proposals := []FilteredProposal{{Proposal: first}, {Proposal: second}}
		if _, err := pf.FilterAndValidateProposals(proposals, nil); err != nil {
			t.Fatalf("validating distinct PSK IDs: %v", err)
		}
	})
	t.Run("distinct resumption usages", func(t *testing.T) {
		groupID := []byte("parent")
		application := NewResumptionPSKProposal(groupID, 1, nonce)
		branch := NewBranchPSKProposal(groupID, 1, nonce)
		proposals := []FilteredProposal{{Proposal: application}, {Proposal: branch}}
		if err := pf.checkDuplicates(proposals); err != nil {
			t.Fatalf("checking distinct PSK IDs: %v", err)
		}
	})
	t.Run("identical IDs", func(t *testing.T) {
		duplicate := NewPreSharedKeyProposal(uint8(schedule.PskTypeExternal), bytes.Clone(pskID))
		duplicate.PreSharedKey.PskID.Nonce = bytes.Clone(nonce)
		proposals := []FilteredProposal{{Proposal: first}, {Proposal: duplicate}}
		if _, err := pf.FilterAndValidateProposals(proposals, nil); !errors.Is(err, ErrInvalidProposal) {
			t.Fatalf("validating duplicate PSK IDs: got %v, want ErrInvalidProposal", err)
		}
	})
}

func TestFilterProposalsForCommitSelectsPSKs(t *testing.T) {
	t.Run("unavailable PSK leaves ReInit eligible", func(t *testing.T) {
		g, _ := createTestGroup(t)
		psk := NewPreSharedKeyProposal(uint8(schedule.PskTypeExternal), []byte("unavailable"))
		psk.PreSharedKey.PskID.Nonce = bytes.Repeat([]byte{1}, g.cipherSuite.HashLength())
		reinit := NewReInitProposal([]byte("successor"), keypackages.MLS10, keypackages.MLS128DHKEMP256, nil)
		g.proposals.AddProposal(reinit, g.ownLeafIndex)
		g.proposals.AddProposalWithRef(psk, g.ownLeafIndex, []byte("unavailable-psk-ref"))

		got, err := g.FilterProposalsForCommit(nil)
		if err != nil {
			t.Fatalf("FilterProposalsForCommit: %v", err)
		}
		if len(got) != 1 || got[0].Proposal != reinit {
			t.Fatalf("got %v, want only the ReInit proposal", got)
		}
	})
	t.Run("duplicate PSKs retain the first proposal", func(t *testing.T) {
		g, _ := createTestGroup(t)
		id := []byte("available")
		psk := NewPreSharedKeyProposal(uint8(schedule.PskTypeExternal), id)
		psk.PreSharedKey.PskID.Nonce = bytes.Repeat([]byte{1}, g.cipherSuite.HashLength())
		store := newMapPSKStore()
		store.m[string(id)] = bytes.Repeat([]byte{2}, g.cipherSuite.HashLength())
		g.PSKStore = store
		firstRef := []byte("first")
		g.proposals.AddProposalWithRef(psk, g.ownLeafIndex, firstRef)
		g.proposals.AddProposalWithRef(psk, g.ownLeafIndex, []byte("second"))

		got, err := g.FilterProposalsForCommit(nil)
		if err != nil {
			t.Fatalf("FilterProposalsForCommit: %v", err)
		}
		if len(got) != 1 || !bytes.Equal(got[0].Ref, firstRef) {
			t.Fatalf("got %v, want only the first proposal", got)
		}
	})
}

// TestUpdateAndRemoveOfTheSameLeafMakeTheListInvalid checks that a list with an Update and a Remove of
// the same leaf is refused in either order, and that a committer holding both leaves the Update out
// and commits the Remove, which a receiver accepts (RFC 9420 §12.2). The committer used to send
// both, in a Commit that conforming members reject.
func TestUpdateAndRemoveOfTheSameLeafMakeTheListInvalid(t *testing.T) {
	m := newUpdateProposalTestMembers(t)
	bobLeaf := m.bobGroup.ownLeafIndex
	update := deliverSignedUpdateProposal(t, m.bobGroup, m.bob, m.aliceGroup, m.charlieGroup)

	pf := NewProposalFilter(m.charlieGroup.groupContext, m.charlieGroup.ownLeafIndex, m.charlieGroup.members, m.charlieGroup.cipherSuite, m.charlieGroup.ratchetTree)
	for name, list := range map[string][]FilteredProposal{
		"Update first": {{Proposal: update, Sender: bobLeaf}, {Proposal: NewRemoveProposal(bobLeaf), Sender: 0}},
		"Remove first": {{Proposal: NewRemoveProposal(bobLeaf), Sender: 0}, {Proposal: update, Sender: bobLeaf}},
	} {
		if _, err := pf.FilterAndValidateProposals(list, nil); !errors.Is(err, ErrInvalidProposal) {
			t.Errorf("%s: got %v, want ErrInvalidProposal", name, err)
		}
	}

	if _, err := m.aliceGroup.RemoveMember(bobLeaf); err != nil {
		t.Fatalf("RemoveMember(bob): %v", err)
	}
	sc, err := m.aliceGroup.Commit(m.alice.sigPriv, m.alice.sigPub, nil)
	if err != nil {
		t.Fatalf("Commit with bob's Update and Remove stored: %v", err)
	}
	removes := 0
	for _, p := range sc.proposals {
		switch p.Type {
		case ProposalTypeUpdate:
			t.Error("the Commit carries bob's Update together with his Remove")
		case ProposalTypeRemove:
			removes++
		}
	}
	if removes != 1 {
		t.Errorf("the Commit carries %d Remove proposals, want 1", removes)
	}
	if err := receiveCommit(m.charlieGroup, m.aliceGroup, sc); err != nil {
		t.Fatalf("charlie receiving the Commit: %v", err)
	}
}

// TestOnlyOneGroupContextExtensionsProposalPerList checks that a list with two GroupContextExtensions
// proposals is refused, and that a committer holding two commits only the most recent one, which a
// receiver accepts (RFC 9420 §12.2). Both used to be committed, and the last one applied.
func TestOnlyOneGroupContextExtensionsProposalPerList(t *testing.T) {
	m := newUpdateProposalTestMembers(t)
	first := &Proposal{Type: ProposalTypeGroupContextExtensions, GroupContextExtensions: &ContextExtensionsProposal{Extensions: []Extension{}}}
	second := &Proposal{Type: ProposalTypeGroupContextExtensions, GroupContextExtensions: &ContextExtensionsProposal{Extensions: m.aliceGroup.groupContext.Extensions}}

	pf := NewProposalFilter(m.bobGroup.groupContext, m.bobGroup.ownLeafIndex, m.bobGroup.members, m.bobGroup.cipherSuite, m.bobGroup.ratchetTree)
	if _, err := pf.FilterAndValidateProposals([]FilteredProposal{{Proposal: first, Sender: 0}, {Proposal: second, Sender: 0}}, nil); !errors.Is(err, ErrInvalidProposal) {
		t.Errorf("list with two GroupContextExtensions proposals: got %v, want ErrInvalidProposal", err)
	}

	m.aliceGroup.proposals.AddProposal(first, 0)
	m.aliceGroup.proposals.AddProposal(second, 0)
	sc, err := m.aliceGroup.Commit(m.alice.sigPriv, m.alice.sigPub, nil)
	if err != nil {
		t.Fatalf("Commit with two GroupContextExtensions proposals stored: %v", err)
	}
	var committed []*Proposal
	for _, p := range sc.proposals {
		if p.Type == ProposalTypeGroupContextExtensions {
			committed = append(committed, p)
		}
	}
	if len(committed) != 1 || committed[0] != second {
		t.Fatalf("the Commit carries %d GroupContextExtensions proposals, want only the most recent one", len(committed))
	}
	if err := receiveCommit(m.bobGroup, m.aliceGroup, sc); err != nil {
		t.Fatalf("bob receiving the Commit: %v", err)
	}
}

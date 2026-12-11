package group

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/thomas-vilte/mls-go/keypackages"
)

// TestValidateProposalErrorsAreInvalidProposals checks that every error of ValidateProposal wraps
// ErrInvalidProposal once, like the other proposal checks of a Commit, and keeps its specific error.
func TestValidateProposalErrorsAreInvalidProposals(t *testing.T) {
	const customType ProposalType = 0x0F0F
	for _, tc := range []struct {
		name     string
		proposal *Proposal
		caps     *keypackages.Capabilities
		specific error
	}{
		{name: "nil proposal", specific: ErrNilProposal},
		{name: "unsupported type", proposal: &Proposal{Type: customType}, specific: ErrUnsupportedProposalType},
		{
			name:     "unknown type listed in the capabilities",
			proposal: &Proposal{Type: customType},
			caps:     &keypackages.Capabilities{Proposals: []uint16{uint16(customType)}},
			specific: ErrUnknownProposalType,
		},
		{name: "nil Add", proposal: &Proposal{Type: ProposalTypeAdd}, specific: ErrNilAddProposal},
		{name: "Add without KeyPackage", proposal: &Proposal{Type: ProposalTypeAdd, Add: &AddProposal{}}, specific: ErrNilKeyPackage},
		{name: "nil Update", proposal: &Proposal{Type: ProposalTypeUpdate}, specific: ErrNilUpdateProposal},
		{name: "Update without LeafNode", proposal: &Proposal{Type: ProposalTypeUpdate, Update: &UpdateProposal{}}, specific: ErrNilLeafNode},
		{name: "nil Remove", proposal: &Proposal{Type: ProposalTypeRemove}, specific: ErrNilRemoveProposal},
		{name: "nil PreSharedKey", proposal: &Proposal{Type: ProposalTypePreSharedKey}, specific: ErrNilPreSharedKeyProposal},
		{
			name: "PreSharedKey with two psktypes",
			proposal: &Proposal{Type: ProposalTypePreSharedKey, PreSharedKey: &PreSharedKeyProposal{
				PskType: 1, PskID: PskID{PskType: 2},
			}},
		},
		{name: "nil ReInit", proposal: &Proposal{Type: ProposalTypeReInit}, specific: ErrNilReInitProposal},
		{name: "ReInit without group ID", proposal: &Proposal{Type: ProposalTypeReInit, ReInit: makeReInitProposal(nil)}, specific: ErrEmptyGroupID},
		{name: "nil ExternalInit", proposal: &Proposal{Type: ProposalTypeExternalInit}, specific: ErrNilExternalInitProposal},
		{name: "ExternalInit without KEM output", proposal: &Proposal{Type: ProposalTypeExternalInit, ExternalInit: &ExternalInitProposal{}}},
		{name: "nil GroupContextExtensions", proposal: &Proposal{Type: ProposalTypeGroupContextExtensions}, specific: ErrNilGroupContextExtensionsProposal},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateProposal(tc.proposal, tc.caps)
			if !errors.Is(err, ErrInvalidProposal) {
				t.Fatalf("ValidateProposal: err = %v, want ErrInvalidProposal", err)
			}
			if tc.specific != nil && !errors.Is(err, tc.specific) {
				t.Fatalf("ValidateProposal: err = %v, want it to wrap %v too", err, tc.specific)
			}
			if n := strings.Count(err.Error(), ErrInvalidProposal.Error()); n != 1 {
				t.Fatalf("ValidateProposal: err = %q names ErrInvalidProposal %d times, want once", err, n)
			}
		})
	}

	if err := ValidateProposal(NewRemoveProposal(1), nil); err != nil {
		t.Fatalf("ValidateProposal(valid Remove): %v", err)
	}
}

// TestProposalFiltersPreserveInvalidProposalErrors checks that the member and external Commit
// proposal validators refuse a proposal that fails ValidateProposal with ErrInvalidProposal, keep
// its specific error, and leave the group state unchanged.
func TestProposalFiltersPreserveInvalidProposalErrors(t *testing.T) {
	g, _ := newSingleMemberGroup(t, "alice")
	filter := NewProposalFilter(g.groupContext, g.ownLeafIndex, g.members, g.cipherSuite, g.ratchetTree)
	before, err := g.MarshalState()
	if err != nil {
		t.Fatalf("MarshalState before validation: %v", err)
	}

	t.Run("member proposal", func(t *testing.T) {
		proposal := &Proposal{Type: ProposalTypeReInit, ReInit: makeReInitProposal(nil)}
		err := filter.validateSingleProposal(FilteredProposal{Proposal: proposal, Sender: g.ownLeafIndex}, nil, nil)
		if !errors.Is(err, ErrInvalidProposal) || !errors.Is(err, ErrEmptyGroupID) {
			t.Fatalf("validation returned %v, want ErrInvalidProposal wrapping ErrEmptyGroupID", err)
		}
	})
	t.Run("external proposal", func(t *testing.T) {
		proposal := &Proposal{Type: ProposalTypeExternalInit, ExternalInit: &ExternalInitProposal{}}
		err := filter.validateExternalCommitProposals([]*Proposal{proposal}, nil)
		if !errors.Is(err, ErrInvalidProposal) {
			t.Fatalf("validation returned %v, want ErrInvalidProposal", err)
		}
	})

	after, err := g.MarshalState()
	if err != nil {
		t.Fatalf("MarshalState after validation: %v", err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("failed proposal validation changed the group state")
	}
}

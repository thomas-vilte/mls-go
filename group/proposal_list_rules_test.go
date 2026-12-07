package group

import (
	"errors"
	"testing"
)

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

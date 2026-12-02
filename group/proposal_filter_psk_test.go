package group

import (
	"bytes"
	"errors"
	"testing"

	"github.com/thomas-vilte/mls-go/keypackages"
	"github.com/thomas-vilte/mls-go/schedule"
)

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

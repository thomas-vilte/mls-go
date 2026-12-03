package mls_test

import (
	"bytes"
	"context"
	"testing"

	"github.com/thomas-vilte/mls-go/framing"
	"github.com/thomas-vilte/mls-go/group"
)

// TestProposerProcessesCommitReferencingOwnProposal checks that the proposer can resolve its proposal
// in a commit from another member after the default cache strategy reloads the stored group state.
func TestProposerProcessesCommitReferencingOwnProposal(t *testing.T) {
	ctx := context.Background()
	clients, groupID := newThreeMemberGroup(t)
	committer, proposer := clients[0], clients[1]
	proposal := removeCarolProposal(t, clients, groupID)
	if err := committer.ProcessPublicMessage(ctx, groupID, proposal); err != nil {
		t.Fatalf("committer ProcessPublicMessage: %v", err)
	}
	commit, _, err := committer.CommitPendingProposals(ctx, groupID)
	if err != nil {
		t.Fatalf("CommitPendingProposals: %v", err)
	}

	message, err := framing.UnmarshalMLSMessage(commit)
	if err != nil {
		t.Fatalf("UnmarshalMLSMessage: %v", err)
	}
	public, ok := message.AsPublic()
	if !ok {
		t.Fatal("expected a public commit")
	}
	body, ok := public.Content.CommitData()
	if !ok {
		t.Fatal("expected a commit body")
	}
	decoded, err := group.UnmarshalCommit(body)
	if err != nil {
		t.Fatalf("UnmarshalCommit: %v", err)
	}
	wantRef := proposalRefOf(t, proposal)
	if len(decoded.Proposals) != 1 || !bytes.Equal(decoded.Proposals[0].ProposalRef, wantRef) {
		t.Fatalf("expected one proposal by reference to %x, got %+v", wantRef, decoded.Proposals)
	}

	if err := proposer.ProcessCommit(ctx, groupID, commit); err != nil {
		t.Fatalf("proposer ProcessCommit: %v", err)
	}
	if got := memberCount(t, proposer, groupID); got != 2 {
		t.Fatalf("members after the commit = %d, want 2", got)
	}
}

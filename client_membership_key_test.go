package mls

import (
	"errors"
	"testing"

	"github.com/thomas-vilte/mls-go/framing"
)

// TestClientProcessCommitRefusesAMemberCommitWithoutMembershipKey checks that a PublicMessage commit from a
// member is refused when the receiver has no membership_key to verify its membership_tag against, and that the
// refusal leaves the epoch unchanged (RFC 9420 §6.2). ProcessCommit used to skip the check in that case and go
// on to process the commit.
func TestClientProcessCommitRefusesAMemberCommitWithoutMembershipKey(t *testing.T) {
	ctx := t.Context()
	alice, bob, groupID := newCommitPolicyTestPair(t, WithCacheStrategy(CacheAlways))
	commit := newInlineAddCommit(t, bob, groupID, newCommitPolicyTestClient(t, "carol"))
	msg, err := framing.UnmarshalMLSMessage(commit)
	if err != nil {
		t.Fatalf("UnmarshalMLSMessage: %v", err)
	}
	if _, ok := msg.AsPublic(); !ok {
		t.Fatal("precondition: the commit must be a PublicMessage")
	}

	entry, g, err := alice.lockGroup(ctx, groupID)
	if err != nil {
		t.Fatalf("lockGroup: %v", err)
	}
	key := g.EpochSecrets().MembershipKey
	g.EpochSecrets().MembershipKey = nil
	entry.mu.Unlock()

	epochBefore, _ := commitPolicyTestState(t, alice, groupID)
	err = alice.ProcessCommit(ctx, groupID, commit)
	if err == nil || !errors.Is(err, framing.ErrInvalidMembershipTag) {
		t.Fatalf("commit without membership_key: err = %v, want ErrInvalidMembershipTag", err)
	}
	if epochAfter, _ := commitPolicyTestState(t, alice, groupID); epochAfter != epochBefore {
		t.Fatalf("epoch moved from %d to %d after a refused commit", epochBefore, epochAfter)
	}

	// Control: with its key back, the same commit is accepted.
	entry, g, err = alice.lockGroup(ctx, groupID)
	if err != nil {
		t.Fatalf("lockGroup: %v", err)
	}
	g.EpochSecrets().MembershipKey = key
	entry.mu.Unlock()
	if err := alice.ProcessCommit(ctx, groupID, commit); err != nil {
		t.Fatalf("control ProcessCommit: %v", err)
	}
}

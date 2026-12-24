package mls

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/thomas-vilte/mls-go/ciphersuite"
	"github.com/thomas-vilte/mls-go/framing"
	"github.com/thomas-vilte/mls-go/group"
	"github.com/thomas-vilte/mls-go/schedule"
)

// identityBlockingPolicy is an application ProposalPolicy that blocks every Add of one identity.
type identityBlockingPolicy struct {
	blocked string
}

func (p identityBlockingPolicy) ReviewProposal(_ context.Context, _ GroupSnapshot, proposal ReviewableProposal) error {
	if proposal.Type == group.ProposalTypeAdd && proposal.Add != nil && string(proposal.Add.Identity) == p.blocked {
		return fmt.Errorf("add of %q blocked by policy", p.blocked)
	}
	return nil
}

// newCommitPolicyTestClient returns a client with a Basic credential for identity.
func newCommitPolicyTestClient(t *testing.T, identity string) *Client {
	t.Helper()
	c, err := NewClient([]byte(identity), ciphersuite.MLS128DHKEMP256)
	if err != nil {
		t.Fatalf("creating %s client: %v", identity, err)
	}
	t.Cleanup(func() {
		if err := c.Close(); err != nil {
			t.Errorf("closing %s client: %v", identity, err)
		}
	})
	return c
}

// newCommitPolicyTestPair creates a group with aliceOpts on Alice and no review
// hooks on Bob, who produces the commits exercised by these tests.
func newCommitPolicyTestPair(t *testing.T, aliceOpts ...ClientOption) (alice, bob *Client, groupID []byte) {
	t.Helper()
	ctx := t.Context()
	alice, err := NewClient([]byte("alice"), ciphersuite.MLS128DHKEMP256, aliceOpts...)
	if err != nil {
		t.Fatalf("creating alice client: %v", err)
	}
	t.Cleanup(func() {
		if err := alice.Close(); err != nil {
			t.Errorf("closing alice client: %v", err)
		}
	})
	bob = newCommitPolicyTestClient(t, "bob")
	groupID, err = alice.CreateGroup(ctx)
	if err != nil {
		t.Fatalf("creating group: %v", err)
	}
	bobKP, err := bob.FreshKeyPackageBytes(ctx)
	if err != nil {
		t.Fatalf("creating bob key package: %v", err)
	}
	_, welcome, err := alice.InviteMember(ctx, groupID, bobKP)
	if err != nil {
		t.Fatalf("inviting bob: %v", err)
	}
	if _, err := bob.JoinGroup(ctx, welcome); err != nil {
		t.Fatalf("bob joining group: %v", err)
	}
	return alice, bob, groupID
}

// newInlineAddCommit makes committer add member and returns the commit, which carries the Add
// by value. The committer runs no review hooks, so the commit reaches the receiver unchanged.
func newInlineAddCommit(t *testing.T, committer *Client, groupID []byte, member *Client) []byte {
	t.Helper()
	ctx := t.Context()
	kp, err := member.FreshKeyPackageBytes(ctx)
	if err != nil {
		t.Fatalf("creating member key package: %v", err)
	}
	commit, _, err := committer.InviteMember(ctx, groupID, kp)
	if err != nil {
		t.Fatalf("committer inviting member: %v", err)
	}
	return commit
}

// commitPolicyTestState returns the epoch and the member identities that c reports for groupID.
func commitPolicyTestState(t *testing.T, c *Client, groupID []byte) (epoch uint64, identities []string) {
	t.Helper()
	ctx := t.Context()
	epoch, err := c.Epoch(ctx, groupID)
	if err != nil {
		t.Fatalf("reading epoch: %v", err)
	}
	members, err := c.ListMembers(ctx, groupID)
	if err != nil {
		t.Fatalf("listing members: %v", err)
	}
	identities = make([]string, 0, len(members))
	for _, m := range members {
		identities = append(identities, string(m.Identity))
	}
	// ListMembers follows the group's member map, so the order is not stable.
	slices.Sort(identities)
	return epoch, identities
}

// TestClientCommitProposalReview checks that ProcessCommit reviews inline Add proposals.
// Rejections must preserve the receiver's epoch and membership. Admission decisions
// belong to the application.
func TestClientCommitProposalReview(t *testing.T) {
	ctx := t.Context()

	t.Run("reject/policy_blocks_inline_add", func(t *testing.T) {
		alice, bob, groupID := newCommitPolicyTestPair(t, WithProposalPolicy(identityBlockingPolicy{blocked: "mallory"}))
		commit := newInlineAddCommit(t, bob, groupID, newCommitPolicyTestClient(t, "mallory"))
		epochBefore, membersBefore := commitPolicyTestState(t, alice, groupID)

		err := alice.ProcessCommit(ctx, groupID, commit)
		if err == nil || !strings.Contains(err.Error(), "blocked by policy") {
			t.Fatalf("ProcessCommit(inline add of mallory): err = %v, want policy rejection", err)
		}
		epochAfter, membersAfter := commitPolicyTestState(t, alice, groupID)
		if epochAfter != epochBefore || !slices.Equal(membersAfter, membersBefore) {
			t.Fatalf("rejected commit changed state: epoch %d -> %d, members %v -> %v",
				epochBefore, epochAfter, membersBefore, membersAfter)
		}
	})

	t.Run("reject/credential_validator_blocks_inline_add", func(t *testing.T) {
		alice, bob, groupID := newCommitPolicyTestPair(t, WithCredentialValidator(rejectingValidator{rejectIdentity: "mallory"}))
		commit := newInlineAddCommit(t, bob, groupID, newCommitPolicyTestClient(t, "mallory"))
		epochBefore, membersBefore := commitPolicyTestState(t, alice, groupID)

		err := alice.ProcessCommit(ctx, groupID, commit)
		if err == nil || !strings.Contains(err.Error(), `identity "mallory" rejected`) {
			t.Fatalf("ProcessCommit(inline add of mallory): err = %v, want credential rejection", err)
		}
		epochAfter, membersAfter := commitPolicyTestState(t, alice, groupID)
		if epochAfter != epochBefore || !slices.Equal(membersAfter, membersBefore) {
			t.Fatalf("rejected commit changed state: epoch %d -> %d, members %v -> %v",
				epochBefore, epochAfter, membersBefore, membersAfter)
		}
	})

	t.Run("control/policy_allows_other_identity", func(t *testing.T) {
		alice, bob, groupID := newCommitPolicyTestPair(t, WithProposalPolicy(identityBlockingPolicy{blocked: "mallory"}))
		commit := newInlineAddCommit(t, bob, groupID, newCommitPolicyTestClient(t, "carol"))
		epochBefore, _ := commitPolicyTestState(t, alice, groupID)

		if err := alice.ProcessCommit(ctx, groupID, commit); err != nil {
			t.Fatalf("ProcessCommit(inline add of carol): %v", err)
		}
		epochAfter, members := commitPolicyTestState(t, alice, groupID)
		if epochAfter != epochBefore+1 || !slices.Contains(members, "carol") {
			t.Fatalf("accepted commit: epoch %d -> %d, members %v; want epoch %d and carol present",
				epochBefore, epochAfter, members, epochBefore+1)
		}
	})

	t.Run("control/validator_allows_other_identity", func(t *testing.T) {
		alice, bob, groupID := newCommitPolicyTestPair(t, WithCredentialValidator(rejectingValidator{rejectIdentity: "mallory"}))
		commit := newInlineAddCommit(t, bob, groupID, newCommitPolicyTestClient(t, "carol"))

		if err := alice.ProcessCommit(ctx, groupID, commit); err != nil {
			t.Fatalf("ProcessCommit(inline add of carol) with validator: %v", err)
		}
	})

	// Without a ProposalPolicy or a WithCredentialValidator option the commit is processed as before.
	t.Run("control/no_hooks_keeps_previous_behavior", func(t *testing.T) {
		alice, bob, groupID := newCommitPolicyTestPair(t)
		commit := newInlineAddCommit(t, bob, groupID, newCommitPolicyTestClient(t, "mallory"))

		if err := alice.ProcessCommit(ctx, groupID, commit); err != nil {
			t.Fatalf("ProcessCommit(inline add of mallory) without hooks: %v", err)
		}
	})
}

// countingProposalPolicy accepts every proposal and counts calls to the policy.
type countingProposalPolicy struct {
	calls *int
}

func (p countingProposalPolicy) ReviewProposal(_ context.Context, _ GroupSnapshot, _ ReviewableProposal) error {
	*p.calls++
	return nil
}

// TestClientPublicCommitProposalReview checks inline proposal review through
// ProcessPublicMessage. Rejected commits must preserve epoch and membership,
// and messages that fail verification must not reach the policy.
func TestClientPublicCommitProposalReview(t *testing.T) {
	ctx := t.Context()

	t.Run("reject/policy_blocks_inline_add", func(t *testing.T) {
		alice, bob, groupID := newCommitPolicyTestPair(t, WithProposalPolicy(identityBlockingPolicy{blocked: "mallory"}))
		commit := newInlineAddCommit(t, bob, groupID, newCommitPolicyTestClient(t, "mallory"))
		epochBefore, membersBefore := commitPolicyTestState(t, alice, groupID)

		err := alice.ProcessPublicMessage(ctx, groupID, commit)
		if err == nil || !strings.Contains(err.Error(), "blocked by policy") {
			t.Fatalf("ProcessPublicMessage(inline add of mallory): err = %v, want policy rejection", err)
		}
		epochAfter, membersAfter := commitPolicyTestState(t, alice, groupID)
		if epochAfter != epochBefore || !slices.Equal(membersAfter, membersBefore) {
			t.Fatalf("rejected commit changed state: epoch %d -> %d, members %v -> %v",
				epochBefore, epochAfter, membersBefore, membersAfter)
		}
	})

	t.Run("reject/credential_validator_blocks_inline_add", func(t *testing.T) {
		alice, bob, groupID := newCommitPolicyTestPair(t, WithCredentialValidator(rejectingValidator{rejectIdentity: "mallory"}))
		commit := newInlineAddCommit(t, bob, groupID, newCommitPolicyTestClient(t, "mallory"))
		epochBefore, membersBefore := commitPolicyTestState(t, alice, groupID)

		err := alice.ProcessPublicMessage(ctx, groupID, commit)
		if err == nil || !strings.Contains(err.Error(), `identity "mallory" rejected`) {
			t.Fatalf("ProcessPublicMessage(inline add of mallory): err = %v, want credential rejection", err)
		}
		epochAfter, membersAfter := commitPolicyTestState(t, alice, groupID)
		if epochAfter != epochBefore || !slices.Equal(membersAfter, membersBefore) {
			t.Fatalf("rejected commit changed state: epoch %d -> %d, members %v -> %v",
				epochBefore, epochAfter, membersBefore, membersAfter)
		}
	})

	// The last byte of a member's PublicMessage lies in the membership tag. Flipping it keeps the
	// message parseable but breaks its verification, so the policy must not see the commit.
	t.Run("reject/unauthenticated_commit_does_not_reach_policy", func(t *testing.T) {
		calls := 0
		alice, bob, groupID := newCommitPolicyTestPair(t, WithProposalPolicy(countingProposalPolicy{calls: &calls}))
		commit := newInlineAddCommit(t, bob, groupID, newCommitPolicyTestClient(t, "carol"))
		tampered := bytes.Clone(commit)
		tampered[len(tampered)-1] ^= 0x01
		callsBefore := calls
		epochBefore, _ := commitPolicyTestState(t, alice, groupID)

		if err := alice.ProcessPublicMessage(ctx, groupID, tampered); err == nil {
			t.Fatal("ProcessPublicMessage(tampered commit): err = nil, want a verification failure")
		}
		if calls != callsBefore {
			t.Fatalf("ProposalPolicy ran %d time(s) on a commit that failed verification, want 0", calls-callsBefore)
		}
		if epochAfter, _ := commitPolicyTestState(t, alice, groupID); epochAfter != epochBefore {
			t.Fatalf("tampered commit changed the epoch: %d -> %d", epochBefore, epochAfter)
		}
	})

	t.Run("control/policy_allows_other_identity", func(t *testing.T) {
		alice, bob, groupID := newCommitPolicyTestPair(t, WithProposalPolicy(identityBlockingPolicy{blocked: "mallory"}))
		commit := newInlineAddCommit(t, bob, groupID, newCommitPolicyTestClient(t, "carol"))
		epochBefore, _ := commitPolicyTestState(t, alice, groupID)

		if err := alice.ProcessPublicMessage(ctx, groupID, commit); err != nil {
			t.Fatalf("ProcessPublicMessage(inline add of carol): %v", err)
		}
		epochAfter, members := commitPolicyTestState(t, alice, groupID)
		if epochAfter != epochBefore+1 || !slices.Contains(members, "carol") {
			t.Fatalf("accepted commit: epoch %d -> %d, members %v; want epoch %d and carol present",
				epochBefore, epochAfter, members, epochBefore+1)
		}
	})
}

// forgeCommitSignature returns the public commit with its signature corrupted. For a member's commit the
// membership tag is computed again with the key of g, as another member could do, so that it is the
// signature, and not the tag, that gives the commit away.
func forgeCommitSignature(t *testing.T, g *group.Group, commit []byte) []byte {
	t.Helper()
	msg, err := framing.UnmarshalMLSMessage(commit)
	if err != nil {
		t.Fatalf("UnmarshalMLSMessage: %v", err)
	}
	pm, ok := msg.AsPublic()
	if !ok {
		t.Fatal("setup: the commit is not a PublicMessage")
	}
	sig := bytes.Clone(pm.Auth.Signature.AsSlice())
	sig[len(sig)-1] ^= 0x01
	forged := &framing.PublicMessage{Content: pm.Content, Auth: pm.Auth}
	forged.Auth.Signature = ciphersuite.NewSignature(sig)
	if pm.Content.Sender.Type == framing.SenderTypeMember {
		ac := &framing.AuthenticatedContent{
			WireFormat:   framing.WireFormatPublicMessage,
			Content:      forged.Content,
			Auth:         forged.Auth,
			GroupContext: g.GroupContext().Marshal(),
		}
		key := g.EpochSecrets().MembershipKey
		tbm := append(ac.MarshalTBS(), forged.Auth.Marshal(framing.ContentTypeCommit)...)
		forged.MembershipTag = schedule.ComputeMembershipTag(g.CipherSuite(), key.AsSlice(), tbm)
		if err := forged.VerifyMembershipTagWithContext(g.CipherSuite(), key, ac.GroupContext); err != nil {
			t.Fatalf("setup: the forged commit fails the membership check: %v", err)
		}
	}
	return framing.NewMLSMessagePublic(forged).Marshal()
}

// TestProposalPolicyOnlySeesVerifiedCommits checks that neither ProcessCommit nor ProcessPublicMessage calls the
// ProposalPolicy for a commit whose signature is wrong, from a member or from an external joiner, and that the
// policy does see the same commit when it is valid.
func TestProposalPolicyOnlySeesVerifiedCommits(t *testing.T) {
	for _, entry := range []struct {
		name    string
		process func(*Client, context.Context, []byte, []byte) error
	}{
		{"ProcessCommit", (*Client).ProcessCommit},
		{"ProcessPublicMessage", (*Client).ProcessPublicMessage},
	} {
		for _, sender := range []string{"member", "external joiner"} {
			t.Run(entry.name+"/"+sender, func(t *testing.T) {
				ctx := t.Context()
				calls := 0
				alice, bob, groupID := newCommitPolicyTestPair(t, WithProposalPolicy(countingProposalPolicy{calls: &calls}))
				carol := newCommitPolicyTestClient(t, "carol")
				var commit []byte
				if sender == "member" {
					commit = newInlineAddCommit(t, bob, groupID, carol)
				} else {
					info, err := bob.GroupInfo(ctx, groupID)
					if err != nil {
						t.Fatalf("GroupInfo: %v", err)
					}
					if _, commit, err = carol.ExternalJoin(ctx, info); err != nil {
						t.Fatalf("ExternalJoin: %v", err)
					}
				}
				forged := forgeCommitSignature(t, loadGroupForTest(t, alice, groupID), commit)
				epochBefore, membersBefore := commitPolicyTestState(t, alice, groupID)
				calls = 0

				if err := entry.process(alice, ctx, groupID, forged); !errors.Is(err, ciphersuite.ErrInvalidSignature) {
					t.Fatalf("commit with a wrong signature: err = %v, want ErrInvalidSignature", err)
				}
				if calls != 0 {
					t.Fatalf("the policy ran %d time(s) on a commit with a wrong signature", calls)
				}
				epochAfter, membersAfter := commitPolicyTestState(t, alice, groupID)
				if epochAfter != epochBefore || !slices.Equal(membersAfter, membersBefore) {
					t.Fatalf("refused commit changed the state: epoch %d -> %d, members %v -> %v",
						epochBefore, epochAfter, membersBefore, membersAfter)
				}

				if err := entry.process(alice, ctx, groupID, commit); err != nil {
					t.Fatalf("valid commit: %v", err)
				}
				if calls == 0 {
					t.Fatal("the policy did not see the valid commit")
				}
			})
		}
	}
}

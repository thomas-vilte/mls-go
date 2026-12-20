package mls

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/thomas-vilte/mls-go/credentials"
	"github.com/thomas-vilte/mls-go/framing"
	"github.com/thomas-vilte/mls-go/group"
)

// The Client's credential validator only saw the proposals a commit carried by value. An Add or an
// external_senders change sent on its own and committed by reference was applied without it, so the same
// credential was refused by value and accepted by reference (issue #227).

// switchableValidator refuses the identity "mallory" while refuse is set.
type switchableValidator struct {
	refuse *atomic.Bool
}

func (v switchableValidator) ValidateCredential(_ context.Context, cred *credentials.Credential) error {
	if v.refuse.Load() && cred != nil && string(cred.Identity) == "mallory" {
		return errors.New(`identity "mallory" rejected`)
	}
	return nil
}

// newByReferenceGroup creates a group of alice, bob and carol, with aliceOpts on alice only.
func newByReferenceGroup(t *testing.T, aliceOpts ...ClientOption) (alice, bob, carol *Client, groupID []byte) {
	t.Helper()
	ctx := t.Context()
	alice, bob, groupID = newCommitPolicyTestPair(t, aliceOpts...)
	carol = newCommitPolicyTestClient(t, "carol")
	carolKP, err := carol.FreshKeyPackageBytes(ctx)
	if err != nil {
		t.Fatalf("creating carol key package: %v", err)
	}
	commit, welcome, err := alice.InviteMember(ctx, groupID, carolKP)
	if err != nil {
		t.Fatalf("inviting carol: %v", err)
	}
	if err := bob.ProcessCommit(ctx, groupID, commit); err != nil {
		t.Fatalf("bob processing carol's add: %v", err)
	}
	if _, err := carol.JoinGroup(ctx, welcome); err != nil {
		t.Fatalf("carol joining: %v", err)
	}
	return alice, bob, carol, groupID
}

// byReferenceProposals lists the proposals carol sends on her own, each one bringing in mallory.
func byReferenceProposals(t *testing.T) []struct {
	name    string
	propose func(t *testing.T, carol *Client, groupID []byte) []byte
} {
	return []struct {
		name    string
		propose func(t *testing.T, carol *Client, groupID []byte) []byte
	}{
		{"Add", func(t *testing.T, carol *Client, groupID []byte) []byte {
			mallory := newCommitPolicyTestClient(t, "mallory")
			kp, err := mallory.FreshKeyPackageBytes(t.Context())
			if err != nil {
				t.Fatalf("creating mallory key package: %v", err)
			}
			msg, err := carol.ProposeAddMember(t.Context(), groupID, kp)
			if err != nil {
				t.Fatalf("ProposeAddMember: %v", err)
			}
			return msg
		}},
		{"GroupContextExtensions", func(t *testing.T, carol *Client, groupID []byte) []byte {
			ext := externalSenderExtension(t, "mallory")
			msg, err := carol.ProposeGroupContextExtensions(t.Context(), groupID, ext.Marshal())
			if err != nil {
				t.Fatalf("ProposeGroupContextExtensions: %v", err)
			}
			return msg
		}},
	}
}

// requireCommitByReference fails the test unless commit carries at least one proposal by reference.
func requireCommitByReference(t *testing.T, commit []byte) {
	t.Helper()
	msg, err := framing.UnmarshalMLSMessage(commit)
	if err != nil {
		t.Fatalf("parsing commit: %v", err)
	}
	pm, ok := msg.AsPublic()
	if !ok {
		t.Fatal("commit is not a public message")
	}
	body, ok := pm.Content.Body.(framing.CommitBody)
	if !ok {
		t.Fatal("message is not a commit")
	}
	c, err := group.UnmarshalCommit(body.Data)
	if err != nil {
		t.Fatalf("unmarshaling commit: %v", err)
	}
	if !slices.ContainsFunc(c.Proposals, func(p group.ProposalOrRef) bool { return p.Proposal == nil && len(p.ProposalRef) > 0 }) {
		t.Fatal("the commit carries no proposal by reference")
	}
}

func TestClientValidatesProposalsByReference(t *testing.T) {
	strategies := []struct {
		name     string
		strategy CacheStrategy
	}{
		{"CacheNone", CacheNone},
		{"CacheAlways", CacheAlways},
	}
	for _, cache := range strategies {
		for _, tc := range byReferenceProposals(t) {
			// alice refuses the proposal when it arrives, so the commit that references it is unknown to her.
			t.Run(cache.name+"/refused when received/"+tc.name, func(t *testing.T) {
				ctx := t.Context()
				alice, bob, carol, groupID := newByReferenceGroup(t,
					WithCredentialValidator(rejectingValidator{rejectIdentity: "mallory"}),
					WithCacheStrategy(cache.strategy))
				proposal := tc.propose(t, carol, groupID)
				if err := bob.ProcessPublicMessage(ctx, groupID, proposal); err != nil {
					t.Fatalf("bob storing the proposal: %v", err)
				}
				epoch, members := commitPolicyTestState(t, alice, groupID)

				err := alice.ProcessPublicMessage(ctx, groupID, proposal)
				if err == nil || !strings.Contains(err.Error(), externalSenderRejectedText) {
					t.Fatalf("alice receiving the proposal: err = %v, want credential rejection", err)
				}
				if types := pendingProposalTypes(t, alice, groupID); len(types) != 0 {
					t.Fatalf("refused proposal was stored: %v", types)
				}

				commit, _, err := bob.CommitPendingProposals(ctx, groupID)
				if err != nil {
					t.Fatalf("bob committing: %v", err)
				}
				requireCommitByReference(t, commit)
				if err := alice.ProcessCommit(ctx, groupID, commit); !errors.Is(err, ErrUnknownProposalRef) {
					t.Fatalf("alice processing the commit: err = %v, want ErrUnknownProposalRef", err)
				}
				gotEpoch, gotMembers := commitPolicyTestState(t, alice, groupID)
				if gotEpoch != epoch || !slices.Equal(gotMembers, members) {
					t.Fatalf("alice's state changed: epoch %d -> %d, members %v -> %v", epoch, gotEpoch, members, gotMembers)
				}
			})

			// alice accepts the proposal when it arrives and refuses it when the commit applies it. With
			// CacheNone the group is loaded from storage in between, so the validator must be set again.
			t.Run(cache.name+"/refused when committed/"+tc.name, func(t *testing.T) {
				ctx := t.Context()
				refuse := &atomic.Bool{}
				alice, bob, carol, groupID := newByReferenceGroup(t,
					WithCredentialValidator(switchableValidator{refuse: refuse}),
					WithCacheStrategy(cache.strategy))
				proposal := tc.propose(t, carol, groupID)
				for _, c := range []*Client{alice, bob} {
					if err := c.ProcessPublicMessage(ctx, groupID, proposal); err != nil {
						t.Fatalf("storing the proposal: %v", err)
					}
				}
				epoch, members := commitPolicyTestState(t, alice, groupID)

				refuse.Store(true)
				commit, _, err := bob.CommitPendingProposals(ctx, groupID)
				if err != nil {
					t.Fatalf("bob committing: %v", err)
				}
				requireCommitByReference(t, commit)
				err = alice.ProcessCommit(ctx, groupID, commit)
				if err == nil || !strings.Contains(err.Error(), externalSenderRejectedText) {
					t.Fatalf("alice processing the commit: err = %v, want credential rejection", err)
				}
				gotEpoch, gotMembers := commitPolicyTestState(t, alice, groupID)
				if gotEpoch != epoch || !slices.Equal(gotMembers, members) {
					t.Fatalf("alice's state changed: epoch %d -> %d, members %v -> %v", epoch, gotEpoch, members, gotMembers)
				}

				refuse.Store(false)
				if err := alice.ProcessCommit(ctx, groupID, commit); err != nil {
					t.Fatalf("alice processing the commit once the credential is accepted: %v", err)
				}
			})
		}
	}
}

// TestClientInlineAddCheckedOnce checks that the credential of an Add carried by value is validated once,
// by the group, now that the Client no longer checks it too, and that a refused one is still refused.
func TestClientInlineAddCheckedOnce(t *testing.T) {
	ctx := t.Context()
	var calls atomic.Int32
	counting := countingValidator{inner: rejectingValidator{rejectIdentity: "mallory"}, calls: &calls, identity: "dave"}
	alice, bob, groupID := newCommitPolicyTestPair(t, WithCredentialValidator(counting))

	commit := newInlineAddCommit(t, bob, groupID, newCommitPolicyTestClient(t, "dave"))
	calls.Store(0)
	if err := alice.ProcessCommit(ctx, groupID, commit); err != nil {
		t.Fatalf("alice processing the commit that adds dave: %v", err)
	}
	if n := calls.Load(); n != 1 {
		t.Fatalf("validator ran %d times for one inline Add, want 1", n)
	}

	commit = newInlineAddCommit(t, bob, groupID, newCommitPolicyTestClient(t, "mallory"))
	err := alice.ProcessCommit(ctx, groupID, commit)
	if err == nil || !strings.Contains(err.Error(), externalSenderRejectedText) {
		t.Fatalf("alice processing the commit that adds mallory: err = %v, want credential rejection", err)
	}
}

// TestClientFailedMembershipCommitLeavesNoProposal checks that an InviteMember or RemoveMember whose commit
// fails does not leave its proposal behind with CacheAlways, where a later commit would apply it. The commit
// fails because a stored Add, accepted when it arrived, is refused when the commit checks it again.
func TestClientFailedMembershipCommitLeavesNoProposal(t *testing.T) {
	for _, tc := range []struct {
		name string
		run  func(t *testing.T, alice *Client, groupID []byte) error
	}{
		{"InviteMember", func(t *testing.T, alice *Client, groupID []byte) error {
			kp, err := newCommitPolicyTestClient(t, "dave").FreshKeyPackageBytes(t.Context())
			if err != nil {
				t.Fatalf("creating dave key package: %v", err)
			}
			_, _, err = alice.InviteMember(t.Context(), groupID, kp)
			return err
		}},
		{"RemoveMember", func(t *testing.T, alice *Client, groupID []byte) error {
			_, err := alice.RemoveMember(t.Context(), groupID, []byte("bob"))
			return err
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			refuse := &atomic.Bool{}
			alice, _, carol, groupID := newByReferenceGroup(t,
				WithCredentialValidator(switchableValidator{refuse: refuse}),
				WithCacheStrategy(CacheAlways))
			proposal := byReferenceProposals(t)[0].propose(t, carol, groupID)
			if err := alice.ProcessPublicMessage(ctx, groupID, proposal); err != nil {
				t.Fatalf("alice storing the proposal: %v", err)
			}
			before := pendingProposalTypes(t, alice, groupID)

			refuse.Store(true)
			if err := tc.run(t, alice, groupID); err == nil || !strings.Contains(err.Error(), externalSenderRejectedText) {
				t.Fatalf("%s: err = %v, want credential rejection", tc.name, err)
			}
			if after := pendingProposalTypes(t, alice, groupID); !slices.Equal(after, before) {
				t.Fatalf("pending proposals after the failed %s = %v, want %v", tc.name, after, before)
			}
		})
	}
}

// countingValidator counts the calls for identity and passes every call to inner.
type countingValidator struct {
	inner    group.CredentialValidator
	calls    *atomic.Int32
	identity string
}

func (v countingValidator) ValidateCredential(ctx context.Context, cred *credentials.Credential) error {
	if cred != nil && string(cred.Identity) == v.identity {
		v.calls.Add(1)
	}
	if err := v.inner.ValidateCredential(ctx, cred); err != nil {
		return fmt.Errorf("counting validator: %w", err)
	}
	return nil
}

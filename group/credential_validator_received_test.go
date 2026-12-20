package group

import (
	"context"
	"errors"
	"testing"

	"github.com/thomas-vilte/mls-go/ciphersuite"
	"github.com/thomas-vilte/mls-go/credentials"
	"github.com/thomas-vilte/mls-go/treesync"
)

// A received Add proposal was only checked by the group's CredentialValidator when a commit applied it.
// RFC 9420 §5.3.1 asks for the credential to be validated when the Add proposal is received, so a
// refused Add is never stored (issue #227).

// TestReceivedAddProposalGoesThroughValidator checks that an Add proposal received from another member
// goes through the group's validator before it is stored.
func TestReceivedAddProposalGoesThroughValidator(t *testing.T) {
	for _, tc := range []struct {
		identity string
		wantErr  bool
	}{
		{"carol", false},
		{rejectedIdentity, true},
	} {
		t.Run(tc.identity, func(t *testing.T) {
			alice, aliceSig := newPolicyCreator(t, WithCredentialValidator(admissionPolicy{}))
			bob, bobSig := addPolicyMemberAndJoin(t, alice, aliceSig, "bob")
			_, kp, _ := newPolicyMember(t, tc.identity)
			add := &Proposal{Type: ProposalTypeAdd, Add: &AddProposal{KeyPackage: kp}}

			err := alice.ProcessPublicMessage(memberProposalMessage(t, bob, bobSig, add))
			if !tc.wantErr {
				if err != nil {
					t.Fatalf("ProcessPublicMessage with an accepted credential: %v", err)
				}
				if n := len(alice.StoredProposals()); n != 1 {
					t.Fatalf("accepted Add was not stored: %d stored proposals", n)
				}
				return
			}
			if !errors.Is(err, errNotAdmitted) {
				t.Fatalf("ProcessPublicMessage error = %v, want errNotAdmitted", err)
			}
			if n := len(alice.StoredProposals()); n != 0 {
				t.Fatalf("refused Add was stored: %d stored proposals", n)
			}
		})
	}
}

// TestSetCredentialValidator checks that SetCredentialValidator sets and removes the validator, and that
// the validator is not part of the saved state.
func TestSetCredentialValidator(t *testing.T) {
	_, kp, _ := newPolicyMember(t, rejectedIdentity)

	t.Run("set on a group without a validator", func(t *testing.T) {
		g, _ := newPolicyCreator(t)
		g.SetCredentialValidator(admissionPolicy{})
		if _, err := g.AddMember(kp); !errors.Is(err, errNotAdmitted) {
			t.Fatalf("AddMember error = %v, want errNotAdmitted", err)
		}
	})

	t.Run("nil removes the validator", func(t *testing.T) {
		g, _ := newPolicyCreator(t, WithCredentialValidator(admissionPolicy{}))
		g.SetCredentialValidator(nil)
		if _, err := g.AddMember(kp); err != nil {
			t.Fatalf("AddMember without a validator: %v", err)
		}
	})

	t.Run("not restored by UnmarshalGroupState", func(t *testing.T) {
		g, _ := newPolicyCreator(t, WithCredentialValidator(admissionPolicy{}))
		state, err := g.MarshalState()
		if err != nil {
			t.Fatalf("MarshalState: %v", err)
		}
		restored, err := UnmarshalGroupState(state)
		if err != nil {
			t.Fatalf("UnmarshalGroupState: %v", err)
		}
		if _, err := restored.AddMember(kp); err != nil {
			t.Fatalf("AddMember on a restored group without a validator: %v", err)
		}
		configured, err := UnmarshalGroupState(state)
		if err != nil {
			t.Fatalf("UnmarshalGroupState: %v", err)
		}
		configured.SetCredentialValidator(admissionPolicy{})
		if _, err := configured.AddMember(kp); !errors.Is(err, errNotAdmitted) {
			t.Fatalf("AddMember after SetCredentialValidator error = %v, want errNotAdmitted", err)
		}
	})
}

type contextKey struct{}

// contextValidator records the value of contextKey in the context of every call.
type contextValidator struct {
	seen *[]any
}

func (v contextValidator) ValidateCredential(ctx context.Context, _ *credentials.Credential) error {
	*v.seen = append(*v.seen, ctx.Value(contextKey{}))
	return nil
}

// TestReceivedCredentialChecksUseCallerContext checks that the WithContext variants pass the caller's
// context to the validator, for a received proposal and for the commit that applies it.
func TestReceivedCredentialChecksUseCallerContext(t *testing.T) {
	var seen []any
	alice, aliceSig := newPolicyCreator(t)
	bob, _ := addPolicyMemberAndJoin(t, alice, aliceSig, "bob")
	bob.SetCredentialValidator(contextValidator{seen: &seen})
	ctx := context.WithValue(context.Background(), contextKey{}, "caller")

	_, carolKP, _ := newPolicyMember(t, "carol")
	add := &Proposal{Type: ProposalTypeAdd, Add: &AddProposal{KeyPackage: carolKP}}
	if err := bob.ProcessPublicMessageWithContext(ctx, memberProposalMessage(t, alice, aliceSig, add)); err != nil {
		t.Fatalf("ProcessPublicMessageWithContext(proposal): %v", err)
	}

	_, daveKP, _ := newPolicyMember(t, "dave")
	if _, err := alice.AddMember(daveKP); err != nil {
		t.Fatalf("AddMember(dave): %v", err)
	}
	sc, err := alice.Commit(aliceSig, aliceSig.PublicKey(), nil)
	if err != nil {
		t.Fatalf("Commit: %v", err)
	}
	if err := bob.ProcessReceivedCommitWithContext(ctx, sc.AuthenticatedContent(), treesync.LeafIndex(alice.ownLeafIndex), bob.MyLeafEncryptionKey()); err != nil {
		t.Fatalf("ProcessReceivedCommitWithContext: %v", err)
	}
	if len(seen) != 2 {
		t.Fatalf("validator ran %d times, want 2 (proposal and commit)", len(seen))
	}
	for i, v := range seen {
		if v != "caller" {
			t.Fatalf("call %d got context value %v, want the caller's context", i, v)
		}
	}
}

// refuseAll refuses every credential.
type refuseAll struct{}

func (refuseAll) ValidateCredential(context.Context, *credentials.Credential) error {
	return errNotAdmitted
}

// TestExternalJoinerLeafCheckedBeforeValidator checks that an external commit whose joiner leaf is invalid
// is reported as ErrInvalidProposal, not as a refusal of the validator, which only sees a valid leaf.
func TestExternalJoinerLeafCheckedBeforeValidator(t *testing.T) {
	alice, aliceSig := newPolicyCreator(t, WithCredentialValidator(refuseAll{}))
	groupInfo, err := alice.GetGroupInfo(aliceSig)
	if err != nil {
		t.Fatalf("GetGroupInfo: %v", err)
	}
	_, _, priv := newPolicyMember(t, "carol")
	joinerSig := priv.GetSignaturePrivateKey()
	// A basic credential with an empty identity is not a valid credential (RFC 9420 §5.3).
	cred := credentials.NewBasicCredential(nil)
	_, staged, err := ExternalCommit(groupInfo, ciphersuite.MLS128DHKEMP256, joinerSig, joinerSig.PublicKey(), nil, cred)
	if err != nil {
		t.Fatalf("ExternalCommit: %v", err)
	}
	err = alice.ProcessReceivedCommit(staged.AuthenticatedContent(), treesync.LeafIndex(0), alice.MyLeafEncryptionKey())
	if !errors.Is(err, ErrInvalidProposal) || errors.Is(err, errNotAdmitted) {
		t.Fatalf("ProcessReceivedCommit error = %v, want ErrInvalidProposal from the leaf checks", err)
	}
}

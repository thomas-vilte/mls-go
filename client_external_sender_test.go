package mls

import (
	"errors"
	"strings"
	"testing"

	"github.com/thomas-vilte/mls-go/ciphersuite"
	"github.com/thomas-vilte/mls-go/credentials"
	"github.com/thomas-vilte/mls-go/extensions"
	"github.com/thomas-vilte/mls-go/framing"
	"github.com/thomas-vilte/mls-go/group"
	"github.com/thomas-vilte/mls-go/treesync"
)

// The Client validated the credentials of members but not those of external senders. RFC 9420 §5.3.1
// requires them to be validated when an external_senders extension is added or updated and when a joiner
// receives the GroupInfo (issue #221).

const externalSenderRejectedText = `identity "mallory" rejected`

// externalSenderExtension returns an external_senders extension with one sender: a P-256 key and a basic
// credential for identity.
func externalSenderExtension(t *testing.T, identity string) group.Extension {
	t.Helper()
	key, err := ciphersuite.GenerateSignaturePrivateKeyForCS(ciphersuite.MLS128DHKEMP256)
	if err != nil {
		t.Fatalf("GenerateSignaturePrivateKeyForCS: %v", err)
	}
	ext := extensions.NewExternalSendersExtension()
	if err := ext.AddSender(extensions.ExternalSender{
		SignatureKey: key.PublicKey().AsSlice(),
		Credential:   credentials.NewBasicCredentialFromString(identity),
	}); err != nil {
		t.Fatalf("AddSender: %v", err)
	}
	generic, err := ext.ToExtension()
	if err != nil {
		t.Fatalf("ToExtension: %v", err)
	}
	return *generic
}

func TestClientValidatesExternalSenderCredentials(t *testing.T) {
	validator := WithCredentialValidator(rejectingValidator{rejectIdentity: "mallory"})

	t.Run("CreateGroupWithExtensions", func(t *testing.T) {
		ctx := t.Context()
		alice, err := NewClient([]byte("alice"), ciphersuite.MLS128DHKEMP256, validator)
		if err != nil {
			t.Fatalf("NewClient: %v", err)
		}
		for _, tc := range []struct {
			sender  string
			wantErr bool
		}{
			{"carol", false},
			{"mallory", true},
		} {
			kp, err := alice.FreshKeyPackageBytes(ctx)
			if err != nil {
				t.Fatalf("FreshKeyPackageBytes: %v", err)
			}
			_, err = alice.CreateGroupWithExtensions(ctx, []byte("group-"+tc.sender), kp,
				[]group.Extension{externalSenderExtension(t, tc.sender)})
			if tc.wantErr && (err == nil || !strings.Contains(err.Error(), externalSenderRejectedText)) {
				t.Fatalf("CreateGroupWithExtensions(%s): err = %v, want credential rejection", tc.sender, err)
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("CreateGroupWithExtensions(%s): %v", tc.sender, err)
			}
		}
	})

	t.Run("ProposeGroupContextExtensions with a key of another suite", func(t *testing.T) {
		ctx := t.Context()
		alice, _, groupID := newCommitPolicyTestPair(t)
		key, err := ciphersuite.GenerateSignaturePrivateKeyForCS(ciphersuite.MLS128DHKEMX25519)
		if err != nil {
			t.Fatalf("GenerateSignaturePrivateKeyForCS: %v", err)
		}
		// extensions.ExternalSendersExtension refuses an Ed25519 key only by its length, so encode it by hand.
		entry := append([]byte{byte(len(key.PublicKey().AsSlice()))}, key.PublicKey().AsSlice()...)
		entry = append(entry, credentials.NewBasicCredentialFromString("carol").Marshal()...)
		ext := group.Extension{Type: extensions.ExtensionTypeExternalSenders, Data: append([]byte{byte(len(entry))}, entry...)}
		_, err = alice.ProposeGroupContextExtensions(ctx, groupID, ext.Marshal())
		if err == nil || !strings.Contains(err.Error(), "signature_key for cipher suite") {
			t.Fatalf("ProposeGroupContextExtensions: err = %v, want a signature_key error", err)
		}
		if types := pendingProposalTypes(t, alice, groupID); len(types) != 0 {
			t.Fatalf("refused proposal was stored: %v", types)
		}
	})

	t.Run("ProposeGroupContextExtensions", func(t *testing.T) {
		ctx := t.Context()
		alice, _, groupID := newCommitPolicyTestPair(t, validator)
		ext := externalSenderExtension(t, "mallory")
		_, err := alice.ProposeGroupContextExtensions(ctx, groupID, ext.Marshal())
		if err == nil || !strings.Contains(err.Error(), externalSenderRejectedText) {
			t.Fatalf("ProposeGroupContextExtensions: err = %v, want credential rejection", err)
		}
		if types := pendingProposalTypes(t, alice, groupID); len(types) != 0 {
			t.Fatalf("refused proposal was stored: %v", types)
		}
	})

	t.Run("inline GroupContextExtensions that does not pass the group checks", func(t *testing.T) {
		ctx := t.Context()
		alice, _, groupID := newCommitPolicyTestPair(t, validator)
		// Two external_senders extensions: the committer's own checks refuse them, so the commit is built
		// by hand. Only the proposals are reviewed here, before the group authenticates the commit.
		valid := externalSenderExtension(t, "carol")
		gce := group.NewGroupContextExtensionsProposal([]group.Extension{
			{Type: extensions.ExtensionTypeExternalSenders, Data: []byte{0x00}}, valid,
		})
		commit := &group.Commit{Proposals: []group.ProposalOrRef{{Proposal: gce}}}
		ac := &framing.AuthenticatedContent{
			WireFormat: framing.WireFormatPublicMessage,
			Content: framing.FramedContent{
				GroupID: groupID,
				Sender:  framing.Sender{Type: framing.SenderTypeMember, LeafIndex: 1},
				Body:    framing.CommitBody{Data: commit.Marshal()},
			},
		}
		entry, g, err := alice.lockGroup(ctx, groupID)
		if err != nil {
			t.Fatalf("lockGroup: %v", err)
		}
		err = alice.reviewInlineCommitProposals(ctx, g, ac, treesync.LeafIndex(1))
		entry.mu.Unlock()
		if !errors.Is(err, group.ErrInvalidProposal) {
			t.Fatalf("reviewInlineCommitProposals: err = %v, want group.ErrInvalidProposal", err)
		}
	})

	for _, tc := range []struct {
		sender  string
		wantErr bool
	}{
		{"carol", false},
		{"mallory", true},
	} {
		t.Run("inline GroupContextExtensions/"+tc.sender, func(t *testing.T) {
			ctx := t.Context()
			alice, bob, groupID := newCommitPolicyTestPair(t, validator)
			ext := externalSenderExtension(t, tc.sender)
			// bob has the default validator, so he proposes and commits the extension.
			if _, err := bob.ProposeGroupContextExtensions(ctx, groupID, ext.Marshal()); err != nil {
				t.Fatalf("bob.ProposeGroupContextExtensions: %v", err)
			}
			commit, _, err := bob.CommitPendingProposals(ctx, groupID)
			if err != nil {
				t.Fatalf("bob.CommitPendingProposals: %v", err)
			}
			epochBefore, _ := commitPolicyTestState(t, alice, groupID)
			err = alice.ProcessCommit(ctx, groupID, commit)
			epochAfter, _ := commitPolicyTestState(t, alice, groupID)
			if !tc.wantErr {
				if err != nil {
					t.Fatalf("ProcessCommit: %v", err)
				}
				if epochAfter != epochBefore+1 {
					t.Fatalf("epoch %d -> %d after an accepted commit", epochBefore, epochAfter)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), externalSenderRejectedText) {
				t.Fatalf("ProcessCommit: err = %v, want credential rejection", err)
			}
			if epochAfter != epochBefore {
				t.Fatalf("refused commit advanced the epoch: %d -> %d", epochBefore, epochAfter)
			}
		})

		t.Run("JoinGroup/"+tc.sender, func(t *testing.T) {
			ctx := t.Context()
			// alice has no validator, so her group can hold a sender bob refuses.
			alice := newCommitPolicyTestClient(t, "alice")
			aliceKP, err := alice.FreshKeyPackageBytes(ctx)
			if err != nil {
				t.Fatalf("FreshKeyPackageBytes: %v", err)
			}
			groupID, err := alice.CreateGroupWithExtensions(ctx, []byte("join-group"), aliceKP,
				[]group.Extension{externalSenderExtension(t, tc.sender)})
			if err != nil {
				t.Fatalf("CreateGroupWithExtensions: %v", err)
			}
			bob, err := NewClient([]byte("bob"), ciphersuite.MLS128DHKEMP256, validator)
			if err != nil {
				t.Fatalf("NewClient: %v", err)
			}
			bobKP, err := bob.FreshKeyPackageBytes(ctx)
			if err != nil {
				t.Fatalf("FreshKeyPackageBytes: %v", err)
			}
			_, welcome, err := alice.InviteMember(ctx, groupID, bobKP)
			if err != nil {
				t.Fatalf("InviteMember: %v", err)
			}
			_, err = bob.JoinGroup(ctx, welcome)
			if !tc.wantErr {
				if err != nil {
					t.Fatalf("JoinGroup: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), externalSenderRejectedText) || errors.Is(err, ErrNoPendingKeyPackage) {
				t.Fatalf("JoinGroup: err = %v, want credential rejection", err)
			}
		})
	}
}

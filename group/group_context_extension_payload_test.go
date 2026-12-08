package group

import (
	"errors"
	"testing"

	"github.com/thomas-vilte/mls-go/ciphersuite"
	"github.com/thomas-vilte/mls-go/credentials"
	mlsext "github.com/thomas-vilte/mls-go/extensions"
	"github.com/thomas-vilte/mls-go/internal/tls"
	"github.com/thomas-vilte/mls-go/keypackages"
)

// newExternalSendersPayload encodes an external_senders payload with one sender whose signature key is key,
// followed by trailing.
func newExternalSendersPayload(key, trailing []byte) []byte {
	entry := tls.NewWriter()
	entry.WriteVLBytes(key)
	entry.WriteRaw(credentials.NewBasicCredentialFromString("ext").Marshal())
	w := tls.NewWriter()
	w.WriteVLBytes(entry.Bytes())
	w.WriteRaw(trailing)
	return w.Bytes()
}

// TestExternalSendersParserRejectsTrailingBytesAndEmptyKeys checks that parseExternalSenders accepts exactly the
// vector of RFC 9420 §12.1.8.1: bytes after it or a sender with an empty signature_key make the payload invalid.
func TestExternalSendersParserRejectsTrailingBytesAndEmptyKeys(t *testing.T) {
	key := newTestUser(t, "external sender").sigPub.AsSlice()

	if _, err := parseExternalSenders(newExternalSendersPayload(key, nil)); err != nil {
		t.Fatalf("well-formed external_senders: %v", err)
	}
	if _, err := parseExternalSenders(newExternalSendersPayload(key, []byte{0xde, 0xad})); err == nil {
		t.Error("external_senders with trailing bytes was accepted")
	}
	if _, err := parseExternalSenders(newExternalSendersPayload(nil, nil)); err == nil {
		t.Error("external sender with an empty signature_key was accepted")
	}
}

// TestGroupContextExtensionPayloadsMustParse checks that the payload of the GroupContext extensions this
// library knows is validated when a group is created, when a GroupContextExtensions proposal is received or
// filtered for a commit, and when a Welcome is joined. The ApplicationID control checks that another extension
// type is still accepted in each of them.
func TestGroupContextExtensionPayloadsMustParse(t *testing.T) {
	tests := []struct {
		name string
		exts []Extension
		bad  bool
	}{
		{"external_senders that does not parse", []Extension{{Type: mlsext.ExtensionTypeExternalSenders, Data: []byte{0xff, 0xff, 0xff}}}, true},
		{"required_capabilities that does not parse", []Extension{{Type: mlsext.ExtensionTypeRequiredCapabilities, Data: []byte{0xff}}}, true},
		{"application ID extension", []Extension{{Type: mlsext.ExtensionTypeApplicationID, Data: mlsext.NewApplicationIDExtension([]byte("app")).Marshal()}}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name+"/group creation", func(t *testing.T) {
			alice := newTestUser(t, "alice")
			gid, err := NewGroupIDRandom()
			if err != nil {
				t.Fatal(err)
			}
			_, err = NewGroup(gid, ciphersuite.MLS128DHKEMP256, alice.kp, alice.priv, WithExtensions(tt.exts))
			if tt.bad && err == nil {
				t.Error("NewGroup accepted the payload")
			}
			if !tt.bad && err != nil {
				t.Errorf("NewGroup: %v", err)
			}
		})

		t.Run(tt.name+"/GroupContextExtensions proposal", func(t *testing.T) {
			alice := newTestUser(t, "alice")
			groups := newGroupWithMembers(t, alice, newTestUser(t, "bob"))
			aliceGroup, bobGroup := groups[0], groups[1]

			_, err := newGroupProposalFilter(bobGroup).FilterAndValidateProposals(
				[]FilteredProposal{{Proposal: NewGroupContextExtensionsProposal(tt.exts), Sender: 0}}, nil)
			if tt.bad && !errors.Is(err, ErrInvalidProposal) {
				t.Errorf("receiver: err=%v, want ErrInvalidProposal", err)
			}
			if !tt.bad && err != nil {
				t.Errorf("receiver: %v", err)
			}

			aliceGroup.proposals.AddProposal(NewGroupContextExtensionsProposal(tt.exts), aliceGroup.ownLeafIndex)
			_, err = aliceGroup.FilterProposalsForCommit(nil)
			if tt.bad && !errors.Is(err, ErrInvalidProposal) {
				t.Errorf("committer: err=%v, want ErrInvalidProposal", err)
			}
			if !tt.bad && err != nil {
				t.Errorf("committer: %v", err)
			}
		})

		t.Run(tt.name+"/Welcome", func(t *testing.T) {
			alice, bob := newTestUser(t, "alice"), newTestUser(t, "bob")
			gid, err := NewGroupIDRandom()
			if err != nil {
				t.Fatal(err)
			}
			g, err := NewGroup(gid, ciphersuite.MLS128DHKEMP256, alice.kp, alice.priv)
			if err != nil {
				t.Fatalf("NewGroup: %v", err)
			}
			// Set the extensions after creation, as a committer that skipped the check would have them.
			g.groupContext.Extensions = tt.exts
			if _, err := g.AddMember(bob.kp); err != nil {
				t.Fatalf("AddMember: %v", err)
			}
			sc, err := g.Commit(alice.sigPriv, alice.sigPub, nil)
			if err != nil {
				t.Fatalf("Commit: %v", err)
			}
			if err := g.MergeCommit(sc); err != nil {
				t.Fatalf("MergeCommit: %v", err)
			}
			w, err := g.CreateWelcomeWithOpts([]*keypackages.KeyPackage{bob.kp}, alice.sigPriv,
				WithJoinerSecret(sc.JoinerSecret()), WithStagedCommit(sc))
			if err != nil {
				t.Fatalf("CreateWelcome: %v", err)
			}
			_, err = JoinFromWelcome(w, bob.kp, bob.priv, nil)
			if tt.bad && !errors.Is(err, ErrGroupInfoUnmarshal) {
				t.Errorf("JoinFromWelcome: err=%v, want ErrGroupInfoUnmarshal", err)
			}
			if !tt.bad && err != nil {
				t.Errorf("JoinFromWelcome: %v", err)
			}
		})
	}
}

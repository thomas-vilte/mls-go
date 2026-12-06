package framing

import (
	"errors"
	"testing"

	"github.com/thomas-vilte/mls-go/ciphersuite"
)

// TestVerifyMembershipTagRefusesMissingMembershipKey checks that the membership_tag of a member sender is never
// verified against a nil or empty membership_key (RFC 9420 §6.2). An HMAC with an empty key needs no secret, so
// anyone could compute a tag that verification used to accept. The real key still verifies its own tag, and a
// sender that is not a member needs no key.
func TestVerifyMembershipTagRefusesMissingMembershipKey(t *testing.T) {
	cs := ciphersuite.MLS128DHKEMP256
	signer, err := ciphersuite.GenerateSignaturePrivateKeyForCS(cs)
	if err != nil {
		t.Fatalf("GenerateSignaturePrivateKeyForCS: %v", err)
	}
	key, err := ciphersuite.NewSecretRandomCS(cs)
	if err != nil {
		t.Fatalf("NewSecretRandomCS: %v", err)
	}
	content := FramedContent{
		GroupID: []byte("group"),
		Sender:  Sender{Type: SenderTypeMember},
		Body:    ProposalBody{Data: []byte("proposal fixture")},
	}
	context := []byte("group context")
	pm, err := NewPublicMessage(content, signer, context, key, cs)
	if err != nil {
		t.Fatalf("NewPublicMessage: %v", err)
	}
	if err := pm.VerifyMembershipTagWithContext(cs, key, context); err != nil {
		t.Fatalf("VerifyMembershipTagWithContext with the original key: %v", err)
	}

	for _, tc := range []struct {
		name string
		key  *ciphersuite.Secret
	}{
		{"nil", nil},
		{"empty", ciphersuite.NewSecret(nil)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := pm.VerifyMembershipTagWithContext(cs, tc.key, context)
			if errors.Unwrap(err) != ErrInvalidMembershipTag {
				t.Fatalf("got %v, want a missing-key error wrapping ErrInvalidMembershipTag", err)
			}
		})
	}

	t.Run("external sender", func(t *testing.T) {
		content.Sender = Sender{Type: SenderTypeExternal}
		external, err := NewPublicMessage(content, signer, nil, nil, cs)
		if err != nil {
			t.Fatalf("NewPublicMessage: %v", err)
		}
		if err := external.VerifyMembershipTagWithContext(cs, nil, nil); err != nil {
			t.Fatalf("VerifyMembershipTagWithContext for a non-member sender: %v", err)
		}
	})
}

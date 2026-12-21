package mls

import (
	"context"
	"errors"
	"testing"

	"github.com/thomas-vilte/mls-go/ciphersuite"
	"github.com/thomas-vilte/mls-go/credentials"
	"github.com/thomas-vilte/mls-go/group"
)

// successorValidator accepts every credential and refuses every successor, recording the pairs it sees.
type successorValidator struct {
	pairs *[][2]string
}

func (successorValidator) ValidateCredential(context.Context, *credentials.Credential) error {
	return nil
}

func (v successorValidator) ValidateCredentialUpdate(_ context.Context, oldCred, newCred *credentials.Credential) error {
	*v.pairs = append(*v.pairs, [2]string{string(oldCred.Identity), string(newCred.Identity)})
	return errors.New("successor refused")
}

// TestClientForwardsCredentialUpdateCheck checks that the validator the Client gives its groups decides
// successors with the application's validator when it implements group.CredentialUpdateValidator, and
// leaves the group's default rule in place when it does not (issue #229).
func TestClientForwardsCredentialUpdateCheck(t *testing.T) {
	var pairs [][2]string
	c, err := NewClient([]byte("alice"), ciphersuite.MLS128DHKEMP256, WithCredentialValidator(successorValidator{pairs: &pairs}))
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	t.Cleanup(func() { _ = c.Close() })
	uv, ok := c.groupCredentialValidator().(group.CredentialUpdateValidator)
	if !ok {
		t.Fatal("the group validator does not forward the successor check")
	}
	err = uv.ValidateCredentialUpdate(t.Context(), credentials.NewBasicCredential([]byte("bob")), credentials.NewBasicCredential([]byte("bob2")))
	if err == nil || len(pairs) != 1 || pairs[0] != [2]string{"bob", "bob2"} {
		t.Fatalf("forwarded successor check: err = %v, pairs = %v", err, pairs)
	}

	plain, err := NewClient([]byte("carol"), ciphersuite.MLS128DHKEMP256, WithCredentialValidator(rejectingValidator{rejectIdentity: "mallory"}))
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	t.Cleanup(func() { _ = plain.Close() })
	if _, ok := plain.groupCredentialValidator().(group.CredentialUpdateValidator); ok {
		t.Fatal("a validator without ValidateCredentialUpdate got a successor check, which would replace the group's default rule")
	}
}

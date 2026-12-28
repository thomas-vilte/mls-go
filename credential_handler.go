package mls

import (
	"context"
	"errors"

	"github.com/thomas-vilte/mls-go/credentials"
)

// CredentialHandler handles custom credential types for applications that need
// non-standard credential validation (e.g., custom authz, external PKI, LDAP).
//
// raw is Credential.OpaqueData, the body of the credential as it was received, without its length prefix. The
// handler does not get the signature key that comes with the credential.
type CredentialHandler interface {
	Type() credentials.CredentialType
	// Validate returns an error if the credential must be refused.
	Validate(ctx context.Context, raw []byte) error
	// Identity returns the identity the Client reports for the credential. It can be called often and from
	// several goroutines.
	Identity(raw []byte) ([]byte, error)
}

// isCustomCredentialType reports whether t is a type that only a CredentialHandler can interpret.
func isCustomCredentialType(t credentials.CredentialType) bool {
	return t != credentials.BasicCredential && t != credentials.X509Credential
}

// CredentialHandlerRegistry manages custom credential handlers.
type CredentialHandlerRegistry struct {
	handlers map[credentials.CredentialType]CredentialHandler
}

// NewCredentialHandlerRegistry creates a new credential handler registry.
func NewCredentialHandlerRegistry() *CredentialHandlerRegistry {
	return &CredentialHandlerRegistry{
		handlers: make(map[credentials.CredentialType]CredentialHandler),
	}
}

// Register adds a credential handler for a specific credential type.
func (r *CredentialHandlerRegistry) Register(t credentials.CredentialType, h CredentialHandler) {
	if r == nil || h == nil {
		return
	}
	r.handlers[t] = h
}

// Get returns the handler for a specific credential type.
func (r *CredentialHandlerRegistry) Get(t credentials.CredentialType) CredentialHandler {
	if r == nil {
		return nil
	}
	return r.handlers[t]
}

// Validate validates a credential using the appropriate handler.
func (r *CredentialHandlerRegistry) Validate(ctx context.Context, cred *credentials.Credential) error {
	if r == nil || cred == nil {
		return nil
	}
	if !isCustomCredentialType(cred.Type()) {
		return cred.Validate()
	}
	h := r.Get(cred.Type())
	if h == nil {
		return ErrUnknownCredentialType
	}
	return h.Validate(ctx, cloneBytes(cred.OpaqueData))
}

// ErrUnknownCredentialType is returned when a credential type has no registered handler.
var ErrUnknownCredentialType = errors.New("mls: unknown credential type with no handler registered")

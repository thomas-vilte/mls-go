package group

import "github.com/thomas-vilte/mls-go/credentials"

// ExternalResyncPolicy decides whether an external commit may replace the member it resyncs.
// The library first checks that the credentials identify the same participant (RFC 9420 §12.4.3.2).
// The policy receives the existing member's credential followed by the joining member's credential
// and refuses the resync by returning an error.
//
// Applications that use BasicCredential can require a separate authorization check or deny external
// resync through this policy. A BasicCredential carries an application-level identity.
type ExternalResyncPolicy func(removed, joiner *credentials.Credential) error

// SetExternalResyncPolicy sets the ExternalResyncPolicy of g. Apply it when configuring a restored group
// or a group returned by JoinFromWelcome or ExternalCommit. Passing nil restores the default policy.
func (g *Group) SetExternalResyncPolicy(p ExternalResyncPolicy) {
	g.externalResyncPolicy = p
}

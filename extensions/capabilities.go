// Package extensions - Required Capabilities Extension (RFC 9420 §11.1)
package extensions

import (
	"errors"
	"fmt"
	"slices"

	"github.com/thomas-vilte/mls-go/credentials"
	"github.com/thomas-vilte/mls-go/internal/tls"
)

// RequiredCapabilitiesExtension specifies capabilities required for group members.
//
// This extension is used in GroupContext to ensure all members support the required
// features before joining the group.
//
// # Structure (RFC 9420 §11.1)
//
//	struct {
//	    ExtensionType extension_types<V>;
//	    ProposalType proposal_types<V>;
//	    CredentialType credential_types<V>;
//	} RequiredCapabilities;
//
// The protocol version and the cipher suite of the group need no entry: RFC 9420 §11.1 requires every
// member to support them anyway.
//
// # Location
//
// - **KeyPackage**: No
// - **GroupInfo**: No
// - **GroupContext**: Yes
//
// # Purpose
//
// RequiredCapabilities ensures all group members support:
//   - Mandatory extensions
//   - Supported proposal types
//   - Accepted credential types
//
// # Example
//
// // Create extension
// req := NewRequiredCapabilities()
// req.AddExtension(ExtensionTypeExternalSenders)
//
// // Validate
//
//	if err := req.Validate(); err != nil {
//	    return err
//	}
//
// // Serialize
// data := req.Marshal()
//
// // Deserialize
// req2, err := UnmarshalRequiredCapabilities(data)
type RequiredCapabilitiesExtension struct {
	Extensions  []ExtensionType              // extension_types: extensions that must be supported
	Proposals   []uint16                     // proposal_types: proposal types that must be supported
	Credentials []credentials.CredentialType // credential_types: credential types that must be supported
}

// NewRequiredCapabilities creates a new RequiredCapabilities extension.
func NewRequiredCapabilities() *RequiredCapabilitiesExtension {
	return &RequiredCapabilitiesExtension{
		Extensions:  make([]ExtensionType, 0),
		Proposals:   make([]uint16, 0),
		Credentials: make([]credentials.CredentialType, 0),
	}
}

// AddExtension adds a required extension type.
func (r *RequiredCapabilitiesExtension) AddExtension(ext ExtensionType) {
	r.Extensions = append(r.Extensions, ext)
}

// AddProposal adds a required proposal type.
func (r *RequiredCapabilitiesExtension) AddProposal(proposal uint16) {
	r.Proposals = append(r.Proposals, proposal)
}

// AddCredential adds a required credential type.
func (r *RequiredCapabilitiesExtension) AddCredential(cred credentials.CredentialType) {
	r.Credentials = append(r.Credentials, cred)
}

// Marshal serializes the RequiredCapabilities extension to TLS format.
//
// # Encoding (RFC 9420 §11.1)
//
// ```text
// ┌─────────────────────────────────────────────────────────────┐
// │         RequiredCapabilities Encoding                       │
// ├─────────────────────────────────────────────────────────────┤
// │  extension_types<V>      : opaque<V>  (uint16 entries)      │
// │  proposal_types<V>       : opaque<V>  (uint16 entries)      │
// │  credential_types<V>     : opaque<V>  (uint16 entries)      │
// └─────────────────────────────────────────────────────────────┘
// ```
//
// The protocol version and the cipher suite have no vector in this encoding (RFC 9420 §11.1).
func (r *RequiredCapabilitiesExtension) Marshal() []byte {
	buf := tls.NewWriter()

	tls.WriteUint16Vector(buf, r.Extensions)  // extension_types<V>
	tls.WriteUint16Vector(buf, r.Proposals)   // proposal_types<V>
	tls.WriteUint16Vector(buf, r.Credentials) // credential_types<V>

	return buf.Bytes()
}

// UnmarshalRequiredCapabilities parses a RequiredCapabilities extension from TLS format (RFC 9420 §11.1).
//
// # Decoding
//
// Reads the three vectors extension_types, proposal_types and credential_types. The data must hold
// exactly these vectors: a truncated vector or bytes after the last one are errors. The protocol
// version and the cipher suite are not decoded: the protocol requires them of every member anyway.
//
// # Example
//
// data := []byte{...}  // serialized data
// req, err := UnmarshalRequiredCapabilities(data)
//
//	if err != nil {
//	    return err
//	}
//
// // req.Extensions contains the required extension types
func UnmarshalRequiredCapabilities(data []byte) (*RequiredCapabilitiesExtension, error) {
	buf := tls.NewReader(data)
	extensions, err := tls.ReadUint16Vector[ExtensionType](buf, "extensions", "extension_type")
	if err != nil {
		return nil, err
	}
	proposals, err := tls.ReadUint16Vector[uint16](buf, "proposal_types", "proposal_type")
	if err != nil {
		return nil, err
	}
	creds, err := tls.ReadUint16Vector[credentials.CredentialType](buf, "credential_types", "credential_type")
	if err != nil {
		return nil, err
	}

	// Bytes after credential_types<V> are not part of RequiredCapabilities (RFC 9420 §2.1).
	if buf.Remaining() != 0 {
		return nil, fmt.Errorf("trailing bytes after RequiredCapabilities: %d", buf.Remaining())
	}

	return &RequiredCapabilitiesExtension{
		Extensions:  extensions,
		Proposals:   proposals,
		Credentials: creds,
	}, nil
}

// Validate validates the vectors that Marshal encodes.
//
// # Validation Rules:
//
//   - Every vector may be empty: RFC 9420 §11.1 requires no vector to be present.
//   - The value 0x0000 is reserved for extension types (§17.3), proposal types (§17.4) and
//     credential types (§17.5), so it is invalid in those vectors.
func (r *RequiredCapabilitiesExtension) Validate() error {
	if slices.Contains(r.Extensions, 0) {
		return errors.New("invalid extension type 0 (reserved, RFC 9420 §17.3)")
	}
	if slices.Contains(r.Proposals, 0) {
		return errors.New("invalid proposal type 0 (reserved, RFC 9420 §17.4)")
	}
	if slices.Contains(r.Credentials, 0) {
		return errors.New("invalid credential type 0 (reserved, RFC 9420 §17.5)")
	}
	return nil
}

// HasExtension checks if an extension type is required.
func (r *RequiredCapabilitiesExtension) HasExtension(ext ExtensionType) bool {
	return slices.Contains(r.Extensions, ext)
}

// Equal compares two RequiredCapabilities extensions for equality.
func (r *RequiredCapabilitiesExtension) Equal(other *RequiredCapabilitiesExtension) bool {
	if r == nil || other == nil {
		return r == other
	}

	return slices.Equal(r.Extensions, other.Extensions) &&
		slices.Equal(r.Proposals, other.Proposals) &&
		slices.Equal(r.Credentials, other.Credentials)
}

// IsEmpty returns true if the extension has no required capabilities.
func (r *RequiredCapabilitiesExtension) IsEmpty() bool {
	return len(r.Extensions) == 0 &&
		len(r.Proposals) == 0 &&
		len(r.Credentials) == 0
}

// SupportsAll checks if this extension supports all capabilities from another.
// Returns true if all capabilities in other are present in this.
func (r *RequiredCapabilitiesExtension) SupportsAll(other *RequiredCapabilitiesExtension) bool {
	if other == nil {
		return true
	}

	// Check extensions
	for _, ext := range other.Extensions {
		if !r.HasExtension(ext) {
			return false
		}
	}

	// Check proposals
	for _, p := range other.Proposals {
		found := slices.Contains(r.Proposals, p)
		if !found {
			return false
		}
	}

	// Check credentials
	for _, c := range other.Credentials {
		found := slices.Contains(r.Credentials, c)
		if !found {
			return false
		}
	}

	return true
}

// HasCredential checks if a credential type is required.
func (r *RequiredCapabilitiesExtension) HasCredential(cred credentials.CredentialType) bool {
	return slices.Contains(r.Credentials, cred)
}

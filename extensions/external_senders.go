// Package extensions - External Senders Extension (RFC 9420 §12.1.8.1)
package extensions

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"errors"
	"fmt"

	"github.com/thomas-vilte/mls-go/credentials"
	"github.com/thomas-vilte/mls-go/internal/tls"
)

// ExternalSender represents an external sender allowed to send proposals.
//
// External senders are entities that can send proposals to a group without
// being full members. A common use case is a delivery service that manages
// group membership on behalf of its users.
//
// # Structure (RFC 9420 §12.1.8.1)
//
// ```text
//
//	struct {
//	    SignaturePublicKey signature_key;
//	    Credential credential;
//	} ExternalSender;
//
// ```
//
// # SignatureKey and PublicKey
//
// SignatureKey is the wire encoding of signature_key and is the source of
// truth. It holds whatever the signature scheme requires: the SEC 1
// uncompressed point for ECDSA (§5.1.2), the raw 32-byte key for Ed25519
// (RFC 8410 §3), and whatever a future scheme defines.
//
// PublicKey is kept for callers that construct or inspect the concrete ECDSA
// key. When set it must agree with SignatureKey; ExternalSender.Validate
// enforces that, and AddSender fills SignatureKey from PublicKey if that is
// the only field the caller set. Ed25519 and other non-ECDSA senders leave
// PublicKey nil.
//
// # Location
//
// - **KeyPackage**: No
// - **GroupInfo**: No
// - **GroupContext**: Yes
//
// # Purpose
//
// External senders allow non-members to send proposals to a group.
// This is useful for:
//   - Delivery services managing group membership
//   - Bots or automated systems
//   - Gateway services
type ExternalSender struct {
	Credential   *credentials.Credential
	SignatureKey []byte           // RFC 9420 §12.1.8.1 source of truth
	PublicKey    *ecdsa.PublicKey // compat; SignatureKey is authoritative
}

// NewExternalSender constructs an ExternalSender from a credential and a
// public key. Supported key types are *ecdsa.PublicKey and ed25519.PublicKey.
//
// For an *ecdsa.PublicKey, SignatureKey is the SEC 1 uncompressed encoding
// (0x04 || X || Y) that RFC 9420 §5.1.2 requires of a SignaturePublicKey.
// For an ed25519.PublicKey, SignatureKey is the 32-byte key itself
// (RFC 8410 §3).
//
// ECDSA keys also populate PublicKey. Ed25519 keys leave it nil; an Ed25519
// signature key has no *ecdsa.PublicKey form.
func NewExternalSender(cred *credentials.Credential, pub crypto.PublicKey) (ExternalSender, error) {
	if cred == nil {
		return ExternalSender{}, errors.New("credential is nil")
	}
	sender := ExternalSender{Credential: cred}
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		ecdhKey, err := k.ECDH()
		if err != nil {
			return ExternalSender{}, fmt.Errorf("converting ECDSA key: %w", err)
		}
		sender.SignatureKey = ecdhKey.Bytes()
		sender.PublicKey = k
	case ed25519.PublicKey:
		if len(k) != ed25519.PublicKeySize {
			return ExternalSender{}, fmt.Errorf("ed25519 public key has wrong length: %d", len(k))
		}
		sender.SignatureKey = append([]byte(nil), k...)
	default:
		return ExternalSender{}, fmt.Errorf("unsupported public key type %T", pub)
	}
	return sender, nil
}

// ExternalSendersExtension contains a list of external senders.
//
// # Structure (RFC 9420 §12.1.8.1)
//
// ```text
//
//	struct {
//	    ExternalSender senders<V>;
//	} ExternalSendersExtension;
//
// ```
//
// # Example
//
// // Create extension
// ext := NewExternalSendersExtension()
//
// // Add sender
//
//	sender, err := NewExternalSender(cred, pubKey)
//	if err != nil {
//	    return err
//	}
//
//	if err := ext.AddSender(sender); err != nil {
//	    return err
//	}
//
// // Validate
//
//	if err := ext.Validate(); err != nil {
//	    return err
//	}
//
// // Serialize
// data := ext.Marshal()
type ExternalSendersExtension struct {
	Senders []ExternalSender
}

// NewExternalSendersExtension creates a new ExternalSendersExtension.
func NewExternalSendersExtension() *ExternalSendersExtension {
	return &ExternalSendersExtension{
		Senders: make([]ExternalSender, 0),
	}
}

// AddSender adds an external sender to the extension.
//
// If the sender has PublicKey set and SignatureKey empty, AddSender fills
// SignatureKey from the ECDSA key. If both are set, Validate checks that they
// agree. A sender with an empty SignatureKey is rejected.
func (e *ExternalSendersExtension) AddSender(sender ExternalSender) error {
	if len(sender.SignatureKey) == 0 && sender.PublicKey != nil {
		ecdhKey, err := sender.PublicKey.ECDH()
		if err != nil {
			return fmt.Errorf("deriving signature key from public key: %w", err)
		}
		sender.SignatureKey = ecdhKey.Bytes()
	}

	if err := sender.Validate(); err != nil {
		return fmt.Errorf("invalid sender: %w", err)
	}

	e.Senders = append(e.Senders, sender)
	return nil
}

// FindSender finds an external sender by credential.
func (e *ExternalSendersExtension) FindSender(cred *credentials.Credential) (*ExternalSender, bool) {
	for i := range e.Senders {
		if e.Senders[i].Credential != nil && cred != nil {
			if bytes.Equal(e.Senders[i].Credential.Marshal(), cred.Marshal()) {
				return &e.Senders[i], true
			}
		}
	}
	return nil, false
}

// FindSenderByPublicKey finds an external sender by public key.
//
// It queries ECDSA senders only. An Ed25519 sender has SignatureKey set and
// PublicKey nil, so it cannot be reached through this function; a raw-key
// lookup is a follow-up.
func (e *ExternalSendersExtension) FindSenderByPublicKey(pubKey *ecdsa.PublicKey) (*ExternalSender, bool) {
	if pubKey == nil {
		return nil, false
	}

	// Convert input key to ECDH for comparison
	ecdhKey2, err2 := pubKey.ECDH()
	if err2 != nil {
		return nil, false
	}

	for i := range e.Senders {
		if len(e.Senders[i].SignatureKey) > 0 {
			// Compare using raw bytes
			if bytes.Equal(e.Senders[i].SignatureKey, ecdhKey2.Bytes()) {
				return &e.Senders[i], true
			}
		}
	}
	return nil, false
}

// Marshal serializes the ExternalSendersExtension to TLS format.
//
// # Encoding
//
// ```text
// ┌─────────────────────────────────────────────────────────────┐
// │      ExternalSendersExtension Encoding                      │
// ├─────────────────────────────────────────────────────────────┤
// │  senders<V>                                                 │
// │    ├─ signature_key<V>  : opaque (scheme-specific)          │
// │    └─ credential<V>     : opaque (Credential encoding)      │
// └─────────────────────────────────────────────────────────────┘
// ```
//
// Validate must run before Marshal. An ExternalSender with an empty
// SignatureKey would encode as a zero-length signature_key, which
// RFC 9420 §12.1.8.1 does not allow, and Marshal has no error channel to
// report it. AddSender and ToExtension are the entry points that enforce
// this.
func (e *ExternalSendersExtension) Marshal() []byte {
	buf := tls.NewWriter()

	// senders<V>
	sendersBuf := tls.NewWriter()
	for _, sender := range e.Senders {
		sendersBuf.WriteVLBytes(sender.SignatureKey)

		// RFC 9420 §12.1.8.1 encodes Credential inline inside ExternalSender,
		// without an extra vector-length wrapper.
		if sender.Credential != nil {
			sendersBuf.WriteRaw(sender.Credential.Marshal())
		} else {
			sendersBuf.WriteRaw(nilCredentialBytes())
		}
	}
	buf.WriteVLBytes(sendersBuf.Bytes())

	return buf.Bytes()
}

// UnmarshalExternalSendersExtension parses an ExternalSendersExtension from TLS format.
//
// # Decoding
//
// Reads a vector of ExternalSender structures.
//
// # Example
//
// data := []byte{...}  // serialized data
// ext, err := UnmarshalExternalSendersExtension(data)
//
//	if err != nil {
//	    return err
//	}
//
// // ext.Senders contains parsed senders
func UnmarshalExternalSendersExtension(data []byte) (*ExternalSendersExtension, error) {
	ext := NewExternalSendersExtension()

	if len(data) == 0 {
		return ext, nil
	}

	buf := tls.NewReader(data)

	// RFC 9420 §12.1.8.1: ExternalSender senders<V>
	// Marshal() wraps all senders in an outer VL; strip it first.
	sendersData, err := buf.ReadVLBytes()
	if err != nil {
		return nil, fmt.Errorf("reading senders vector: %w", err)
	}

	inner := tls.NewReader(sendersData)
	for inner.Remaining() > 0 {
		// SignaturePublicKey<V>
		pubKeyBytes, err := inner.ReadVLBytes()
		if err != nil {
			return nil, fmt.Errorf("reading signature_key: %w", err)
		}

		var pubKey *ecdsa.PublicKey
		if len(pubKeyBytes) == 65 && pubKeyBytes[0] == 0x04 {
			// A 65-byte value starting with 0x04 must be an on-curve P-256
			// point. Before this branch existed every non-empty key went
			// through the P-256 parser, so an off-curve 65-byte value was
			// rejected; that check stays, and any other length is accepted
			// as a raw SignatureKey (Ed25519, P-521, a future algorithm).
			pubKey, err = unmarshalECDSAPublicKey(pubKeyBytes)
			if err != nil {
				return nil, fmt.Errorf("parsing signature_key: %w", err)
			}
		}

		cred, err := credentials.UnmarshalCredentialFromReader(inner)
		if err != nil {
			return nil, fmt.Errorf("parsing credential: %w", err)
		}

		sender := ExternalSender{
			Credential:   cred,
			SignatureKey: pubKeyBytes,
			PublicKey:    pubKey,
		}

		if err := ext.AddSender(sender); err != nil {
			return nil, fmt.Errorf("adding sender: %w", err)
		}
	}

	return ext, nil
}

// ParseSingleExternalSender parses an ExternalSendersExtension payload and
// returns the first sender entry.
//
// Discord voice gateway opcode 25 sends a single ExternalSender entry directly
// as VL(signature_key) || Credential_inline, without the outer senders<V> wrapper
// that UnmarshalExternalSendersExtension expects.
func ParseSingleExternalSender(data []byte) (*ExternalSender, error) {
	if len(data) == 0 {
		return nil, errors.New("no external sender found")
	}

	r := tls.NewReader(data)

	pubKeyBytes, err := r.ReadVLBytes()
	if err != nil {
		return nil, fmt.Errorf("reading signature_key: %w", err)
	}

	var pubKey *ecdsa.PublicKey
	if len(pubKeyBytes) == 65 && pubKeyBytes[0] == 0x04 {
		// Same rule as UnmarshalExternalSendersExtension: a 65-byte value
		// starting with 0x04 must parse as an on-curve P-256 point. Any
		// other non-empty value is kept as a raw SignatureKey with PublicKey
		// nil, which is what lets an Ed25519 external sender through this
		// path for the first time.
		pubKey, err = unmarshalECDSAPublicKey(pubKeyBytes)
		if err != nil {
			return nil, fmt.Errorf("unmarshal external senders extension: parsing signature_key: %w", err)
		}
	}

	cred, err := credentials.UnmarshalCredentialFromReader(r)
	if err != nil {
		return nil, fmt.Errorf("unmarshal external senders extension: parsing credential: %w", err)
	}

	if r.Remaining() != 0 {
		return nil, fmt.Errorf("unmarshal external senders extension: trailing bytes: %d", r.Remaining())
	}

	sender := ExternalSender{
		Credential:   cred,
		SignatureKey: pubKeyBytes,
		PublicKey:    pubKey,
	}
	if err := sender.Validate(); err != nil {
		return nil, fmt.Errorf("unmarshal external senders extension: invalid sender: %w", err)
	}
	return &sender, nil
}

// Validate validates the ExternalSendersExtension.
func (e *ExternalSendersExtension) Validate() error {
	for i, sender := range e.Senders {
		if err := sender.Validate(); err != nil {
			return fmt.Errorf("sender %d invalid: %w", i, err)
		}
	}

	return nil
}

// Validate validates an ExternalSender.
//
// # Validation Rules
//
// - Credential must not be nil and must be valid
// - SignatureKey must not be empty
// - If PublicKey is set, it must encode the same key as SignatureKey
func (s *ExternalSender) Validate() error {
	if s.Credential == nil {
		return errors.New("credential is nil")
	}

	if len(s.SignatureKey) == 0 {
		return errors.New("signature_key is empty")
	}

	if s.PublicKey != nil {
		ecdhKey, err := s.PublicKey.ECDH()
		if err != nil {
			return fmt.Errorf("public key is not usable for ECDH: %w", err)
		}
		if !bytes.Equal(ecdhKey.Bytes(), s.SignatureKey) {
			return errors.New("public key and signature key disagree")
		}
	}

	if err := s.Credential.Validate(); err != nil {
		return fmt.Errorf("invalid credential: %w", err)
	}

	return nil
}

// Len returns the number of external senders.
func (e *ExternalSendersExtension) Len() int {
	return len(e.Senders)
}

// Equal compares two ExternalSendersExtensions for equality.
func (e *ExternalSendersExtension) Equal(other *ExternalSendersExtension) bool {
	if e == nil || other == nil {
		return e == other
	}

	if len(e.Senders) != len(other.Senders) {
		return false
	}

	for i := range e.Senders {
		if !e.Senders[i].Equal(&other.Senders[i]) {
			return false
		}
	}

	return true
}

// Equal compares two ExternalSenders for equality.
//
// SignatureKey is a public key, so bytes.Equal is sufficient. SECURITY.md's
// constant-time rule applies to secret material only; the KeyPackagePrivateKeys
// helpers in keypackages use ciphersuite.EqualCT for that reason, but the
// comparison here is over a value the whole group already knows.
func (s *ExternalSender) Equal(other *ExternalSender) bool {
	if s == nil || other == nil {
		return s == other
	}

	if !credentialsEqual(s.Credential, other.Credential) {
		return false
	}

	return bytes.Equal(s.SignatureKey, other.SignatureKey)
}

// ExtensionType returns the type code for this extension.
func (e *ExternalSendersExtension) ExtensionType() ExtensionType {
	return ExtensionTypeExternalSenders
}

// ToExtension converts this to a generic Extension.
//
// ToExtension calls Validate first, so an ExternalSender with an empty
// SignatureKey fails here rather than producing an extension whose
// signature_key is zero-length.
func (e *ExternalSendersExtension) ToExtension() (*Extension, error) {
	if err := e.Validate(); err != nil {
		return nil, fmt.Errorf("external senders extension: %w", err)
	}
	data := e.Marshal()
	return &Extension{
		Type: ExtensionTypeExternalSenders,
		Data: data,
	}, nil
}

// Helper functions

func unmarshalECDSAPublicKey(data []byte) (*ecdsa.PublicKey, error) {
	// ECDSA P-256 uncompressed point: 0x04 || 32-byte X || 32-byte Y = 65 bytes
	// (SEC 1 §2.3.3, RFC 9420 §5.1.2). Format and on-curve validation are
	// handled by ParseUncompressedPublicKey (RFC 9420 §5.1.1).
	pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), data)
	if err != nil {
		return nil, fmt.Errorf("invalid ECDSA P-256 public key: %w", err)
	}
	return pub, nil
}

func credentialsEqual(a, b *credentials.Credential) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	return bytes.Equal(a.Marshal(), b.Marshal())
}

func nilCredentialBytes() []byte {
	w := tls.NewWriter()
	w.WriteUint16(0)
	w.WriteVLBytes(nil)
	return w.Bytes()
}

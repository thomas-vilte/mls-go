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
// key. A sender can be built with SignatureKey set, or with only PublicKey
// set; when only PublicKey is set, the signature key is derived from it on
// read. When both are set they must agree, and Validate rejects a sender
// where they disagree. Ed25519 and other non-ECDSA senders leave PublicKey
// nil.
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
	PublicKey    *ecdsa.PublicKey // compat; derived from it when SignatureKey is empty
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
		if k == nil {
			return ExternalSender{}, errors.New("public key is nil")
		}
		key, err := k.Bytes()
		if err != nil {
			return ExternalSender{}, fmt.Errorf("converting ECDSA key: %w", err)
		}
		sender.SignatureKey = key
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
// SignatureKey from the public key and stores a copy, so the caller cannot
// change it later. If both are set, Validate checks that they agree. A
// sender with neither field set is rejected.
func (e *ExternalSendersExtension) AddSender(sender ExternalSender) error {
	if len(sender.SignatureKey) == 0 && sender.PublicKey != nil {
		key, err := sender.PublicKey.Bytes()
		if err != nil {
			return fmt.Errorf("deriving signature key from public key: %w", err)
		}
		sender.SignatureKey = key
	}
	if err := sender.Validate(); err != nil {
		return fmt.Errorf("invalid sender: %w", err)
	}
	sender.SignatureKey = append([]byte(nil), sender.SignatureKey...)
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

	key, err := pubKey.Bytes()
	if err != nil {
		return nil, false
	}

	for i := range e.Senders {
		senderKey, err := e.Senders[i].signatureKey()
		if err != nil {
			continue
		}
		if bytes.Equal(senderKey, key) {
			return &e.Senders[i], true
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
// The signature key is taken from SignatureKey when set, and derived from
// PublicKey otherwise. A sender with neither field set encodes as a
// zero-length signature_key, which RFC 9420 §12.1.8.1 does not allow;
// Validate rejects that sender, and ToExtension calls Validate before
// Marshal.
func (e *ExternalSendersExtension) Marshal() []byte {
	buf := tls.NewWriter()

	// senders<V>
	sendersBuf := tls.NewWriter()
	for _, sender := range e.Senders {
		key, _ := sender.signatureKey()
		sendersBuf.WriteVLBytes(key)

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
// - At least one of SignatureKey and PublicKey must be set
// - If both are set, they must encode the same key
func (s *ExternalSender) Validate() error {
	if s.Credential == nil {
		return errors.New("credential is nil")
	}
	if _, err := s.signatureKey(); err != nil {
		return err
	}
	if err := s.Credential.Validate(); err != nil {
		return fmt.Errorf("invalid credential: %w", err)
	}

	return nil
}

// signatureKey returns the wire encoding of the sender's signature key.
//
// SignatureKey is used when set. When only PublicKey is set, the key is
// derived from it without modifying the sender. If both are set they must
// agree. An invalid public key or a disagreement is reported as an error.
func (s *ExternalSender) signatureKey() ([]byte, error) {
	if len(s.SignatureKey) == 0 {
		if s.PublicKey == nil {
			return nil, errors.New("signature_key is empty")
		}
		key, err := s.PublicKey.Bytes()
		if err != nil {
			return nil, fmt.Errorf("invalid public key: %w", err)
		}
		return key, nil
	}
	if s.PublicKey != nil {
		key, err := s.PublicKey.Bytes()
		if err != nil {
			return s.SignatureKey, fmt.Errorf("invalid public key: %w", err)
		}
		if !bytes.Equal(key, s.SignatureKey) {
			return s.SignatureKey, errors.New("public key and signature key disagree")
		}
	}
	return s.SignatureKey, nil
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
// Each sender's key is resolved by signatureKey: SignatureKey when set,
// otherwise derived from PublicKey. SignatureKey is a public key, so
// bytes.Equal is sufficient. SECURITY.md's constant-time rule applies to
// secret material only; the KeyPackagePrivateKeys helpers in keypackages use
// ciphersuite.EqualCT for that reason, but the comparison here is over a
// value the whole group already knows.
func (s *ExternalSender) Equal(other *ExternalSender) bool {
	if s == nil || other == nil {
		return s == other
	}

	if !credentialsEqual(s.Credential, other.Credential) {
		return false
	}

	a, _ := s.signatureKey()
	b, _ := other.signatureKey()
	return bytes.Equal(a, b)
}

// ExtensionType returns the type code for this extension.
func (e *ExternalSendersExtension) ExtensionType() ExtensionType {
	return ExtensionTypeExternalSenders
}

// ToExtension converts this to a generic Extension.
//
// ToExtension calls Validate first, so an ExternalSender with neither
// SignatureKey nor PublicKey fails here rather than producing an extension
// whose signature_key is zero-length.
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

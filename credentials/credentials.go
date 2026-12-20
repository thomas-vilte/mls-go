// Package credentials implements MLS credential types per RFC 9420 §5.3.
//
// # Overview
//
// Credentials authenticate group members in MLS. Each KeyPackage and leaf node
// in the ratchet tree has a credential that proves identity.
//
// # Credential Types (RFC 9420 §5.3)
//
// Two types are implemented:
//   - BasicCredential (§11.2.1): Simple identity (user ID, username, email)
//   - X509Credential (§11.2.2): X.509 certificate chain for PKI authentication
//
// # Usage
//
// Basic credential (for user IDs):
//
//	cred := credentials.NewBasicCredentialFromUint64(userID)
//	credWithKey, privKey, err := credentials.GenerateCredentialWithKey(identity)
//
// X.509 credential (for PKI authentication):
//
//	certs := [][]byte{certDER1, certDER2}
//	cred := credentials.NewX509Credential(certs)
//	err := cred.ValidateX509()
//
// # Credential Structure (RFC 9420 §5.3)
//
// ```text
// ┌────────────────────────────────────────────────────────────┐
// │                    Credential (RFC 9420)                   │
// ├────────────────────────────────────────────────────────────┤
// │  credential_type: uint16                                   │
// │    ├─ 0x0001: BasicCredential                              │
// │    ├─ 0x0002: X509Credential                               │
// │    └─ 0x0A0A: GREASE (extensibility testing)               │
// │                                                            │
// │  credential: select (credential_type)                      │
// │    ├─ basic: opaque identity<V>                            │
// │    └─ x509:  opaque cert_data<V>                           │
// └────────────────────────────────────────────────────────────┘
// ```
//
// # RFC Compliance
//
//   - RFC 9420 §5.3: Credential Types
//   - RFC 9420 §11.2.1: BasicCredential
//   - RFC 9420 §11.2.2: X509Credential
//   - RFC 9420 §13.5: GREASE handling
package credentials

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"time"

	"github.com/thomas-vilte/mls-go/ciphersuite"
	"github.com/thomas-vilte/mls-go/internal/tls"
)

// CredentialType represents a credential type per RFC 9420 §5.3.
//
//	enum {
//	    basic(1),
//	    x509(2),
//	    grease(0x0A0A),
//	    (2^16-1)
//	} CredentialType;
//
// Supported types:
//   - BasicCredential (0x0001): Simple opaque identity
//   - X509Credential (0x0002): X.509 certificate chain
//   - GREASE (0x0A0A, 0x1A1A, etc.): Extensibility testing
type CredentialType uint16

const (
	// BasicCredential is the simplest credential type (RFC 9420 §11.2.1).
	// Contains an opaque identity as bytes.
	// Common formats:
	//   - User ID as uint64 big-endian (8 bytes)
	//   - Username as UTF-8 string
	//   - Email as UTF-8 string
	BasicCredential CredentialType = 0x0001

	// X509Credential contains an X.509 certificate chain (RFC 9420 §11.2.2).
	// Used for PKI-based authentication.
	// First certificate is end-entity, rest are intermediates.
	X509Credential CredentialType = 0x0002
)

// String returns a human-readable name for the credential type.
// Used for logging and debugging.
func (ct CredentialType) String() string {
	switch ct {
	case BasicCredential:
		return "Basic"
	case X509Credential:
		return "X509"
	default:
		if ct.isGREASE() {
			return "GREASE"
		}
		return fmt.Sprintf("Unknown(0x%04x)", uint16(ct))
	}
}

// isGREASE returns true if this is a GREASE type.
// GREASE values are: 0x0A0A, 0x1A1A, 0x2A2A, ..., 0xEAEA.
// The two bytes are equal, and each is 0xNA with N from 0x0 to 0xE (RFC 9420 §13.5). A mask on the low nibbles
// alone also matched 0x0A1A, 0x1A0A and 222 more values that the RFC does not reserve.
func (ct CredentialType) isGREASE() bool {
	v := uint16(ct)
	return v>>8 == v&0xFF && v&0x0F == 0x0A && v>>12 <= 0xE
}

// Credential represents an MLS credential per RFC 9420 §5.3.
//
// Credentials authenticate group members and contain identity information.
// Each KeyPackage and leaf node has a Credential that proves "this is me".
//
// # Structure (TLS encoding per RFC 9420 §5.3)
//
// ```text
//
//	struct {
//	    CredentialType credential_type;  // uint16
//	    select (credential_type) {
//	        case basic: opaque identity<V>;    // Variable-length bytes
//	        case x509:  opaque cert_data<V>;   // DER-encoded certs
//	    } credential;
//	} Credential;
//
// ```
//
// # Which type to choose?
//
// **BasicCredential:** simple and lightweight, a good fit for user IDs, but the library does not validate the
// identity cryptographically.
//
// **X509Credential:** full PKI validation with a verifiable chain of trust, but heavier and more complex.
type Credential struct {
	CredentialType CredentialType
	Identity       []byte   // For BasicCredential: opaque identity
	Certificates   [][]byte // For X509Credential: DER-encoded certificates
	// OpaqueData is the body of a credential of a type this library does not interpret (GREASE or unknown). It
	// is kept as received and written back by Marshal, so that a leaf node that carries such a credential
	// keeps the bytes its signature and the tree hash cover (RFC 9420 §5.3, §7.8).
	OpaqueData []byte
}

// NewBasicCredential creates a new BasicCredential.
//
// BasicCredential contains an opaque identity as bytes.
// Common formats:
//   - User ID as uint64 big-endian (8 bytes) - most common
//   - Username as UTF-8 string
//   - Email as UTF-8 string
//
// # Example
//
//	// User ID
//	cred := NewBasicCredentialFromUint64(12345678901234567890)
//
//	// Username
//	cred := NewBasicCredentialFromString("alice@example.com")
//
//	// Raw bytes
//	cred := NewBasicCredential([]byte{0x01, 0x02, 0x03})
func NewBasicCredential(identity []byte) *Credential {
	return &Credential{
		CredentialType: BasicCredential,
		Identity:       identity,
	}
}

// NewBasicCredentialFromString creates a BasicCredential from a string.
//
// Useful for usernames, emails, or any human-readable identity.
// The string is stored as UTF-8.
func NewBasicCredentialFromString(identity string) *Credential {
	return NewBasicCredential([]byte(identity))
}

// NewBasicCredentialFromUint64 creates a BasicCredential from a uint64.
//
// The ID is encoded as big-endian (network byte order).
// This is the format most protocols use for user IDs.
//
// # Example
//
//	userID := uint64(12345678901234567890)
//	cred := NewBasicCredentialFromUint64(userID)
//	// Identity: []byte{0xAB, 0xCD, ...} (8 bytes)
func NewBasicCredentialFromUint64(id uint64) *Credential {
	identity := make([]byte, 8)
	binary.BigEndian.PutUint64(identity, id)
	return NewBasicCredential(identity)
}

// NewX509Credential creates a new X509Credential from DER-encoded certificates.
//
// Certificate chain ordering:
//   - certificates[0]: End-entity certificate (yours)
//   - certificates[1..n]: Intermediate CA certificates
//   - Root CA: Normally omitted (assumed trusted)
//
// # When to use
//
// Use X509Credential when you need:
//   - Full PKI validation
//   - Verifiable chain of tgo
//   - Strong authentication (e.g., servers, gateways)
//
// # Example
//
//	certDER, err := os.ReadFile("server.crt")
//	if err != nil {
//	    return err
//	}
//	cred := NewX509Credential([][]byte{certDER})
//	if err := cred.Validate(); err != nil {
//	    return err
//	}
func NewX509Credential(certificates [][]byte) *Credential {
	return &Credential{
		CredentialType: X509Credential,
		Certificates:   certificates,
	}
}

// Marshal serializes the Credential to TLS format per RFC 9420 §5.3.
//
// # Encoding
//
// ```text
// ┌─────────────────────────────────────────┐
// │  credential_type: uint16                │
// ├─────────────────────────────────────────┤
// │  credential: variable-length            │
// │    ├─ Basic:  opaque identity<V>        │
// │    └─ X509:   opaque cert_data<V>       │
// └─────────────────────────────────────────┘
// ```text
//
// For X509Credential, certificates are concatenated with length prefix:
// ```text
// cert_data = [len(cert1)][cert1][len(cert2)][cert2]...
// ```text.
func (c *Credential) Marshal() []byte {
	buf := tls.NewWriter()
	buf.WriteUint16(uint16(c.CredentialType))

	switch c.CredentialType {
	case BasicCredential:
		buf.WriteVLBytes(c.Identity)
	case X509Credential:
		// RFC 9420 §5.3: each Certificate = opaque cert_data<V> (MLS varint length)
		var certData []byte
		for _, cert := range c.Certificates {
			cw := tls.NewWriter()
			cw.WriteVLBytes(cert)
			certData = append(certData, cw.Bytes()...)
		}
		buf.WriteVLBytes(certData)
	default:
		// GREASE or unknown: write the body as it was received.
		buf.WriteVLBytes(c.OpaqueData)
	}

	return buf.Bytes()
}

// UnmarshalCredential parses a Credential from TLS format per RFC 9420 §5.3.
//
// Returns the credential or an error if encoding is invalid.
//
// # Example
//
//	data := cred.Marshal()
//	parsed, err := UnmarshalCredential(data)
//	if err != nil {
//	    return err
//	}
//	fmt.Printf("Type: %s\n", parsed.Type())
func UnmarshalCredential(data []byte) (*Credential, error) {
	buf := tls.NewReader(data)
	cred, err := unmarshalCredentialFromBuffer(buf)
	if err != nil {
		return nil, err
	}
	// Bytes after the credential are not part of it (RFC 9420 §2.1).
	if buf.Remaining() != 0 {
		return nil, fmt.Errorf("trailing bytes after credential: %d", buf.Remaining())
	}
	return cred, nil
}

// unmarshalCredentialFromBuffer reads one credential from buf and advances buf past it.
func unmarshalCredentialFromBuffer(buf *tls.Reader) (*Credential, error) {
	credType, err := buf.ReadUint16()
	if err != nil {
		return nil, fmt.Errorf("reading credential_type: %w", err)
	}

	ct := CredentialType(credType)

	switch ct {
	case BasicCredential:
		identity, err := buf.ReadVLBytes()
		if err != nil {
			return nil, fmt.Errorf("reading identity: %w", err)
		}
		return &Credential{
			CredentialType: ct,
			Identity:       identity,
		}, nil

	case X509Credential:
		certData, err := buf.ReadVLBytes()
		if err != nil {
			return nil, fmt.Errorf("reading cert_data: %w", err)
		}

		// RFC 9420 §5.3: each Certificate = opaque cert_data<V> (MLS varint length)
		var certificates [][]byte
		certReader := tls.NewReader(certData)
		for certReader.Remaining() > 0 {
			cert, err := certReader.ReadVLBytes()
			if err != nil {
				return nil, fmt.Errorf("reading certificate: %w", err)
			}
			certificates = append(certificates, cert)
		}

		return &Credential{
			CredentialType: ct,
			Certificates:   certificates,
		}, nil

	case 0:
		// RFC 9420 §17.5: credential_type 0x0000 is RESERVED and never a valid credential.
		return nil, errors.New("reserved credential_type 0x0000")

	default:
		// GREASE or unknown: keep the body, which cannot be interpreted but has to be written back as received.
		body, err := buf.ReadVLBytes()
		if err != nil {
			return nil, fmt.Errorf("reading unknown credential data: %w", err)
		}
		return &Credential{
			CredentialType: ct,
			OpaqueData:     body,
		}, nil
	}
}

// UnmarshalCredentialFromReader deserializes a Credential inline from a TLS reader per RFC 9420 §5.3.
// Used when Credential is embedded directly in a struct without an outer VL wrapper.
func UnmarshalCredentialFromReader(r *tls.Reader) (*Credential, error) {
	credType, err := r.ReadUint16()
	if err != nil {
		return nil, fmt.Errorf("reading credential_type: %w", err)
	}

	ct := CredentialType(credType)

	switch ct {
	case 0:
		// RFC 9420 §17.5: credential_type 0x0000 is RESERVED and never a valid credential.
		// It is not returned as a nil *Credential: callers dereference the result.
		return nil, errors.New("reserved credential_type 0x0000")

	case BasicCredential:
		identity, err := r.ReadVLBytes()
		if err != nil {
			return nil, fmt.Errorf("reading identity: %w", err)
		}
		return &Credential{
			CredentialType: ct,
			Identity:       identity,
		}, nil

	case X509Credential:
		certData, err := r.ReadVLBytes()
		if err != nil {
			return nil, fmt.Errorf("reading cert_data: %w", err)
		}
		// RFC 9420 §5.3: each Certificate = opaque cert_data<V> (MLS varint length)
		var certificates [][]byte
		certReader := tls.NewReader(certData)
		for certReader.Remaining() > 0 {
			cert, err := certReader.ReadVLBytes()
			if err != nil {
				return nil, fmt.Errorf("reading certificate: %w", err)
			}
			certificates = append(certificates, cert)
		}
		return &Credential{
			CredentialType: ct,
			Certificates:   certificates,
		}, nil

	default:
		body, err := r.ReadVLBytes()
		if err != nil {
			return nil, fmt.Errorf("reading unknown credential data: %w", err)
		}
		return &Credential{CredentialType: ct, OpaqueData: body}, nil
	}
}

// IdentityString returns the identity as a human-readable string.
//
// For numeric IDs (8 bytes), returns decimal representation.
// For other formats, returns UTF-8 string.
//
// # Example
//
//	cred := NewBasicCredentialFromUint64(42)
//	fmt.Println(cred.IdentityString()) // "42"
//
//	cred := NewBasicCredentialFromString("alice")
//	fmt.Println(cred.IdentityString()) // "alice"
func (c *Credential) IdentityString() string {
	if c.CredentialType != BasicCredential {
		return ""
	}

	// Try to decode as uint64 if 8 bytes
	if len(c.Identity) == 8 {
		id := binary.BigEndian.Uint64(c.Identity)
		return fmt.Sprintf("%d", id)
	}

	return string(c.Identity)
}

// Validate validates the credential per MLS rules (RFC 9420 §5.3).
//
// # What is validated
//
// **BasicCredential:**
//   - Non-empty identity
//   - Identity <= 65535 bytes
//
// **X509Credential:**
//   - At least one certificate
//   - All certificates are valid DER
//   - End-entity certificate not expired
//
// **GREASE:**
//   - Always valid (RFC 9420 §13.5)
//
// # Example
//
//	cred := NewBasicCredentialFromString("alice")
//	if err := cred.Validate(); err != nil {
//	    return err // Invalid credential
//	}
func (c *Credential) Validate() error {
	switch c.CredentialType {
	case BasicCredential:
		return c.validateBasic()
	case X509Credential:
		return c.validateX509()
	default:
		if c.CredentialType.isGREASE() {
			// GREASE is always valid (RFC 9420 §13.5)
			return nil
		}
		return fmt.Errorf("unsupported credential type: 0x%04x", uint16(c.CredentialType))
	}
}

// validateBasic validates a BasicCredential.
//
// Checks:
//   - Identity non-empty
//   - Identity not too large (max 65535 bytes)
func (c *Credential) validateBasic() error {
	if len(c.Identity) == 0 {
		return errors.New("BasicCredential: identity cannot be empty")
	}

	if len(c.Identity) > 65535 {
		return errors.New("BasicCredential: identity too long (max 65535 bytes)")
	}

	return nil
}

// validateX509 validates an X509Credential.
//
// Checks:
//   - At least one certificate present
//   - All certificates are valid DER
//   - End-entity certificate not expired
//
// Note: Full chain validation requires trusted roots and is
// application-specific. Use ValidateX509Chain for that.
func (c *Credential) validateX509() error {
	if len(c.Certificates) == 0 {
		return errors.New("X509Credential: at least one certificate required")
	}

	// Validate end-entity certificate
	endEntity, err := x509.ParseCertificate(c.Certificates[0])
	if err != nil {
		return fmt.Errorf("X509Credential: invalid end-entity certificate: %w", err)
	}

	// Check expiration
	now := time.Now()
	if now.Before(endEntity.NotBefore) {
		return errors.New("X509Credential: certificate not yet valid")
	}
	if now.After(endEntity.NotAfter) {
		return errors.New("X509Credential: certificate expired")
	}

	// Validate intermediate certificates (basic DER check)
	for i, certDER := range c.Certificates[1:] {
		_, err := x509.ParseCertificate(certDER)
		if err != nil {
			return fmt.Errorf("X509Credential: invalid intermediate certificate %d: %w", i+1, err)
		}
	}

	return nil
}

// ValidateX509Chain performs full X.509 chain validation.
//
// # Requirements
//
//   - Trusted root CA certificates (roots)
//   - Optional: Intermediate CA certificates
//   - Optional: DNS name or IP address to verify
//
// # What is validated
//
//   - Valid and complete chain
//   - All certificates not expired
//   - Valid cryptographic signatures
//   - Trusted root
//   - DNS name match (if provided)
//
// # Example
//
//	roots, err := x509.SystemCertPool()
//	if err != nil {
//	    return err
//	}
//	if err := cred.ValidateX509Chain(roots, "server.example.com"); err != nil {
//	    return err // Invalid or untrusted chain
//	}
func (c *Credential) ValidateX509Chain(roots *x509.CertPool, dnsName string) error {
	if err := c.validateX509(); err != nil {
		return err
	}

	// Parse certificates
	certs := make([]*x509.Certificate, len(c.Certificates))
	for i, certDER := range c.Certificates {
		cert, err := x509.ParseCertificate(certDER)
		if err != nil {
			return fmt.Errorf("parsing certificate %d: %w", i, err)
		}
		certs[i] = cert
	}

	// Build certificate chain
	intermediates := x509.NewCertPool()
	for _, cert := range certs[1:] {
		intermediates.AddCert(cert)
	}

	// Verify chain
	opts := x509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediates,
		CurrentTime:   time.Now(),
	}

	if dnsName != "" {
		opts.DNSName = dnsName
	}

	_, err := certs[0].Verify(opts)
	return err
}

// Hash computes the hash of a credential.
//
// Used for KeyPackage references and other identifiers.
// Hash(Credential) = SHA-256(MLSByte(credential_type) || credential_data)
//
// # Example
//
//	hash := cred.Hash()
//	// hash: []byte of 32 bytes (SHA-256)
func (c *Credential) Hash() []byte {
	data := c.Marshal()
	hash := sha256.Sum256(data)
	return hash[:]
}

// CredentialWithKey pairs a Credential with its signature key pair.
//
// Used when generating KeyPackages and signing MLS messages.
// The Credential identifies you, the keys allow you to sign.
//
// # Structure
//
// ```text
// ┌─────────────────────────────────────────┐
// │         CredentialWithKey               │
// ├─────────────────────────────────────────┤
// │  Credential:    your identity           │
// │  SignatureKey:  public key (P-256)      │
// │  PrivateKey:    private key (secret)    │
// └─────────────────────────────────────────┘
// ```text.
type CredentialWithKey struct {
	Credential        *Credential
	SignatureKey      *ecdsa.PublicKey
	PrivateKey        *ecdsa.PrivateKey  // Private key for signing (keep secret!) — nil for Ed25519
	Ed25519PrivateKey ed25519.PrivateKey // non-nil for CS1/CS3 (Ed25519 scheme)
	SignatureKeyBytes []byte             // raw public key bytes (works for both ECDSA and Ed25519)
}

// GenerateCredentialWithKey generates a new credential with associated key pair.
//
// Returns the credential with keys, and the private key separately for convenience.
// Store the private key securely and use it only for signing.
//
// Uses P-256 curve as required by MLS (RFC 9420 §5.1).
//
// # Example
//
//	credWithKey, privKey, err := GenerateCredentialWithKey([]byte("alice"))
//	if err != nil {
//	    return err
//	}
//	// Store privKey securely
//	// Use credWithKey to create KeyPackage
func GenerateCredentialWithKey(identity []byte) (*CredentialWithKey, *ecdsa.PrivateKey, error) {
	// Generate P-256 key pair (required for MLS)
	privKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("generating key pair: %w", err)
	}

	// Encode public key as uncompressed point per RFC 9420 §5.1.1 and RFC 8446
	ecdhKey, err := privKey.ECDH()
	if err != nil {
		return nil, nil, fmt.Errorf("converting to ECDH key: %w", err)
	}

	cred := NewBasicCredential(identity)

	credWithKey := &CredentialWithKey{
		Credential:        cred,
		SignatureKey:      &privKey.PublicKey,
		PrivateKey:        privKey,
		SignatureKeyBytes: ecdhKey.PublicKey().Bytes(), // 0x04 || X || Y (65 bytes)
	}

	return credWithKey, privKey, nil
}

// GenerateCredentialWithKeyForCS generates a credential with a key pair appropriate for the given cipher suite.
// For CS1/CS3 (Ed25519 signature scheme): uses Ed25519.
// For CS2 (ECDSA): uses P-256.
func GenerateCredentialWithKeyForCS(identity []byte, cs ciphersuite.CipherSuite) (*CredentialWithKey, *ciphersuite.SignaturePrivateKey, error) {
	switch cs.SignatureScheme() {
	case ciphersuite.ED25519:
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, nil, fmt.Errorf("generating Ed25519 key: %w", err)
		}
		cred := NewBasicCredential(identity)
		sigPriv := ciphersuite.NewEd25519SignaturePrivateKey(priv)
		credWithKey := &CredentialWithKey{
			Credential:        cred,
			SignatureKey:      nil,
			PrivateKey:        nil,
			Ed25519PrivateKey: priv,
			SignatureKeyBytes: []byte(pub),
		}
		return credWithKey, sigPriv, nil
	case ciphersuite.ECDSA_SECP256R1_SHA256:
		privKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, nil, fmt.Errorf("generating P-256 key: %w", err)
		}
		ecdhKey, err := privKey.ECDH()
		if err != nil {
			return nil, nil, fmt.Errorf("converting to ECDH key: %w", err)
		}
		cred := NewBasicCredential(identity)
		sigPriv := ciphersuite.NewSignaturePrivateKey(privKey)
		credWithKey := &CredentialWithKey{
			Credential:        cred,
			SignatureKey:      &privKey.PublicKey,
			PrivateKey:        privKey,
			SignatureKeyBytes: ecdhKey.PublicKey().Bytes(),
		}
		return credWithKey, sigPriv, nil
	case ciphersuite.ECDSA_SECP521R1_SHA512:
		privKey, err := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
		if err != nil {
			return nil, nil, fmt.Errorf("generating P-521 key: %w", err)
		}
		ecdhKey, err := privKey.ECDH()
		if err != nil {
			return nil, nil, fmt.Errorf("converting to ECDH key: %w", err)
		}
		cred := NewBasicCredential(identity)
		sigPriv := ciphersuite.NewSignaturePrivateKeyP521(privKey)
		credWithKey := &CredentialWithKey{
			Credential:        cred,
			SignatureKey:      &privKey.PublicKey,
			PrivateKey:        privKey,
			SignatureKeyBytes: ecdhKey.PublicKey().Bytes(),
		}
		return credWithKey, sigPriv, nil
	default:
		return nil, nil, fmt.Errorf("unsupported cipher suite: %d", cs)
	}
}

// GenerateX509CredentialWithKey generates an X509Credential with its key pair.
//
// Useful for testing and entities requiring X.509 authentication
// (e.g., servers, gateways).
//
// Note: For production, certificates should be issued by a trusted CA.
func GenerateX509CredentialWithKey(certDER []byte, privKey *ecdsa.PrivateKey) (*CredentialWithKey, error) {
	cred := NewX509Credential([][]byte{certDER})

	return &CredentialWithKey{
		Credential:   cred,
		SignatureKey: &privKey.PublicKey,
		PrivateKey:   privKey,
	}, nil
}

// Sign signs data with the credential's private key.
//
// Signature is ASN.1 DER encoded as required by RFC 9420 §5.1.2 and RFC 8446.
//
// # Example
//
//	signature, err := Sign(privKey, []byte("message"))
//	if err != nil {
//	    return err
//	}
func Sign(privKey *ecdsa.PrivateKey, data []byte) ([]byte, error) {
	// Pre-hash with SHA-256 per RFC 9420 §5.1.2 (ECDSA_SECP256R1_SHA256).
	hf := ciphersuite.ECDSA_SECP256R1_SHA256.HashFunction()
	h := hf()
	h.Write(data)
	digest := h.Sum(nil)
	sig, err := ecdsa.SignASN1(rand.Reader, privKey, digest)
	if err != nil {
		return nil, fmt.Errorf("signing: %w", err)
	}
	return sig, nil
}

// Verify verifies an ASN.1 DER encoded ECDSA signature per RFC 9420 §5.1.2.
//
// Returns true if signature is valid, false otherwise.
//
// # Example
//
//	valid := Verify(pubKey, data, signature)
//	if !valid {
//	    return errors.New("invalid signature")
//	}
func Verify(pubKey *ecdsa.PublicKey, data, signature []byte) bool {
	// Pre-hash with SHA-256 per RFC 9420 §5.1.2 (ECDSA_SECP256R1_SHA256).
	hf := ciphersuite.ECDSA_SECP256R1_SHA256.HashFunction()
	h := hf()
	h.Write(data)
	digest := h.Sum(nil)
	return ecdsa.VerifyASN1(pubKey, digest, signature)
}

// IsGREASE returns true if the credential is GREASE type.
//
// GREASE (Generate Random Extensions And Sustain Extensibility)
// ensures implementations handle unknown types gracefully.
// See RFC 9420 §13.5.
//
// GREASE values are: 0x0A0A, 0x1A1A, 0x2A2A, ..., 0xEAEA.
func (c *Credential) IsGREASE() bool {
	return c.CredentialType.isGREASE()
}

// Type returns the credential type.
//
// Useful for switch/case and logging.
func (c *Credential) Type() CredentialType {
	return c.CredentialType
}

// ValidateWithSignatureKey validates the credential like Validate, and additionally
// requires that for an X509Credential, the end-entity certificate's public key
// matches sigKey — the LeafNode's signature_key — per RFC 9420 §5.3 ("The public
// key encoded in the subjectPublicKeyInfo of the end-entity certificate MUST be
// identical to the signature_key in the LeafNode containing this credential").
// For a BasicCredential, sigKey is ignored (there is no certificate to match).
func (c *Credential) ValidateWithSignatureKey(sigKey []byte) error {
	if err := c.Validate(); err != nil {
		return err
	}
	return c.ValidateKeyBinding(sigKey)
}

// ValidateKeyBinding checks, for an X509Credential, that the public key of the end-entity
// certificate is sigKey, the signature_key that comes with the credential (RFC 9420 §5.3). It does
// not check the certificate validity period or the chain, so its result does not depend on the
// time. Other credential types have no key to compare and return nil.
func (c *Credential) ValidateKeyBinding(sigKey []byte) error {
	if c.CredentialType != X509Credential {
		return nil
	}
	if len(c.Certificates) == 0 {
		return errors.New("X509Credential: no certificates")
	}
	endEntity, err := x509.ParseCertificate(c.Certificates[0])
	if err != nil {
		return fmt.Errorf("parsing end-entity cert: %w", err)
	}

	// The signature_key is stored as a raw EC point (0x04 || X || Y for
	// ECDSA) or raw Ed25519 public key. Marshal the certificate's public key to
	// the same format for comparison.
	var certKeyBytes []byte
	switch pub := endEntity.PublicKey.(type) {
	case *ecdsa.PublicKey:
		ecdhKey, err := pub.ECDH()
		if err != nil {
			return fmt.Errorf("converting ECDSA key to ECDH: %w", err)
		}
		certKeyBytes = ecdhKey.Bytes()
	case ed25519.PublicKey:
		certKeyBytes = pub
	default:
		return fmt.Errorf("unsupported certificate public key type: %T", endEntity.PublicKey)
	}

	if !bytes.Equal(certKeyBytes, sigKey) {
		return errors.New("X509Credential: certificate public key does not match leaf signature_key")
	}

	return nil
}

package keypackages

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/thomas-vilte/mls-go/ciphersuite"
	"github.com/thomas-vilte/mls-go/credentials"
	mlsext "github.com/thomas-vilte/mls-go/extensions"
	"github.com/thomas-vilte/mls-go/internal/tls"
	"github.com/thomas-vilte/mls-go/treesync"
)

// CipherSuite is an alias for ciphersuite.CipherSuite.
// Using a type alias (=) instead of a distinct type eliminates the need for
// explicit casts between keypackages.CipherSuite and ciphersuite.CipherSuite.
type CipherSuite = ciphersuite.CipherSuite

// Re-export cipher suite constants for convenience.
const (
	MLS128DHKEMX25519         = ciphersuite.MLS128DHKEMX25519
	MLS128DHKEMP256           = ciphersuite.MLS128DHKEMP256
	MLS128DHKEMX25519ChaCha20 = ciphersuite.MLS128DHKEMX25519ChaCha20
	MLS256DHKEMP521AES256GCM  = ciphersuite.MLS256DHKEMP521AES256GCM
)

// ProtocolVersion represents the MLS protocol version.
type ProtocolVersion uint16

const (
	// MLS10 is MLS version 1.0 (RFC 9420).
	MLS10 ProtocolVersion = 1
)

// KeyPackage represents an MLS KeyPackage (RFC 9420 §10.1).
//
// KeyPackages are used to add new members to groups.
// They contain HPKE and signature public keys, along with capabilities.
type KeyPackage struct {
	ProtocolVersion ProtocolVersion
	CipherSuite     CipherSuite
	InitKey         []byte // HPKE public key
	LeafNode        *LeafNode
	Extensions      []Extension
	Signature       []byte
	Raw             []byte // Original wire bytes when unmarshaled
}

// LeafNode represents an MLS LeafNode (RFC 9420 §11.2.1).
//
// LeafNodes contain a member's public keys and credentials.
type LeafNode struct {
	EncryptionKey     []byte
	SignatureKey      *ecdsa.PublicKey
	SignatureKeyBytes []byte // For parsing
	Credential        *credentials.Credential
	CredentialBytes   []byte // For parsing
	Capabilities      *Capabilities
	Lifetime          *Lifetime
	Extensions        []Extension
	LeafNodeSource    uint8
	ParentHash        []byte
	Signature         []byte // LeafNode signature
}

// Capabilities represents what a client supports (RFC 9420 §11.2.1).
type Capabilities struct {
	ProtocolVersions []ProtocolVersion
	CipherSuites     []CipherSuite
	Extensions       []uint16
	Proposals        []uint16
	Credentials      []uint16
}

// Lifetime represents the validity period of a LeafNode (RFC 9420 §11.2.1).
type Lifetime struct {
	NotBefore uint64
	NotAfter  uint64
}

// LeafNodeLifetime is an alias for Lifetime.
type LeafNodeLifetime = Lifetime

// Extension re-exports the canonical MLS extension type.
type Extension = mlsext.Extension

// greaseValues lists the 15 GREASE values defined in RFC 9420 §13.5 for
// extension and proposal type spaces, 0x0A0A to 0xEAEA. A client SHOULD
// include one randomly selected value in its capabilities to probe peers for
// proper unknown-type tolerance.
var greaseValues = [15]uint16{
	0x0A0A, 0x1A1A, 0x2A2A, 0x3A3A,
	0x4A4A, 0x5A5A, 0x6A6A, 0x7A7A,
	0x8A8A, 0x9A9A, 0xAAAA, 0xBABA,
	0xCACA, 0xDADA, 0xEAEA,
}

// randomGREASEValue returns a randomly selected GREASE value per RFC 9420 §13.5.
func randomGREASEValue() uint16 {
	var b [1]byte
	for {
		_, _ = rand.Read(b[:])
		// The bytes below 255 map to each of the 15 values 17 times, so every value is equally likely.
		if b[0] < 255 {
			return greaseValues[int(b[0])%len(greaseValues)]
		}
	}
}

// DefaultCapabilities returns the default capabilities per RFC 9420 §11.1.
// The CipherSuites field is overridden at generation time to advertise only
// the cipher suite actually in use. One randomly-selected GREASE value is
// included in Extensions and Proposals per RFC §13.5 to probe peers for
// correct unknown-type handling.
func DefaultCapabilities() *Capabilities {
	grease := randomGREASEValue()
	return &Capabilities{
		ProtocolVersions: []ProtocolVersion{MLS10},
		CipherSuites:     []CipherSuite{MLS128DHKEMX25519, MLS128DHKEMP256, MLS128DHKEMX25519ChaCha20, MLS256DHKEMP521AES256GCM},
		Extensions:       []uint16{grease},
		Proposals:        []uint16{grease},
		Credentials:      []uint16{0x0001}, // BasicCredential
	}
}

// supportedExtensionTypes lists all GroupContext extension types that this
// implementation can process. Used for RFC §13.4 join-time validation.
// Kept separate from DefaultCapabilities.Extensions so that applications
// with strict capability requirements (e.g., Discord DAVE) are not affected
// by what the library knows how to handle internally.
var supportedExtensionTypes = []uint16{
	uint16(mlsext.ExtensionTypeApplicationID),        // 0x0001
	uint16(mlsext.ExtensionTypeRatchetTree),          // 0x0002
	uint16(mlsext.ExtensionTypeRequiredCapabilities), // 0x0003
	uint16(mlsext.ExtensionTypeExternalPub),          // 0x0004
	uint16(mlsext.ExtensionTypeExternalSenders),      // 0x0005
	uint16(mlsext.ExtensionTypeLastResort),           // 0x000A
}

// SupportedExtensionTypes returns the extension types that mls-go can process.
// Applications may pass this to JoinFromWelcome checks or use it to build
// a Capabilities struct that honestly reflects implementation support.
func SupportedExtensionTypes() []uint16 {
	result := make([]uint16, len(supportedExtensionTypes))
	copy(result, supportedExtensionTypes)
	return result
}

// DefaultLifetime returns a Lifetime valid from 1 hour ago through 90 days from now.
// The 1-hour back-dated not_before matches OpenMLS's default margin for clock skew,
// and is required for cross-interop (OpenMLS rejects KeyPackages where not_before >= now).
func DefaultLifetime() *Lifetime {
	now := uint64(time.Now().Unix())
	margin := uint64(60 * 60)             // 1 hour back (matches OpenMLS DEFAULT_KEY_PACKAGE_LIFETIME_MARGIN_SECONDS)
	lifetime := uint64(83 * 24 * 60 * 60) // 83 days forward; total range < OpenMLS MAX (7261200s ≈ 84 days)
	return &Lifetime{
		NotBefore: now - margin,
		NotAfter:  now + lifetime,
	}
}

// GenerateOption configures optional behavior for Generate.
type GenerateOption func(*generateConfig)

type generateConfig struct {
	lifetime *Lifetime
}

// WithLifetime overrides the default KeyPackage lifetime.
func WithLifetime(notBefore, notAfter uint64) GenerateOption {
	return func(cfg *generateConfig) {
		cfg.lifetime = &Lifetime{
			NotBefore: notBefore,
			NotAfter:  notAfter,
		}
	}
}

// InfiniteLifetime returns a GenerateOption that sets the KeyPackage lifetime to
// not_before=0, not_after=2^64-1, effectively making it never expire.
func InfiniteLifetime() GenerateOption {
	return WithLifetime(0, ^uint64(0))
}

// Generate creates a new KeyPackage.
//
// This is the main entry point for creating KeyPackages.
// Generate creates a new KeyPackage and its associated private keys (RFC 9420 §10.1).
func Generate(
	credWithKey *credentials.CredentialWithKey,
	cipherSuite CipherSuite,
	opts ...GenerateOption,
) (*KeyPackage, *KeyPackagePrivateKeys, error) {
	if credWithKey == nil || credWithKey.Credential == nil {
		return nil, nil, errors.New("credential is nil")
	}

	cfg := &generateConfig{
		lifetime: DefaultLifetime(),
	}

	for _, opt := range opts {
		if opt != nil {
			opt(cfg)
		}
	}

	// Generate two separate HPKE key pairs per RFC §10.1:
	// init_key is used once for Welcome decryption; encryption_key is for TreeKEM.
	initPrivKey, initPubKey, err := generateHPKEKeyPairForCS(cipherSuite)
	if err != nil {
		return nil, nil, fmt.Errorf("generating init HPKE keys: %w", err)
	}
	encPrivKey, encPubKey, err := generateHPKEKeyPairForCS(cipherSuite)
	if err != nil {
		return nil, nil, fmt.Errorf("generating encryption HPKE keys: %w", err)
	}
	// Create LeafNode with capabilities that advertise the actual cipher suite
	// and credential type in use (RFC §7.2: capabilities must reflect full client capabilities).
	caps := DefaultCapabilities()
	caps.CipherSuites = []CipherSuite{cipherSuite}
	if credWithKey.Credential != nil && uint16(credWithKey.Credential.CredentialType) != 0x0001 {
		// Append the actual credential type if it differs from BasicCredential, which is already listed.
		caps.Credentials = append(caps.Credentials, uint16(credWithKey.Credential.CredentialType))
	}
	leafNode := &LeafNode{
		EncryptionKey:     encPubKey.Bytes(),
		SignatureKey:      credWithKey.SignatureKey,
		SignatureKeyBytes: credWithKey.SignatureKeyBytes,
		Credential:        credWithKey.Credential,
		Capabilities:      caps,
		Lifetime:          cfg.lifetime,
		Extensions:        []Extension{},
		LeafNodeSource:    1, // key_package
	}
	keyPackage := &KeyPackage{
		ProtocolVersion: MLS10,
		CipherSuite:     cipherSuite,
		InitKey:         initPubKey.Bytes(),
		LeafNode:        leafNode,
		Extensions:      []Extension{},
	}
	var sigPrivKey *ciphersuite.SignaturePrivateKey
	if credWithKey.Ed25519PrivateKey != nil {
		sigPrivKey = ciphersuite.NewEd25519SignaturePrivateKey(credWithKey.Ed25519PrivateKey)
	} else {
		sigPrivKey = newECDSASignaturePrivateKey(credWithKey.PrivateKey)
	}
	leafNodeTBS := leafNode.marshalTBS()
	leafNodeSig, err := ciphersuite.SignWithLabel(sigPrivKey, "LeafNodeTBS", leafNodeTBS)
	if err != nil {
		return nil, nil, fmt.Errorf("signing LeafNode: %w", err)
	}
	leafNode.Signature = leafNodeSig.AsSlice()
	keyPackageTBS := keyPackage.marshalTBS()
	signature, err := ciphersuite.SignWithLabel(sigPrivKey, "KeyPackageTBS", keyPackageTBS)
	if err != nil {
		return nil, nil, fmt.Errorf("signing KeyPackage: %w", err)
	}
	keyPackage.Signature = signature.AsSlice()
	privKeys := &KeyPackagePrivateKeys{
		InitKey:             initPrivKey,
		EncryptionKey:       encPrivKey,
		InitKeyRaw:          initPrivKey.Bytes(),
		EncryptionKeyRaw:    encPrivKey.Bytes(),
		SignatureKey:        credWithKey.PrivateKey,
		Ed25519SignatureKey: credWithKey.Ed25519PrivateKey,
	}
	return keyPackage, privKeys, nil
}

// KeyPackagePrivateKeys contains the private keys associated with a KeyPackage.
//
// These must be kept secret and are used for decryption and signing.
type KeyPackagePrivateKeys struct {
	InitKey             *ecdh.PrivateKey   // HPKE private key for Welcome decryption (one-time use)
	EncryptionKey       *ecdh.PrivateKey   // HPKE private key for TreeKEM (LeafNode.EncryptionKey)
	SignatureKey        *ecdsa.PrivateKey  // nil for Ed25519 (CS1/CS3)
	Ed25519SignatureKey ed25519.PrivateKey // non-nil for CS1/CS3

	// Raw forms of the HPKE private keys. Populated alongside the concrete
	// fields for the DHKEM suites; a suite that uses a non-ECDH KEM would
	// populate only these. json:"-" because they hold private key material.
	InitKeyRaw       []byte `json:"-"`
	EncryptionKeyRaw []byte `json:"-"`
}

// GetSignaturePrivateKey returns a SignaturePrivateKey for either ECDSA or Ed25519.
func (k *KeyPackagePrivateKeys) GetSignaturePrivateKey() *ciphersuite.SignaturePrivateKey {
	if k.Ed25519SignatureKey != nil {
		return ciphersuite.NewEd25519SignaturePrivateKey(k.Ed25519SignatureKey)
	}
	return newECDSASignaturePrivateKey(k.SignatureKey)
}

// InitKeyBytes returns the init private key as raw bytes. The raw field is
// preferred when set; otherwise the concrete key is used. Returns (nil, nil)
// when neither is set. Returns an error when both are set and disagree.
// The returned slice is a copy, so a caller can wipe it without affecting
// either field.
func (k *KeyPackagePrivateKeys) InitKeyBytes() ([]byte, error) {
	return resolveKeyBytes(k.InitKey, k.InitKeyRaw, "InitKey")
}

// EncryptionKeyBytes is InitKeyBytes for EncryptionKey.
func (k *KeyPackagePrivateKeys) EncryptionKeyBytes() ([]byte, error) {
	return resolveKeyBytes(k.EncryptionKey, k.EncryptionKeyRaw, "EncryptionKey")
}

func resolveKeyBytes(concrete *ecdh.PrivateKey, raw []byte, name string) ([]byte, error) {
	switch {
	case concrete == nil && len(raw) == 0:
		return nil, nil
	case concrete == nil:
		return append([]byte(nil), raw...), nil
	case len(raw) == 0:
		return append([]byte(nil), concrete.Bytes()...), nil
	default:
		if !ciphersuite.EqualCT(raw, concrete.Bytes()) {
			return nil, fmt.Errorf("KeyPackagePrivateKeys.%s: raw and concrete disagree", name)
		}
		return append([]byte(nil), raw...), nil
	}
}

// newECDSASignaturePrivateKey wraps an ecdsa.PrivateKey with the correct scheme
// based on the curve (P-256 → ECDSA_SECP256R1_SHA256, P-521 → ECDSA_SECP521R1_SHA512).
func newECDSASignaturePrivateKey(priv *ecdsa.PrivateKey) *ciphersuite.SignaturePrivateKey {
	if priv.Curve == elliptic.P521() {
		return ciphersuite.NewSignaturePrivateKeyP521(priv)
	}
	return ciphersuite.NewSignaturePrivateKey(priv)
}

// generateHPKEKeyPairForCS generates an HPKE key pair for the given cipher suite.
// CS1/CS3 use X25519; CS2 uses P-256.
func generateHPKEKeyPairForCS(cs ciphersuite.CipherSuite) (*ecdh.PrivateKey, *ecdh.PublicKey, error) {
	privKey, err := cs.Curve().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	pubKey := privKey.PublicKey()
	return privKey, pubKey, nil
}

// marshalTBS serializes the KeyPackage TBS (To Be Signed).
func (kp *KeyPackage) marshalTBS() []byte {
	buf := tls.NewWriter()

	buf.WriteUint16(uint16(kp.ProtocolVersion))
	buf.WriteUint16(uint16(kp.CipherSuite))
	buf.WriteVLBytes(kp.InitKey)
	buf.WriteRaw(kp.LeafNode.Marshal())

	// Extensions<V>
	extBuf := tls.NewWriter()
	for _, ext := range kp.Extensions {
		extBuf.WriteUint16(uint16(ext.Type))
		extBuf.WriteVLBytes(ext.Data)
	}
	buf.WriteVLBytes(extBuf.Bytes())

	return buf.Bytes()
}

// Marshal serializes the KeyPackage to TLS format.
func (kp *KeyPackage) Marshal() []byte {
	tbsBytes := kp.marshalTBS()

	buf := tls.NewWriter()
	buf.WriteRaw(tbsBytes)
	buf.WriteVLBytes(kp.Signature)

	return buf.Bytes()
}

// Marshal serializes the LeafNode to TLS format (RFC 9420 §7.2): TBS fields + signature.
func (ln *LeafNode) Marshal() []byte {
	buf := tls.NewWriter()
	buf.WriteRaw(ln.marshalTBS())
	buf.WriteVLBytes(ln.Signature)
	return buf.Bytes()
}

// marshalTBS serializes the LeafNode TBS (RFC 9420 §7.2).
// Field order: encryption_key, signature_key, credential, capabilities,
// leaf_node_source, conditional(lifetime|parent_hash), extensions.
func (ln *LeafNode) marshalTBS() []byte {
	buf := tls.NewWriter()

	buf.WriteVLBytes(ln.EncryptionKey)

	// Serialize signature public key, VL-prefixed (RFC 9420 §7.2).
	if len(ln.SignatureKeyBytes) > 0 {
		buf.WriteVLBytes(ln.SignatureKeyBytes)
	} else {
		buf.WriteVLBytes(marshalP256PublicKey(ln.SignatureKey))
	}

	// RFC 9420 §5.3: a nil credential is encoded as the reserved type 0x0000 with an empty
	// body, as treesync does. Both parsers reject that type, so the bytes fail closed on the
	// receiving side instead of dereferencing nil.
	if ln.Credential != nil {
		buf.WriteRaw(ln.Credential.Marshal())
	} else {
		buf.WriteUint16(0)    // credential_type = 0 (reserved, nil placeholder)
		buf.WriteVLBytes(nil) // empty body
	}

	if ln.Capabilities != nil {
		ln.Capabilities.Marshal(buf)
	} else {
		buf.WriteUint8(0)
	}

	// RFC 9420 §7.2: leaf_node_source comes BEFORE the conditional data and extensions.
	buf.WriteUint8(ln.LeafNodeSource)

	switch ln.LeafNodeSource {
	case 1: // key_package: Lifetime { not_before, not_after }
		if ln.Lifetime != nil {
			buf.WriteUint64(ln.Lifetime.NotBefore)
			buf.WriteUint64(ln.Lifetime.NotAfter)
		} else {
			buf.WriteUint64(0)
			buf.WriteUint64(0)
		}
	case 2: // update: nothing
	case 3: // commit: parent_hash<V>
		buf.WriteVLBytes(ln.ParentHash)
	default: // treat as key_package
		if ln.Lifetime != nil {
			buf.WriteUint64(ln.Lifetime.NotBefore)
			buf.WriteUint64(ln.Lifetime.NotAfter)
		} else {
			buf.WriteUint64(0)
			buf.WriteUint64(0)
		}
	}

	// Extensions come AFTER the conditional source data.
	extBuf := tls.NewWriter()
	for _, ext := range ln.Extensions {
		extBuf.WriteUint16(uint16(ext.Type))
		extBuf.WriteVLBytes(ext.Data)
	}
	buf.WriteVLBytes(extBuf.Bytes())

	return buf.Bytes()
}

// Marshal serializes Capabilities to TLS format.
func (c *Capabilities) Marshal(buf *tls.Writer) {
	// ProtocolVersions<V>
	verBuf := tls.NewWriter()
	for _, v := range c.ProtocolVersions {
		verBuf.WriteUint16(uint16(v))
	}
	buf.WriteVLBytes(verBuf.Bytes())

	// CipherSuites<V>
	csBuf := tls.NewWriter()
	for _, cs := range c.CipherSuites {
		csBuf.WriteUint16(uint16(cs))
	}
	buf.WriteVLBytes(csBuf.Bytes())

	// Extensions<V>
	extBuf := tls.NewWriter()
	for _, e := range c.Extensions {
		extBuf.WriteUint16(e)
	}
	buf.WriteVLBytes(extBuf.Bytes())

	// Proposals<V>
	propBuf := tls.NewWriter()
	for _, p := range c.Proposals {
		propBuf.WriteUint16(p)
	}
	buf.WriteVLBytes(propBuf.Bytes())

	// Credentials<V>
	credBuf := tls.NewWriter()
	for _, c := range c.Credentials {
		credBuf.WriteUint16(c)
	}
	buf.WriteVLBytes(credBuf.Bytes())
}

// Hash computes the KeyPackageRef that Welcome messages use to identify the KeyPackage (RFC 9420 §5.2):
// RefHash("MLS 1.0 KeyPackage Reference", KeyPackage) with the hash of the KeyPackage's cipher suite. It
// returns nil when that cipher suite is not supported. Earlier versions returned a plain SHA-256 of the
// encoding.
func (kp *KeyPackage) Hash() []byte {
	hashFn := kp.CipherSuite.HashFunction()
	if hashFn == nil {
		return nil
	}
	return ciphersuite.MakeKeyPackageRef(kp.Marshal(), hashFn).AsSlice()
}

// unmarshalExtensionList parses an Extensions<V> vector (RFC 9420 §7.2 and §13.4): a sequence of
// (extension_type, extension_data<V>) entries. Every entry must decode completely. A malformed or
// truncated entry is an error, and the list is never returned shorter than the encoding.
func unmarshalExtensionList(data []byte) ([]Extension, error) {
	var exts []Extension
	r := tls.NewReader(data)
	for r.Remaining() > 0 {
		extType, err := r.ReadUint16()
		if err != nil {
			return nil, fmt.Errorf("reading extension_type: %w", err)
		}
		extData, err := r.ReadVLBytes()
		if err != nil {
			return nil, fmt.Errorf("reading extension_data: %w", err)
		}
		exts = append(exts, Extension{Type: mlsext.ExtensionType(extType), Data: extData})
	}

	return exts, nil
}

// UnmarshalKeyPackage parses a KeyPackage from TLS format.
func UnmarshalKeyPackage(data []byte) (*KeyPackage, error) {
	buf := tls.NewReader(data)

	protocolVersion, err := buf.ReadUint16()
	if err != nil {
		return nil, fmt.Errorf("reading protocol_version: %w", err)
	}

	cipherSuite, err := buf.ReadUint16()
	if err != nil {
		return nil, fmt.Errorf("reading cipher_suite: %w", err)
	}
	// RFC 9420 §10: a KeyPackage names a cipher suite that the client supports.
	if !CipherSuite(cipherSuite).IsSupported() {
		return nil, fmt.Errorf("%w: 0x%04x", ciphersuite.ErrUnsupportedSuite, cipherSuite)
	}

	initKey, err := buf.ReadVLBytes()
	if err != nil {
		return nil, fmt.Errorf("reading init_key: %w", err)
	}

	leafNode, err := unmarshalLeafNodeFromReader(buf)
	if err != nil {
		return nil, fmt.Errorf("parsing LeafNode: %w", err)
	}

	// Extensions<V>
	extBytes, err := buf.ReadVLBytes()
	if err != nil {
		return nil, fmt.Errorf("reading extensions: %w", err)
	}
	exts, err := unmarshalExtensionList(extBytes)
	if err != nil {
		return nil, fmt.Errorf("parsing extensions: %w", err)
	}

	signature, err := buf.ReadVLBytes()
	if err != nil {
		return nil, fmt.Errorf("reading signature: %w", err)
	}

	// Bytes after signature are not part of KeyPackage (RFC 9420 §2.1).
	if buf.Remaining() != 0 {
		return nil, fmt.Errorf("trailing bytes after KeyPackage: %d", buf.Remaining())
	}

	return &KeyPackage{
		ProtocolVersion: ProtocolVersion(protocolVersion),
		CipherSuite:     CipherSuite(cipherSuite),
		InitKey:         initKey,
		LeafNode:        leafNode,
		Extensions:      exts,
		Signature:       signature,
		Raw:             append([]byte(nil), data...),
	}, nil
}

// UnmarshalLeafNode parses a LeafNode from TLS format.
func UnmarshalLeafNode(data []byte) (*LeafNode, error) {
	buf := tls.NewReader(data)
	leafNode, err := unmarshalLeafNodeFromReader(buf)
	if err != nil {
		return nil, err
	}

	// Bytes after the LeafNode are not part of it (RFC 9420 §2.1).
	if buf.Remaining() != 0 {
		return nil, fmt.Errorf("trailing bytes after LeafNode: %d", buf.Remaining())
	}

	return leafNode, nil
}

// UnmarshalLeafNodeFromReader parses a LeafNode inline from r, advancing r's position.
func UnmarshalLeafNodeFromReader(r *tls.Reader) (*LeafNode, error) {
	return unmarshalLeafNodeFromReader(r)
}

// UnmarshalKeyPackageFromReader parses a KeyPackage inline from r, advancing r's position.
func UnmarshalKeyPackageFromReader(r *tls.Reader) (*KeyPackage, error) {
	startPos := r.Position()

	protocolVersion, err := r.ReadUint16()
	if err != nil {
		return nil, fmt.Errorf("reading protocol_version: %w", err)
	}
	cipherSuite, err := r.ReadUint16()
	if err != nil {
		return nil, fmt.Errorf("reading cipher_suite: %w", err)
	}
	// RFC 9420 §10: a KeyPackage names a cipher suite that the client supports.
	if !CipherSuite(cipherSuite).IsSupported() {
		return nil, fmt.Errorf("%w: 0x%04x", ciphersuite.ErrUnsupportedSuite, cipherSuite)
	}
	initKey, err := r.ReadVLBytes()
	if err != nil {
		return nil, fmt.Errorf("reading init_key: %w", err)
	}
	leafNode, err := unmarshalLeafNodeFromReader(r)
	if err != nil {
		return nil, fmt.Errorf("parsing LeafNode: %w", err)
	}
	extBytes, err := r.ReadVLBytes()
	if err != nil {
		return nil, fmt.Errorf("reading extensions: %w", err)
	}
	exts, err := unmarshalExtensionList(extBytes)
	if err != nil {
		return nil, fmt.Errorf("parsing extensions: %w", err)
	}
	signature, err := r.ReadVLBytes()
	if err != nil {
		return nil, fmt.Errorf("reading signature: %w", err)
	}

	endPos := r.Position()
	// Re-read the parsed bytes to store as Raw.
	r.SetPosition(startPos)
	rawBytes, _ := r.ReadBytes(endPos - startPos)

	return &KeyPackage{
		ProtocolVersion: ProtocolVersion(protocolVersion),
		CipherSuite:     CipherSuite(cipherSuite),
		InitKey:         initKey,
		LeafNode:        leafNode,
		Extensions:      exts,
		Signature:       signature,
		Raw:             rawBytes,
	}, nil
}

func unmarshalLeafNodeFromReader(buf *tls.Reader) (*LeafNode, error) {
	leafNode := &LeafNode{}

	encKey, err := buf.ReadVLBytes()
	if err != nil {
		return nil, fmt.Errorf("reading encryption_key: %w", err)
	}
	leafNode.EncryptionKey = encKey

	sigKeyBytes, err := buf.ReadVLBytes()
	if err != nil {
		return nil, fmt.Errorf("reading signature_key: %w", err)
	}
	leafNode.SignatureKeyBytes = append([]byte(nil), sigKeyBytes...)
	// Detect ECDSA P-256 keys by wire format: uncompressed SEC 1 point
	// 0x04 || X || Y = 65 bytes (ciphersuite.P256UncompressedKeySize, RFC 5480 §2.2).
	// Ed25519 keys are 32 bytes and never start with 0x04.
	if len(sigKeyBytes) == ciphersuite.P256UncompressedKeySize && sigKeyBytes[0] == 0x04 {
		pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), sigKeyBytes)
		if err != nil {
			return nil, fmt.Errorf("parsing P-256 signature_key: %w", err)
		}
		leafNode.SignatureKey = pub
	}

	cred, err := credentials.UnmarshalCredentialFromReader(buf)
	if err != nil {
		return nil, fmt.Errorf("reading credential: %w", err)
	}
	leafNode.Credential = cred
	if cred != nil {
		leafNode.CredentialBytes = cred.Marshal()
	}

	caps, err := UnmarshalCapabilities(buf)
	if err != nil {
		return nil, fmt.Errorf("reading capabilities: %w", err)
	}
	leafNode.Capabilities = caps

	source, err := buf.ReadUint8()
	if err != nil {
		return nil, fmt.Errorf("reading leaf_node_source: %w", err)
	}
	leafNode.LeafNodeSource = source

	switch leafNode.LeafNodeSource {
	case 1:
		notBefore, err := buf.ReadUint64()
		if err != nil {
			return nil, fmt.Errorf("reading not_before: %w", err)
		}
		notAfter, err := buf.ReadUint64()
		if err != nil {
			return nil, fmt.Errorf("reading not_after: %w", err)
		}
		leafNode.Lifetime = &LeafNodeLifetime{NotBefore: notBefore, NotAfter: notAfter}
	case 2:
	case 3:
		parentHash, err := buf.ReadVLBytes()
		if err != nil {
			return nil, fmt.Errorf("reading parent_hash: %w", err)
		}
		leafNode.ParentHash = parentHash
	default:
		// RFC 9420 §7.2: the content that follows depends on leaf_node_source, so a value other than
		// key_package, update or commit cannot be parsed. It used to be read as key_package.
		return nil, fmt.Errorf("unknown leaf_node_source %d", leafNode.LeafNodeSource)
	}

	extBytes, err := buf.ReadVLBytes()
	if err != nil {
		return nil, fmt.Errorf("reading extensions: %w", err)
	}
	leafNode.Extensions, err = unmarshalExtensionList(extBytes)
	if err != nil {
		return nil, fmt.Errorf("parsing extensions: %w", err)
	}

	signature, err := buf.ReadVLBytes()
	if err != nil {
		return nil, fmt.Errorf("reading signature: %w", err)
	}
	leafNode.Signature = signature

	return leafNode, nil
}

// UnmarshalCapabilities parses LeafNodeCapabilities from TLS format.
func UnmarshalCapabilities(buf *tls.Reader) (*Capabilities, error) {
	caps := &Capabilities{}

	// protocol_versions<V>
	verBytes, verReadErr := buf.ReadVLBytes()
	if verReadErr != nil {
		return nil, verReadErr
	}
	verReader := tls.NewReader(verBytes)
	for verReader.Remaining() > 0 {
		v, verErr := verReader.ReadUint16()
		if verErr != nil {
			return nil, fmt.Errorf("reading protocol_version: %w", verErr)
		}
		caps.ProtocolVersions = append(caps.ProtocolVersions, ProtocolVersion(v))
	}

	// cipher_suites<V>
	csBytes, csReadErr := buf.ReadVLBytes()
	if csReadErr != nil {
		return nil, csReadErr
	}
	csReader := tls.NewReader(csBytes)
	for csReader.Remaining() > 0 {
		cs, csErr := csReader.ReadUint16()
		if csErr != nil {
			return nil, fmt.Errorf("reading cipher_suite: %w", csErr)
		}
		caps.CipherSuites = append(caps.CipherSuites, CipherSuite(cs))
	}

	// extensions<V>
	extBytes, extReadErr := buf.ReadVLBytes()
	if extReadErr != nil {
		return nil, extReadErr
	}
	extReader := tls.NewReader(extBytes)
	for extReader.Remaining() > 0 {
		e, extLoopErr := extReader.ReadUint16()
		if extLoopErr != nil {
			return nil, fmt.Errorf("reading extension_type: %w", extLoopErr)
		}
		caps.Extensions = append(caps.Extensions, e)
	}

	// proposals<V>
	propBytes, propReadErr := buf.ReadVLBytes()
	if propReadErr != nil {
		return nil, propReadErr
	}
	propReader := tls.NewReader(propBytes)
	for propReader.Remaining() > 0 {
		p, propErr := propReader.ReadUint16()
		if propErr != nil {
			return nil, fmt.Errorf("reading proposal_type: %w", propErr)
		}
		caps.Proposals = append(caps.Proposals, p)
	}

	// credentials<V>
	credBytes, credErr := buf.ReadVLBytes()
	if credErr != nil {
		return nil, credErr
	}
	credReader := tls.NewReader(credBytes)
	for credReader.Remaining() > 0 {
		c, readErr := credReader.ReadUint16()
		if readErr != nil {
			return nil, fmt.Errorf("reading credential_type: %w", readErr)
		}
		caps.Credentials = append(caps.Credentials, c)
	}

	//nolint:nilerr // False positive: credErr was already handled above
	return caps, nil
}

// Validate validates a KeyPackage according to MLS rules.
func (kp *KeyPackage) Validate() error {
	if kp.ProtocolVersion != MLS10 {
		return fmt.Errorf("unsupported protocol version: %d", kp.ProtocolVersion)
	}

	if !kp.CipherSuite.IsSupported() {
		return fmt.Errorf("unsupported cipher suite: %d", kp.CipherSuite)
	}

	if len(kp.InitKey) == 0 {
		return errors.New("init_key is empty")
	}

	if kp.LeafNode == nil {
		return errors.New("LeafNode is nil")
	}

	// RFC §10.1: leaf_node_source MUST be key_package (1) in a KeyPackage
	if kp.LeafNode.LeafNodeSource != 1 {
		return fmt.Errorf("leaf_node_source is %d, must be 1 (key_package) in a KeyPackage",
			kp.LeafNode.LeafNodeSource)
	}

	// RFC §10.1: init_key and encryption_key MUST be different (prevents key reuse)
	if bytes.Equal(kp.InitKey, kp.LeafNode.EncryptionKey) {
		return errors.New("init_key and encryption_key must be different (RFC §10.1)")
	}

	// RFC §5.1.1, §10.1: init_key and encryption_key are HPKE public keys of the cipher suite. A key
	// that does not parse would make the Welcome or every later UpdatePath that encrypts to it fail.
	curve := kp.CipherSuite.Curve()
	if curve == nil {
		return fmt.Errorf("unsupported cipher suite: %d", kp.CipherSuite)
	}
	if _, err := curve.NewPublicKey(kp.InitKey); err != nil {
		return fmt.Errorf("init_key is not a valid HPKE public key: %w", err)
	}
	if _, err := curve.NewPublicKey(kp.LeafNode.EncryptionKey); err != nil {
		return fmt.Errorf("encryption_key is not a valid HPKE public key: %w", err)
	}

	// RFC §10.1: "The cipher_suite of the KeyPackage MUST be supported by the
	// capabilities of the leaf_node." Reject if not listed.
	if kp.LeafNode.Capabilities != nil {
		if !slices.Contains(kp.LeafNode.Capabilities.CipherSuites, kp.CipherSuite) {
			return fmt.Errorf("cipher_suite %d not listed in LeafNode capabilities.cipher_suites (RFC §10.1)", kp.CipherSuite)
		}
	}

	if err := kp.LeafNode.Validate(); err != nil {
		return fmt.Errorf("LeafNode validation failed: %w", err)
	}

	// RFC 9420 §10: the extensions in KeyPackage.extensions MUST be included in leaf_node.capabilities.
	// The default extension types are not listed there (RFC 9420 §7.2), so they need no entry.
	if kp.LeafNode.Capabilities != nil {
		for _, ext := range kp.Extensions {
			t := uint16(ext.Type)
			if !isDefaultExtensionType(t) && !isGREASEValue(t) && !slices.Contains(kp.LeafNode.Capabilities.Extensions, t) {
				return fmt.Errorf("KeyPackage extension type 0x%04x not declared in leaf_node capabilities.extensions (RFC §10)",
					uint16(ext.Type))
			}
		}
	}

	return nil
}

// isGREASEValue reports whether t is one of the 15 GREASE values of RFC 9420 §13.5. A receiver ignores them, so
// an extension of a GREASE type is never rejected as undeclared: other implementations send KeyPackages with
// GREASE extensions that their capabilities do not list.
func isGREASEValue(t uint16) bool {
	return t>>8 == t&0xFF && t&0x0F == 0x0A && t>>12 <= 0xE
}

// isDefaultExtensionType reports whether t is one of the extension types that RFC 9420 §7.2 treats as
// supported by every client, so that capabilities does not list it.
func isDefaultExtensionType(t uint16) bool {
	return t >= 0x0001 && t <= 0x0005
}

// Validate validates a LeafNode.
func (ln *LeafNode) Validate() error {
	if len(ln.EncryptionKey) == 0 {
		return errors.New("encryption_key is empty")
	}

	if ln.SignatureKey == nil && len(ln.SignatureKeyBytes) == 0 {
		return errors.New("signature_key is nil")
	}

	if ln.Credential == nil {
		return errors.New("credential is nil")
	}

	if err := ln.Credential.Validate(); err != nil {
		return fmt.Errorf("credential validation failed: %w", err)
	}

	// RFC 9420 §7.2: the credential type used in the LeafNode MUST be included in capabilities.credentials.
	if ln.Capabilities != nil && !slices.Contains(ln.Capabilities.Credentials, uint16(ln.Credential.CredentialType)) {
		return fmt.Errorf("credential type %d not listed in capabilities.credentials (RFC §7.2)", ln.Credential.CredentialType)
	}

	// RFC §7.3: every extension in LeafNode.extensions MUST be declared in capabilities.extensions
	if ln.Capabilities != nil {
		for _, ext := range ln.Extensions {
			if !isGREASEValue(uint16(ext.Type)) && !slices.Contains(ln.Capabilities.Extensions, uint16(ext.Type)) {
				return fmt.Errorf("extension type 0x%04x not declared in capabilities.extensions (RFC §7.3)",
					ext.Type)
			}
		}
	}

	return nil
}

// MarshalTBS serializes the KeyPackage TBS (To Be Signed) - public version.
// RFC 9420 §10.1: KeyPackageTBS = (version, cipher_suite, init_key, leaf_node, extensions)
func (kp *KeyPackage) MarshalTBS() []byte {
	return kp.marshalTBS()
}

// Verify verifies the KeyPackage signature.
// RFC 9420 §10.1, §12.2: VerifyWithLabel(LeafNode.SignatureKey, "KeyPackageTBS", tbs, signature)
func (kp *KeyPackage) Verify(cs ciphersuite.CipherSuite) error {
	if kp.LeafNode == nil || (kp.LeafNode.SignatureKey == nil && len(kp.LeafNode.SignatureKeyBytes) == 0) {
		return errors.New("keypackage: missing leaf node or signature key")
	}
	if kp.LeafNode.Credential == nil {
		return errors.New("keypackage: missing credential")
	}

	// Serialize TBS
	tbs := kp.marshalTBS()

	// Get signature public key bytes
	var pubKeyBytes []byte
	if len(kp.LeafNode.SignatureKeyBytes) > 0 {
		pubKeyBytes = kp.LeafNode.SignatureKeyBytes
	} else {
		// Use treesync.MarshalSignatureKey to ensure correct padding to 32 bytes per coordinate.
		pubKeyBytes = treesync.MarshalSignatureKey(kp.LeafNode.SignatureKey)
	}

	// Create MLS public key
	pk := ciphersuite.NewMLSSignaturePublicKey(pubKeyBytes, cs.SignatureScheme())

	// Verify signature
	sig := ciphersuite.NewSignature(kp.Signature)
	if err := ciphersuite.VerifyWithLabel(pk, "KeyPackageTBS", tbs, sig); err != nil {
		return fmt.Errorf("keypackage: signature verification failed: %w", err)
	}

	return nil
}

// marshalP256PublicKey serializes a P-256 public key as an uncompressed point
// (0x04 || X || Y) with X and Y padded to 32 bytes each (RFC 9420 §7.2).
func marshalP256PublicKey(key *ecdsa.PublicKey) []byte {
	if key == nil {
		return nil
	}
	// Use crypto/ecdh for uncompressed 65-byte P-256 point (avoids deprecated .X/.Y access).
	ecdhKey, err := key.ECDH()
	if err != nil {
		return nil
	}
	return ecdhKey.Bytes()
}

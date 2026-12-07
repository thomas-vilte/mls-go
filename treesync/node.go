package treesync

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"errors"
	"fmt"
	"time"

	"github.com/thomas-vilte/mls-go/ciphersuite"
	"github.com/thomas-vilte/mls-go/credentials"
	"github.com/thomas-vilte/mls-go/internal/tls"
)

// Marshal serializes LeafNodeData to TLS format (RFC 9420 §7.2).
func (l *LeafNodeData) Marshal() []byte {
	buf := tls.NewWriter()

	// TBS portion
	buf.WriteRaw(l.MarshalTBS())

	// Signature
	buf.WriteVLBytes(l.Signature)

	return buf.Bytes()
}

// MarshalTBS serializes the To-Be-Signed portion of LeafNode (RFC 9420 §7.2).
// Field order per RFC: encryption_key, signature_key, credential, capabilities,
// leaf_node_source, conditional(lifetime|parent_hash), extensions.
func (l *LeafNodeData) MarshalTBS() []byte {
	buf := tls.NewWriter()

	// HPKEPublicKey encryption_key<V>
	buf.WriteVLBytes(l.EncryptionKey)

	// SignaturePublicKey signature_key<V>
	buf.WriteVLBytes(l.marshalSignatureKey())

	// Credential credential (inline struct, no outer VL wrapper)
	// RFC 9420 §5.3: credential_type (uint16) + body. Type 0 (RESERVED, §17.5) is the nil
	// placeholder; the parsers reject it, so a leaf without a credential is not decodable.
	if l.Credential != nil {
		buf.WriteRaw(l.Credential.Marshal())
	} else {
		buf.WriteUint16(0)    // credential_type = 0 (reserved, nil placeholder)
		buf.WriteVLBytes(nil) // empty body
	}

	// Capabilities capabilities (inline struct, each field is VL-prefixed internally)
	caps := l.Capabilities
	if caps == nil {
		caps = &LeafNodeCapabilities{}
	}
	caps.Marshal(buf)

	// LeafNodeSource leaf_node_source
	buf.WriteUint8(l.LeafNodeSource)

	// Conditional on source (RFC 9420 §7.2)
	switch l.LeafNodeSource {
	case 1: // key_package: Lifetime { not_before, not_after }
		if l.Lifetime != nil {
			buf.WriteUint64(l.Lifetime.NotBefore)
			buf.WriteUint64(l.Lifetime.NotAfter)
		} else {
			buf.WriteUint64(0)
			buf.WriteUint64(0)
		}
	case 2: // update: nothing
	case 3: // commit: parent_hash<V>
		buf.WriteVLBytes(l.ParentHash)
	default:
		// treat as key_package
		if l.Lifetime != nil {
			buf.WriteUint64(l.Lifetime.NotBefore)
			buf.WriteUint64(l.Lifetime.NotAfter)
		} else {
			buf.WriteUint64(0)
			buf.WriteUint64(0)
		}
	}

	// Extension extensions<V>
	extBuf := tls.NewWriter()
	for _, extData := range l.Extensions {
		extBuf.WriteRaw(extData)
	}
	buf.WriteVLBytes(extBuf.Bytes())

	return buf.Bytes()
}

// Marshal serializes LeafNodeCapabilities to TLS format.
func (c *LeafNodeCapabilities) Marshal(buf *tls.Writer) {
	verBuf := tls.NewWriter()
	for _, v := range c.ProtocolVersions {
		verBuf.WriteUint16(v)
	}
	buf.WriteVLBytes(verBuf.Bytes())

	csBuf := tls.NewWriter()
	for _, cs := range c.CipherSuites {
		csBuf.WriteUint16(cs)
	}
	buf.WriteVLBytes(csBuf.Bytes())

	extBuf := tls.NewWriter()
	for _, e := range c.Extensions {
		extBuf.WriteUint16(e)
	}
	buf.WriteVLBytes(extBuf.Bytes())

	propBuf := tls.NewWriter()
	for _, p := range c.Proposals {
		propBuf.WriteUint16(p)
	}
	buf.WriteVLBytes(propBuf.Bytes())

	credBuf := tls.NewWriter()
	for _, c := range c.Credentials {
		credBuf.WriteUint16(c)
	}
	buf.WriteVLBytes(credBuf.Bytes())
}

// UnmarshalLeafNodeData deserializes a LeafNodeData from TLS format (RFC 9420 §7.2).
func UnmarshalLeafNodeData(data []byte) (*LeafNodeData, error) {
	r := tls.NewReader(data)
	return UnmarshalLeafNodeDataFromReader(r)
}

// UnmarshalLeafNodeDataFromReader deserializes a LeafNodeData from a TLS reader.
// Reads in RFC 9420 §7.2 field order: encryption_key, signature_key, credential,
// capabilities, leaf_node_source, conditional(lifetime|parent_hash), extensions, signature.
func UnmarshalLeafNodeDataFromReader(r *tls.Reader) (*LeafNodeData, error) {
	l := &LeafNodeData{}
	var err error

	// encryption_key<V>
	l.EncryptionKey, err = r.ReadVLBytes()
	if err != nil {
		return nil, err
	}

	// signature_key<V>
	sigKeyBytes, err := r.ReadVLBytes()
	if err != nil {
		return nil, err
	}
	l.SignatureKeyRaw = append([]byte(nil), sigKeyBytes...)
	// Heuristic detection of ECDSA P-256 keys by wire format (RFC 9420 §5.1.2):
	// uncompressed SEC 1 point = 0x04 || 32-byte X || 32-byte Y = 65 bytes total.
	// Ed25519 keys are always 32 bytes and never start with 0x04.
	// cs.SignatureKeyLength() returns 65 for ECDSA-P256, 32 for Ed25519.
	if len(sigKeyBytes) == ciphersuite.P256UncompressedKeySize && sigKeyBytes[0] == 0x04 {
		l.SignatureKey, err = ecdsa.ParseUncompressedPublicKey(elliptic.P256(), sigKeyBytes)
		if err != nil {
			return nil, fmt.Errorf("parsing P-256 signature_key: %w", err)
		}
	}

	// Credential (inline struct)
	l.Credential, err = credentials.UnmarshalCredentialFromReader(r)
	if err != nil {
		return nil, err
	}

	// Capabilities (inline struct)
	l.Capabilities, err = UnmarshalCapabilities(r)
	if err != nil {
		return nil, err
	}

	// leaf_node_source
	l.LeafNodeSource, err = r.ReadUint8()
	if err != nil {
		return nil, err
	}

	// Conditional on source
	switch l.LeafNodeSource {
	case 1: // key_package: Lifetime
		nb, err := r.ReadUint64()
		if err != nil {
			return nil, err
		}
		na, err := r.ReadUint64()
		if err != nil {
			return nil, err
		}
		l.Lifetime = &LeafNodeLifetime{NotBefore: nb, NotAfter: na}
	case 2: // update: nothing
	case 3: // commit: parent_hash<V>
		l.ParentHash, err = r.ReadVLBytes()
		if err != nil {
			return nil, err
		}
	default:
		// RFC 9420 §7.2: the content that follows depends on leaf_node_source, so a value other than
		// key_package, update or commit cannot be parsed. It used to be read as key_package.
		return nil, fmt.Errorf("unknown leaf_node_source %d", l.LeafNodeSource)
	}

	// extensions<V>: VL-prefixed vector of Extension structs (RFC 9420 §7.2).
	// Each Extension encodes as: extension_type(u16) || extension_data<V>.
	// Parse into separate raw-encoded entries so callers can look up by type.
	extsData, err := r.ReadVLBytes()
	if err != nil {
		return nil, err
	}
	extsReader := tls.NewReader(extsData)
	for extsReader.Remaining() > 0 {
		extType, err := extsReader.ReadUint16()
		if err != nil {
			return nil, fmt.Errorf("reading extension_type: %w", err)
		}
		extBody, err := extsReader.ReadVLBytes()
		if err != nil {
			return nil, fmt.Errorf("reading extension_data: %w", err)
		}
		// Re-encode as type(u16) || data<V> for lossless round-trip storage.
		extBuf := tls.NewWriter()
		extBuf.WriteUint16(extType)
		extBuf.WriteVLBytes(extBody)
		l.Extensions = append(l.Extensions, extBuf.Bytes())
	}

	// signature<V>
	l.Signature, err = r.ReadVLBytes()
	if err != nil {
		return nil, err
	}

	return l, nil
}

// UnmarshalCapabilities deserializes capabilities.
// Format: protocol_versions<V> || cipher_suites<V> || extensions<V> || proposals<V> || credentials<V>
// Note: In test vectors, capabilities are NOT VL-prefixed as a whole.
func UnmarshalCapabilities(r *tls.Reader) (*LeafNodeCapabilities, error) {
	c := &LeafNodeCapabilities{}

	// ProtocolVersions<V>
	versData, err := r.ReadVLBytes()
	if err != nil {
		return nil, err
	}
	versReader := tls.NewReader(versData)
	for versReader.Remaining() > 0 {
		v, err := versReader.ReadUint16()
		if err != nil {
			return nil, err
		}
		c.ProtocolVersions = append(c.ProtocolVersions, v)
	}

	// CipherSuites<V>
	csData, err := r.ReadVLBytes()
	if err != nil {
		return nil, err
	}
	csReader := tls.NewReader(csData)
	for csReader.Remaining() > 0 {
		cs, err := csReader.ReadUint16()
		if err != nil {
			return nil, err
		}
		c.CipherSuites = append(c.CipherSuites, cs)
	}

	// Extensions<V>
	extsData, err := r.ReadVLBytes()
	if err != nil {
		return nil, err
	}
	extsReader := tls.NewReader(extsData)
	for extsReader.Remaining() > 0 {
		e, err := extsReader.ReadUint16()
		if err != nil {
			return nil, err
		}
		c.Extensions = append(c.Extensions, e)
	}

	// Proposals<V>
	propsData, err := r.ReadVLBytes()
	if err != nil {
		return nil, err
	}
	propsReader := tls.NewReader(propsData)
	for propsReader.Remaining() > 0 {
		p, err := propsReader.ReadUint16()
		if err != nil {
			return nil, err
		}
		c.Proposals = append(c.Proposals, p)
	}

	// Credentials<V>
	credsData, err := r.ReadVLBytes()
	if err != nil {
		return nil, err
	}
	credsReader := tls.NewReader(credsData)
	for credsReader.Remaining() > 0 {
		cr, err := credsReader.ReadUint16()
		if err != nil {
			return nil, err
		}
		c.Credentials = append(c.Credentials, cr)
	}

	return c, nil
}

// Hash computes the hash of a LeafNode.
func (l *LeafNodeData) Hash() []byte {
	data := l.Marshal()
	hash := sha256.Sum256(data)
	return hash[:]
}

// Validate validates a LeafNode according to RFC 9420 §7.3.
func (l *LeafNodeData) Validate() error {
	if len(l.EncryptionKey) == 0 {
		return errors.New("encryption_key is empty")
	}

	if l.SignatureKey == nil && len(l.SignatureKeyRaw) == 0 {
		return errors.New("signature_key is nil")
	}

	if l.Credential == nil {
		return errors.New("credential is nil")
	}

	if err := l.Credential.Validate(); err != nil {
		return err
	}

	if l.Capabilities == nil {
		return errors.New("capabilities is nil")
	}

	if l.Lifetime != nil && (l.Lifetime.NotBefore != 0 || l.Lifetime.NotAfter != 0) {
		now := uint64(time.Now().Unix())
		if now < l.Lifetime.NotBefore {
			return fmt.Errorf("leaf node not yet valid (not_before=%d, now=%d)", l.Lifetime.NotBefore, now)
		}
		if l.Lifetime.NotAfter != 0 && now > l.Lifetime.NotAfter {
			return fmt.Errorf("leaf node expired (not_after=%d, now=%d)", l.Lifetime.NotAfter, now)
		}
	}

	if len(l.Signature) == 0 {
		return errors.New("signature is empty")
	}

	return nil
}

// MarshalTBSWithContext serializes the LeafNodeTBS including group context.
// RFC §7.2: for source=update and source=commit, the TBS appends group_id<V> + leaf_index(u32).
func (l *LeafNodeData) MarshalTBSWithContext(groupID []byte, leafIndex uint32) []byte {
	buf := tls.NewWriter()
	buf.WriteRaw(l.MarshalTBS())
	if l.LeafNodeSource == 2 || l.LeafNodeSource == 3 { // update or commit
		buf.WriteVLBytes(groupID)
		buf.WriteUint32(leafIndex)
	}
	return buf.Bytes()
}

// Verify verifies the LeafNode signature (RFC 9420 §7.3).
// For source=key_package only (no group context needed).
func (l *LeafNodeData) Verify(cs ciphersuite.CipherSuite) error {
	return l.VerifyWithContext(cs, nil, 0)
}

// VerifyWithContext verifies the LeafNode signature including group context.
// RFC §7.2: for source=update and source=commit, the TBS appends group_id<V> + leaf_index(u32).
func (l *LeafNodeData) VerifyWithContext(cs ciphersuite.CipherSuite, groupID []byte, leafIndex uint32) error {
	tbs := l.MarshalTBSWithContext(groupID, leafIndex)
	pubKeyBytes := l.marshalSignatureKey()
	pk := ciphersuite.NewMLSSignaturePublicKey(pubKeyBytes, cs.SignatureScheme())
	return ciphersuite.VerifyWithLabel(pk, "LeafNodeTBS", tbs, ciphersuite.NewSignature(l.Signature))
}

// SigKeyBytes returns the raw signature public key bytes,
// preferring SignatureKeyRaw when set (Ed25519), falling back to marshaling SignatureKey (ECDSA).
func (l *LeafNodeData) SigKeyBytes() []byte {
	if len(l.SignatureKeyRaw) > 0 {
		return l.SignatureKeyRaw
	}
	return MarshalSignatureKey(l.SignatureKey)
}

// MarshalSignatureKey marshals an ECDSA signature public key to bytes.
//
// Uses crypto/ecdh to get the uncompressed 65-byte P-256 point representation.
// This avoids deprecated .X/.Y field access and ensures consistent encoding.
//
// Parameters:
//   - key: ECDSA P-256 public key to marshal
//
// Returns the 65-byte uncompressed point format (0x04 || X || Y), or nil if marshaling fails.
func MarshalSignatureKey(key *ecdsa.PublicKey) []byte {
	if key == nil {
		return nil
	}
	// Use crypto/ecdh to get uncompressed 65-byte P-256 point (avoids deprecated .X/.Y access).
	ecdhKey, err := key.ECDH()
	if err != nil {
		return nil
	}
	return ecdhKey.Bytes()
}

func (l *LeafNodeData) marshalSignatureKey() []byte {
	if len(l.SignatureKeyRaw) > 0 {
		return append([]byte(nil), l.SignatureKeyRaw...)
	}
	return MarshalSignatureKey(l.SignatureKey)
}

// clone creates a deep copy of a node.
func (n Node) clone() Node {
	result := Node{
		State:          n.State,
		ParentHash:     append([]byte(nil), n.ParentHash...),
		UnmergedLeaves: make([]LeafIndex, len(n.UnmergedLeaves)),
	}

	if n.EncryptionKey != nil {
		result.EncryptionKey = n.EncryptionKey
	}

	copy(result.UnmergedLeaves, n.UnmergedLeaves)

	if n.LeafData != nil {
		result.LeafData = n.LeafData.clone()
	}

	return result
}

// clone creates a deep copy of LeafNodeData.
func (l *LeafNodeData) clone() *LeafNodeData {
	if l == nil {
		return nil
	}

	result := &LeafNodeData{
		EncryptionKey:   append([]byte(nil), l.EncryptionKey...),
		ParentHash:      append([]byte(nil), l.ParentHash...),
		Signature:       append([]byte(nil), l.Signature...),
		SignatureKeyRaw: append([]byte(nil), l.SignatureKeyRaw...),
		LeafNodeSource:  l.LeafNodeSource,
	}

	if l.Credential != nil {
		result.Credential = l.Credential
	}

	if l.SignatureKey != nil {
		result.SignatureKey = l.SignatureKey
	}

	if l.Capabilities != nil {
		result.Capabilities = l.Capabilities.clone()
	}

	if l.Lifetime != nil {
		result.Lifetime = &LeafNodeLifetime{
			NotBefore: l.Lifetime.NotBefore,
			NotAfter:  l.Lifetime.NotAfter,
		}
	}

	result.Extensions = make([][]byte, len(l.Extensions))
	for i := range l.Extensions {
		result.Extensions[i] = append([]byte(nil), l.Extensions[i]...)
	}

	return result
}

// Clone creates a public deep copy of LeafNodeData.
func (l *LeafNodeData) Clone() *LeafNodeData {
	return l.clone()
}

// clone creates a deep copy of LeafNodeCapabilities.
func (c *LeafNodeCapabilities) clone() *LeafNodeCapabilities {
	if c == nil {
		return nil
	}

	result := &LeafNodeCapabilities{
		ProtocolVersions: append([]uint16(nil), c.ProtocolVersions...),
		CipherSuites:     append([]uint16(nil), c.CipherSuites...),
		Extensions:       append([]uint16(nil), c.Extensions...),
		Proposals:        append([]uint16(nil), c.Proposals...),
		Credentials:      append([]uint16(nil), c.Credentials...),
	}

	return result
}

// Validate validates a node according to RFC 9420 §7.3.
//
// Parameters:
//   - index: Node index in the tree
//   - numLeaves: Total number of leaves (unused but kept for API compatibility)
//
// For leaf nodes (even indices):
//   - If State is Present, LeafData must not be nil
//
// For parent nodes (odd indices):
//   - If State is Present, EncryptionKey and ParentHash must not be nil
func (n Node) Validate(index NodeIndex, _ uint32) error {
	if index%2 == 0 {
		if n.State == NodeStatePresent && n.LeafData == nil {
			return errors.New("present leaf has nil LeafData")
		}
	} else {
		if n.State == NodeStatePresent {
			if n.EncryptionKey == nil {
				return errors.New("present parent has nil EncryptionKey")
			}
			if len(n.ParentHash) == 0 {
				return errors.New("present parent has empty ParentHash")
			}
		}
	}

	return nil
}

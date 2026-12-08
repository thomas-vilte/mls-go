package treesync

import (
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/thomas-vilte/mls-go/ciphersuite"
)

// validateEncryptionKey checks that encryption_key is an HPKE public key of the cipher suite (RFC
// 9420 §7.2). Checking the length alone let a leaf with a key that does not parse into the tree,
// and every later UpdatePath that encrypts to that leaf then failed.
func validateEncryptionKey(key []byte, cs ciphersuite.CipherSuite) error {
	if len(key) == 0 {
		return errors.New("encryption_key is empty")
	}
	if _, err := unmarshalPublicKey(key, cs); err != nil {
		return fmt.Errorf("encryption_key is not a valid HPKE public key: %w", err)
	}
	return nil
}

// validateOwnCredentialListed checks that the credential type of a LeafNode is listed in its
// capabilities.credentials, as RFC 9420 §7.2 requires. The caller has checked that the
// credential and the capabilities are present.
func validateOwnCredentialListed(leafData *LeafNodeData) error {
	ct := uint16(leafData.Credential.CredentialType)
	if slices.Contains(leafData.Capabilities.Credentials, ct) {
		return nil
	}
	return fmt.Errorf("credential type %d not listed in capabilities.credentials (RFC §7.2)", ct)
}

// isGREASEValue reports whether t is one of the 15 GREASE values of RFC 9420 §13.5, 0x0A0A to 0xEAEA.
// A receiver ignores them, so an extension of a GREASE type does not have to be listed in capabilities.
func isGREASEValue(t uint16) bool {
	return t>>8 == t&0xFF && t&0x0F == 0x0A && t>>12 <= 0xE
}

// ValidateLeafNodeSignature validates the signature on a LeafNode.
// Uses the RFC 9420 §7.2 "LeafNodeTBS" label and the cipher suite's
// signature scheme, supporting both ECDSA and Ed25519.
func ValidateLeafNodeSignature(
	leafData *LeafNodeData,
	signature []byte,
	cs ciphersuite.CipherSuite,
) error {
	if leafData.SignatureKey == nil && len(leafData.SignatureKeyRaw) == 0 {
		return errors.New("signature_key is nil")
	}

	if len(signature) == 0 {
		return errors.New("signature is empty")
	}

	tbs := leafData.MarshalTBSWithContext(nil, 0)
	pubKeyBytes := leafData.SigKeyBytes()
	pk := ciphersuite.NewMLSSignaturePublicKey(pubKeyBytes, cs.SignatureScheme())
	return ciphersuite.VerifyWithLabel(pk, "LeafNodeTBS", tbs, ciphersuite.NewSignature(signature))
}

// ValidateLeafNodeLifetime validates the lifetime of a LeafNode.
func ValidateLeafNodeLifetime(lifetime *LeafNodeLifetime) error {
	return ValidateLeafNodeLifetimeAt(lifetime, time.Now())
}

// ValidateLeafNodeLifetimeAt validates the lifetime of a LeafNode against a supplied time.
func ValidateLeafNodeLifetimeAt(lifetime *LeafNodeLifetime, now time.Time) error {
	if lifetime == nil {
		return nil
	}

	nowUnix := uint64(now.Unix())

	if nowUnix < lifetime.NotBefore {
		return fmt.Errorf("leaf node not yet valid (not_before: %d, now: %d)",
			lifetime.NotBefore, nowUnix)
	}

	if nowUnix > lifetime.NotAfter {
		return fmt.Errorf("leaf node expired (not_after: %d, now: %d)",
			lifetime.NotAfter, nowUnix)
	}

	return nil
}

// ValidateLeafNodeCapabilities validates that capabilities are well-formed.
func ValidateLeafNodeCapabilities(caps *LeafNodeCapabilities) error {
	if caps == nil {
		return errors.New("capabilities is nil")
	}

	if len(caps.ProtocolVersions) == 0 {
		return errors.New("protocol_versions is empty")
	}

	if len(caps.CipherSuites) == 0 {
		return errors.New("cipher_suites is empty")
	}

	if slices.Contains(caps.ProtocolVersions, 0) {
		return errors.New("invalid protocol version 0")
	}

	if slices.Contains(caps.CipherSuites, 0) {
		return errors.New("invalid cipher suite 0")
	}

	return nil
}

// ValidateLeafNodeStructureWithContext validates the structural properties of a
// LeafNode (key presence, credential, signature) with group context,
// but does NOT check the leaf lifetime or enforce capabilities constraints.
//
// Use this when validating existing group members' leaves (e.g. during Welcome
// processing), where:
//   - Expired lifetimes cannot be rejected (joiner cannot choose group membership)
//   - Capabilities constraints are already guaranteed by the tree hash check
//     (RFC §8.4.1 does not require capabilities re-validation during Welcome join)
//
// This function intentionally skips ValidateLeafNodeCapabilities to preserve
// interoperability with implementations that omit or leave empty non-mandatory
// capability fields (e.g. protocol_versions, cipher_suites).
func ValidateLeafNodeStructureWithContext(leafData *LeafNodeData, cs ciphersuite.CipherSuite, groupID []byte, leafIndex uint32) error {
	if leafData == nil {
		return errors.New("leaf node is nil")
	}
	if err := validateEncryptionKey(leafData.EncryptionKey, cs); err != nil {
		return err
	}
	if len(leafData.SigKeyBytes()) == 0 {
		return errors.New("signature_key is empty")
	}
	if leafData.Credential == nil {
		return errors.New("credential is nil")
	}
	if err := leafData.Credential.Validate(); err != nil {
		return fmt.Errorf("credential validation failed: %w", err)
	}
	// RFC §7.3: for X509 credentials, verify the certificate's public key matches
	// the LeafNode's signature_key to prevent key substitution attacks.
	if err := leafData.Credential.ValidateWithSignatureKey(leafData.SigKeyBytes()); err != nil {
		return fmt.Errorf("credential/signature_key mismatch: %w", err)
	}
	if err := leafData.VerifyWithContext(cs, groupID, leafIndex); err != nil {
		return fmt.Errorf("signature validation failed: %w", err)
	}
	return nil
}

// ValidateLeafNodeWithContext validates a LeafNode including a context-aware signature check. Use this for leaves with
// leaf_node_source == update (2) or commit (3), which include group_id and
// leaf_index in the signed TBS per RFC 9420 §7.2.
// For key_package leaves (source == 1), pass (nil, 0) or use ValidateLeafNode.
func ValidateLeafNodeWithContext(leafData *LeafNodeData, cs ciphersuite.CipherSuite, groupID []byte, leafIndex uint32) error {
	if leafData == nil {
		return errors.New("leaf node is nil")
	}
	if err := validateEncryptionKey(leafData.EncryptionKey, cs); err != nil {
		return err
	}
	if len(leafData.SigKeyBytes()) == 0 {
		return errors.New("signature_key is empty")
	}
	if leafData.Credential == nil {
		return errors.New("credential is nil")
	}
	if err := leafData.Credential.Validate(); err != nil {
		return fmt.Errorf("credential validation failed: %w", err)
	}
	// RFC §7.3: for X509 credentials, verify the certificate's public key matches
	// the LeafNode's signature_key to prevent key substitution attacks.
	if err := leafData.Credential.ValidateWithSignatureKey(leafData.SigKeyBytes()); err != nil {
		return fmt.Errorf("credential/signature_key mismatch: %w", err)
	}
	if err := ValidateLeafNodeCapabilities(leafData.Capabilities); err != nil {
		return fmt.Errorf("capabilities validation failed: %w", err)
	}
	if err := validateOwnCredentialListed(leafData); err != nil {
		return err
	}
	if err := ValidateLeafNodeLifetime(leafData.Lifetime); err != nil {
		return fmt.Errorf("lifetime validation failed: %w", err)
	}
	if err := leafData.VerifyWithContext(cs, groupID, leafIndex); err != nil {
		return fmt.Errorf("signature validation failed: %w", err)
	}
	return nil
}

// ValidateLeafNode validates a LeafNode.
func ValidateLeafNode(leafData *LeafNodeData, cs ciphersuite.CipherSuite) error {
	if leafData == nil {
		return errors.New("leaf node is nil")
	}

	if err := validateEncryptionKey(leafData.EncryptionKey, cs); err != nil {
		return err
	}

	// RFC §7.3: signature_key must be present. Use SigKeyBytes() to support both
	// ECDSA (SignatureKey parsed) and Ed25519 (SignatureKeyRaw only).
	if len(leafData.SigKeyBytes()) == 0 {
		return errors.New("signature_key is empty")
	}

	if leafData.Credential == nil {
		return errors.New("credential is nil")
	}

	if err := leafData.Credential.Validate(); err != nil {
		return fmt.Errorf("credential validation failed: %w", err)
	}

	// RFC §7.3: for X509 credentials, verify the certificate's public key matches
	// the LeafNode's signature_key to prevent key substitution attacks.
	if err := leafData.Credential.ValidateWithSignatureKey(leafData.SigKeyBytes()); err != nil {
		return fmt.Errorf("credential/signature_key mismatch: %w", err)
	}

	if err := ValidateLeafNodeCapabilities(leafData.Capabilities); err != nil {
		return fmt.Errorf("capabilities validation failed: %w", err)
	}

	if err := validateOwnCredentialListed(leafData); err != nil {
		return err
	}

	if err := ValidateLeafNodeLifetime(leafData.Lifetime); err != nil {
		return fmt.Errorf("lifetime validation failed: %w", err)
	}

	if err := ValidateLeafNodeSignature(leafData, leafData.Signature, cs); err != nil {
		return fmt.Errorf("signature validation failed: %w", err)
	}

	// RFC §7.3: every extension type in LeafNode.extensions MUST appear in capabilities.extensions.
	if leafData.Capabilities != nil {
		capExts := leafData.Capabilities.Extensions
		for _, extBytes := range leafData.Extensions {
			if len(extBytes) < 2 {
				return fmt.Errorf("extension entry too short (%d bytes)", len(extBytes))
			}
			extType := uint16(extBytes[0])<<8 | uint16(extBytes[1])
			// GREASE values are ignored by the receiver (RFC 9420 §13.5).
			found := isGREASEValue(extType) || slices.Contains(capExts, extType)
			if !found {
				return fmt.Errorf("extension type 0x%04x not declared in capabilities.extensions (RFC §7.3)", extType)
			}
		}
	}

	return nil
}

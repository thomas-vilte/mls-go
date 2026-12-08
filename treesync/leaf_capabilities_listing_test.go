package treesync

import (
	"crypto/ecdh"
	"crypto/rand"
	"strings"
	"testing"

	"github.com/thomas-vilte/mls-go/ciphersuite"
	"github.com/thomas-vilte/mls-go/credentials"
)

// newSignedKeyPackageLeaf returns a key_package leaf for cipher suite 1 that lists the basic credential
// type, after applying edit and signing the result.
func newSignedKeyPackageLeaf(t *testing.T, edit func(*LeafNodeData)) LeafNodeData {
	t.Helper()
	cs := ciphersuite.MLS128DHKEMX25519
	cred, sigPriv, err := credentials.GenerateCredentialWithKeyForCS([]byte("leaf"), cs)
	if err != nil {
		t.Fatalf("GenerateCredentialWithKeyForCS: %v", err)
	}
	encPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	leaf := LeafNodeData{
		Credential:      cred.Credential,
		SignatureKeyRaw: cred.SignatureKeyBytes,
		EncryptionKey:   encPriv.PublicKey().Bytes(),
		Capabilities: &LeafNodeCapabilities{
			ProtocolVersions: []uint16{1},
			CipherSuites:     []uint16{uint16(cs)},
			Credentials:      []uint16{uint16(credentials.BasicCredential)},
		},
		LeafNodeSource: 1,
	}
	edit(&leaf)
	sig, err := ciphersuite.SignWithLabel(sigPriv, "LeafNodeTBS", leaf.MarshalTBSWithContext(nil, 0))
	if err != nil {
		t.Fatalf("SignWithLabel: %v", err)
	}
	leaf.Signature = sig.AsSlice()
	return leaf
}

// TestLeafNodeValidatorsRequireTheLeafsOwnCredentialType checks that ValidateLeafNode and
// ValidateLeafNodeWithContext refuse a signed leaf whose capabilities.credentials does not list the type of
// its own credential (RFC 9420 §7.2).
func TestLeafNodeValidatorsRequireTheLeafsOwnCredentialType(t *testing.T) {
	cs := ciphersuite.MLS128DHKEMX25519
	validators := map[string]func(*LeafNodeData) error{
		"ValidateLeafNode": func(l *LeafNodeData) error { return ValidateLeafNode(l, cs) },
		"ValidateLeafNodeWithContext": func(l *LeafNodeData) error {
			return ValidateLeafNodeWithContext(l, cs, []byte("group"), 0)
		},
	}
	for name, validate := range validators {
		t.Run(name, func(t *testing.T) {
			listed := newSignedKeyPackageLeaf(t, func(*LeafNodeData) {})
			if err := validate(&listed); err != nil {
				t.Fatalf("leaf that lists its credential type: %v, want nil", err)
			}

			unlisted := newSignedKeyPackageLeaf(t, func(l *LeafNodeData) {
				l.Capabilities.Credentials = []uint16{uint16(credentials.X509Credential)}
			})
			err := validate(&unlisted)
			if err == nil || !strings.Contains(err.Error(), "not listed in capabilities.credentials") {
				t.Fatalf("leaf that does not list its credential type: %v, want the unlisted credential type error", err)
			}
		})
	}
}

// TestValidateLeafNodeAcceptsOnlyGREASEUnlistedExtensions checks that ValidateLeafNode lets an extension
// that capabilities.extensions does not list through only when its type is a GREASE value (RFC 9420 §7.2,
// §13.5).
func TestValidateLeafNodeAcceptsOnlyGREASEUnlistedExtensions(t *testing.T) {
	tests := []struct {
		name    string
		extType uint16
		wantErr bool
	}{
		{"first GREASE value", 0x0A0A, false},
		{"last GREASE value", 0xEAEA, false},
		{"0xFAFA is not GREASE", 0xFAFA, true},
		{"private type", 0xFF00, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			leaf := newSignedKeyPackageLeaf(t, func(l *LeafNodeData) {
				// extension_type, then empty extension_data.
				l.Extensions = [][]byte{{byte(tt.extType >> 8), byte(tt.extType), 0x00}}
			})

			err := ValidateLeafNode(&leaf, ciphersuite.MLS128DHKEMX25519)
			if tt.wantErr && (err == nil || !strings.Contains(err.Error(), "not declared in capabilities.extensions")) {
				t.Fatalf("ValidateLeafNode() = %v, want the undeclared extension error", err)
			}
			if !tt.wantErr && err != nil {
				t.Fatalf("ValidateLeafNode() = %v, want nil", err)
			}
		})
	}
}

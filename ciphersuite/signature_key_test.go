package ciphersuite

import (
	"bytes"
	"testing"
)

// TestSignatureSchemeValidatePublicKey checks that ValidatePublicKey accepts a key of each scheme in the
// encoding of signature_key and refuses keys of another scheme, points off the curve, keys of the wrong
// length and schemes this package cannot verify.
func TestSignatureSchemeValidatePublicKey(t *testing.T) {
	keyFor := func(cs CipherSuite) []byte {
		t.Helper()
		priv, err := GenerateSignaturePrivateKeyForCS(cs)
		if err != nil {
			t.Fatalf("GenerateSignaturePrivateKeyForCS(%v): %v", cs, err)
		}
		return priv.PublicKey().AsSlice()
	}
	p256, p521, ed := keyFor(MLS128DHKEMP256), keyFor(MLS256DHKEMP521AES256GCM), keyFor(MLS128DHKEMX25519)
	offCurve := bytes.Clone(p256)
	offCurve[len(offCurve)-1] ^= 0x01

	tests := []struct {
		name   string
		scheme SignatureScheme
		key    []byte
		ok     bool
	}{
		{"P-256 key", ECDSA_SECP256R1_SHA256, p256, true},
		{"P-521 key", ECDSA_SECP521R1_SHA512, p521, true},
		{"Ed25519 key", ED25519, ed, true},
		{"P-256 point off the curve", ECDSA_SECP256R1_SHA256, offCurve, false},
		{"truncated P-256 key", ECDSA_SECP256R1_SHA256, p256[:len(p256)-1], false},
		{"compressed P-256 point", ECDSA_SECP256R1_SHA256, append([]byte{0x02}, p256[1:33]...), false},
		{"P-521 key for P-256", ECDSA_SECP256R1_SHA256, p521, false},
		{"P-256 key for P-521", ECDSA_SECP521R1_SHA512, p256, false},
		{"Ed25519 key for P-256", ECDSA_SECP256R1_SHA256, ed, false},
		{"P-256 key for Ed25519", ED25519, p256, false},
		{"empty key", ED25519, nil, false},
		{"unsupported scheme", ED448, make([]byte, 57), false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.scheme.ValidatePublicKey(tt.key)
			if tt.ok && err != nil {
				t.Fatalf("ValidatePublicKey: %v", err)
			}
			if !tt.ok && err == nil {
				t.Fatal("ValidatePublicKey accepted the key")
			}
		})
	}
}

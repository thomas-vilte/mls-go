package treesync

import (
	"crypto/ecdh"
	"crypto/rand"
	"strings"
	"testing"

	"github.com/thomas-vilte/mls-go/ciphersuite"
)

// TestLeafNodeValidatorsRefuseAnEncryptionKeyThatIsNotAnHPKEPublicKey checks that the three leaf validators parse
// encryption_key with the curve of the cipher suite instead of only checking that it is not empty (RFC 9420 §7.2).
func TestLeafNodeValidatorsRefuseAnEncryptionKeyThatIsNotAnHPKEPublicKey(t *testing.T) {
	cs := ciphersuite.MLS128DHKEMP256
	groupID := []byte("group")
	validators := map[string]func(*LeafNodeData) error{
		"ValidateLeafNode": func(l *LeafNodeData) error { return ValidateLeafNode(l, cs) },
		"ValidateLeafNodeWithContext": func(l *LeafNodeData) error {
			return ValidateLeafNodeWithContext(l, cs, groupID, 0)
		},
		"ValidateLeafNodeStructureWithContext": func(l *LeafNodeData) error {
			return ValidateLeafNodeStructureWithContext(l, cs, groupID, 0)
		},
	}
	offCurve := append([]byte{0x04}, make([]byte, 64)...)
	realKey, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	for name, validate := range validators {
		t.Run(name, func(t *testing.T) {
			control := testLeaf(t, "control")
			control.EncryptionKey = realKey.PublicKey().Bytes()
			// The test leaf has no valid signature or lifetime, so the control only checks that a real key gets
			// past the encryption_key check.
			if err := validate(&control); err != nil && strings.Contains(err.Error(), "encryption_key") {
				t.Fatalf("a real P-256 encryption_key was refused: %v", err)
			}
			for keyName, key := range map[string][]byte{
				"too short":           {1, 2, 3, 4, 5},
				"point off the curve": offCurve,
			} {
				leaf := testLeaf(t, "leaf")
				leaf.EncryptionKey = key
				err := validate(&leaf)
				if err == nil || !strings.Contains(err.Error(), "not a valid HPKE public key") {
					t.Errorf("%s: got %v, want the invalid HPKE public key error", keyName, err)
				}
			}
		})
	}
}

package keypackages

import (
	"strings"
	"testing"
)

// TestKeyPackageValidateRefusesKeysThatAreNotHPKEPublicKeys checks that KeyPackage.Validate parses init_key and the
// encryption_key of the leaf as HPKE public keys of the cipher suite (RFC 9420 §5.1.1, §10.1). A key that does not
// parse would make the Welcome, or every later UpdatePath that encrypts to it, fail.
func TestKeyPackageValidateRefusesKeysThatAreNotHPKEPublicKeys(t *testing.T) {
	offCurve := append([]byte{0x04}, make([]byte, 64)...)
	for name, tc := range map[string]struct {
		mutate func(*KeyPackage, []byte)
		want   string
	}{
		"init_key":       {func(kp *KeyPackage, k []byte) { kp.InitKey = k }, "init_key is not a valid HPKE public key"},
		"encryption_key": {func(kp *KeyPackage, k []byte) { kp.LeafNode.EncryptionKey = k }, "encryption_key is not a valid HPKE public key"},
	} {
		for keyName, key := range map[string][]byte{"too short": {1, 2, 3, 4, 5}, "point off the curve": offCurve} {
			t.Run(name+"/"+keyName, func(t *testing.T) {
				kp := generateKP(t)
				tc.mutate(kp, key)
				err := kp.Validate()
				if err == nil || !strings.Contains(err.Error(), tc.want) {
					t.Fatalf("Validate: got %v, want %q", err, tc.want)
				}
			})
		}
	}
}

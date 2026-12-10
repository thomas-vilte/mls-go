package keypackages_test

import (
	"bytes"
	"testing"

	"github.com/thomas-vilte/mls-go/ciphersuite"
	"github.com/thomas-vilte/mls-go/credentials"
	"github.com/thomas-vilte/mls-go/keypackages"
)

// TestKeyPackageHashIsTheKeyPackageRef checks that KeyPackage.Hash is the KeyPackageRef of RFC 9420 §5.2,
// RefHash("MLS 1.0 KeyPackage Reference", KeyPackage) with the hash of the KeyPackage's cipher suite.
func TestKeyPackageHashIsTheKeyPackageRef(t *testing.T) {
	for _, cs := range []ciphersuite.CipherSuite{ciphersuite.MLS128DHKEMP256, ciphersuite.MLS256DHKEMP521AES256GCM} {
		cred, _, err := credentials.GenerateCredentialWithKey([]byte("alice"))
		if err != nil {
			t.Fatalf("GenerateCredentialWithKey: %v", err)
		}
		kp, _, err := keypackages.Generate(cred, cs)
		if err != nil {
			t.Fatalf("Generate(%v): %v", cs, err)
		}
		want := ciphersuite.MakeKeyPackageRef(kp.Marshal(), cs.HashFunction()).AsSlice()
		if got := kp.Hash(); !bytes.Equal(got, want) {
			t.Errorf("suite %v: Hash() = %x, want KeyPackageRef %x", cs, got, want)
		}
	}
}

// TestKeyPackageHashIsNilForAnUnsupportedCipherSuite checks that KeyPackage.Hash returns nil instead of a
// hash that no Welcome entry matches when the cipher suite is not supported.
func TestKeyPackageHashIsNilForAnUnsupportedCipherSuite(t *testing.T) {
	kp := &keypackages.KeyPackage{CipherSuite: ciphersuite.CipherSuite(0xFFFF)}
	if got := kp.Hash(); got != nil {
		t.Errorf("Hash() = %x, want nil", got)
	}
}

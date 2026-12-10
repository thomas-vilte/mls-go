package messages_test

import (
	"bytes"
	"testing"

	"github.com/thomas-vilte/mls-go/ciphersuite"
	"github.com/thomas-vilte/mls-go/credentials"
	"github.com/thomas-vilte/mls-go/group"
	"github.com/thomas-vilte/mls-go/keypackages"
	"github.com/thomas-vilte/mls-go/messages"
)

// TestKeyPackageRefFindsTheEntryOfAWelcome checks that KeyPackageRef and the deprecated HashKeyPackage
// compute the KeyPackageRef of RFC 9420 §5.2, so that FindSecret finds the entry of a Welcome that the group
// package built.
func TestKeyPackageRefFindsTheEntryOfAWelcome(t *testing.T) {
	cs := ciphersuite.MLS128DHKEMP256
	ac, _, err := credentials.GenerateCredentialWithKey([]byte("alice"))
	if err != nil {
		t.Fatal(err)
	}
	akp, apriv, err := keypackages.Generate(ac, cs)
	if err != nil {
		t.Fatal(err)
	}
	bc, _, err := credentials.GenerateCredentialWithKey([]byte("bob"))
	if err != nil {
		t.Fatal(err)
	}
	bkp, _, err := keypackages.Generate(bc, cs)
	if err != nil {
		t.Fatal(err)
	}
	gid, err := group.NewGroupIDRandom()
	if err != nil {
		t.Fatal(err)
	}
	g, err := group.NewGroup(gid, cs, akp, apriv)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := g.AddMember(bkp); err != nil {
		t.Fatal(err)
	}
	sig := ciphersuite.NewSignaturePrivateKey(apriv.SignatureKey)
	sc, err := g.Commit(sig, sig.PublicKey(), nil)
	if err != nil {
		t.Fatal(err)
	}
	js := sc.JoinerSecret()
	if err := g.MergeCommit(sc); err != nil {
		t.Fatal(err)
	}
	gw, err := g.CreateWelcomeWithOpts([]*keypackages.KeyPackage{bkp}, sig, group.WithJoinerSecret(js), group.WithStagedCommit(sc))
	if err != nil {
		t.Fatal(err)
	}
	w, err := messages.UnmarshalWelcome(gw.Marshal())
	if err != nil {
		t.Fatal(err)
	}

	if w.FindSecret(messages.KeyPackageRef(bkp.Marshal(), cs)) == nil {
		t.Errorf("FindSecret(KeyPackageRef(kp)) found no entry")
	}
	if w.FindSecret(messages.HashKeyPackage(bkp.Marshal())) == nil { //nolint:staticcheck // the deprecated helper must still match
		t.Errorf("FindSecret(HashKeyPackage(kp)) found no entry")
	}
	if !bytes.Equal(messages.KeyPackageRef(bkp.Marshal(), ciphersuite.MLS256DHKEMP521AES256GCM),
		ciphersuite.MakeKeyPackageRef(bkp.Marshal(), ciphersuite.MLS256DHKEMP521AES256GCM.HashFunction()).AsSlice()) {
		t.Errorf("KeyPackageRef does not use the hash of the given cipher suite")
	}
}

// TestKeyPackageRefIsNilForAnUnsupportedCipherSuite checks that KeyPackageRef and HashKeyPackage return nil
// instead of a hash when the cipher suite is not supported, and that HashKeyPackage does the same for bytes
// that are too short to name one.
func TestKeyPackageRefIsNilForAnUnsupportedCipherSuite(t *testing.T) {
	data := []byte("some serialized KeyPackage bytes")
	if got := messages.KeyPackageRef(data, ciphersuite.CipherSuite(0xFFFF)); got != nil {
		t.Errorf("KeyPackageRef(unsupported suite) = %x, want nil", got)
	}
	// version mls10 (1) and an unsupported cipher_suite lead the encoding of a KeyPackage.
	if got := messages.HashKeyPackage(append([]byte{0x00, 0x01, 0xFF, 0xFF}, data...)); got != nil { //nolint:staticcheck // deprecated helper
		t.Errorf("HashKeyPackage(unsupported suite) = %x, want nil", got)
	}
	if got := messages.HashKeyPackage([]byte{0x00, 0x01, 0x00}); got != nil { //nolint:staticcheck // deprecated helper
		t.Errorf("HashKeyPackage(3 bytes) = %x, want nil", got)
	}
}

package group

import (
	"bytes"
	"strings"
	"testing"

	"github.com/thomas-vilte/mls-go/ciphersuite"
	"github.com/thomas-vilte/mls-go/credentials"
	"github.com/thomas-vilte/mls-go/keypackages"
)

func TestNewGroup_DisagreeingKeyBytes(t *testing.T) {
	cred, _, err := credentials.GenerateCredentialWithKeyForCS([]byte("alice"), ciphersuite.MLS128DHKEMP256)
	if err != nil {
		t.Fatalf("GenerateCredentialWithKeyForCS: %v", err)
	}
	kp, privKeys, err := keypackages.Generate(cred, keypackages.MLS128DHKEMP256)
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}

	// Overwrite the raw form so it disagrees with the concrete key.
	privKeys.EncryptionKeyRaw = bytes.Repeat([]byte{0xff}, 32)

	_, err = NewGroup(NewGroupID([]byte("test-group")), ciphersuite.MLS128DHKEMP256, kp, privKeys)
	if err == nil {
		t.Fatal("expected error")
	}
	if !strings.Contains(err.Error(), "reading leaf encryption key") {
		t.Errorf("err = %v, want reading leaf encryption key", err)
	}
}

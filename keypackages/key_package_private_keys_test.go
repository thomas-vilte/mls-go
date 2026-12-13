package keypackages

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"strings"
	"testing"
)

func newX25519(t *testing.T) *ecdh.PrivateKey {
	t.Helper()
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	return k
}

func TestEncryptionKeyBytes_ConcreteOnly(t *testing.T) {
	priv := newX25519(t)
	k := &KeyPackagePrivateKeys{EncryptionKey: priv}
	got, err := k.EncryptionKeyBytes()
	if err != nil {
		t.Fatalf("EncryptionKeyBytes: %v", err)
	}
	if !bytes.Equal(got, priv.Bytes()) {
		t.Errorf("got %x, want %x", got, priv.Bytes())
	}
}

func TestEncryptionKeyBytes_RawOnly(t *testing.T) {
	raw := bytes.Repeat([]byte{0x42}, 32)
	k := &KeyPackagePrivateKeys{EncryptionKeyRaw: raw}
	got, err := k.EncryptionKeyBytes()
	if err != nil {
		t.Fatalf("EncryptionKeyBytes: %v", err)
	}
	if !bytes.Equal(got, raw) {
		t.Errorf("got %x, want %x", got, raw)
	}
}

func TestEncryptionKeyBytes_BothAgree(t *testing.T) {
	priv := newX25519(t)
	k := &KeyPackagePrivateKeys{EncryptionKey: priv, EncryptionKeyRaw: priv.Bytes()}
	got, err := k.EncryptionKeyBytes()
	if err != nil {
		t.Fatalf("EncryptionKeyBytes: %v", err)
	}
	if !bytes.Equal(got, priv.Bytes()) {
		t.Errorf("got %x, want %x", got, priv.Bytes())
	}
}

func TestEncryptionKeyBytes_BothDisagree(t *testing.T) {
	priv := newX25519(t)
	k := &KeyPackagePrivateKeys{
		EncryptionKey:    priv,
		EncryptionKeyRaw: bytes.Repeat([]byte{0xff}, 32),
	}
	_, err := k.EncryptionKeyBytes()
	if err == nil {
		t.Fatal("expected error")
	}
	if !strings.Contains(err.Error(), "EncryptionKey") {
		t.Errorf("error does not name the field: %v", err)
	}
}

func TestEncryptionKeyBytes_Neither(t *testing.T) {
	k := &KeyPackagePrivateKeys{}
	got, err := k.EncryptionKeyBytes()
	if err != nil {
		t.Fatalf("EncryptionKeyBytes: %v", err)
	}
	if got != nil {
		t.Errorf("got %x, want nil", got)
	}
}

func TestEncryptionKeyBytes_DoesNotAliasConcrete(t *testing.T) {
	priv := newX25519(t)
	orig := priv.Bytes()
	k := &KeyPackagePrivateKeys{EncryptionKey: priv}
	got, err := k.EncryptionKeyBytes()
	if err != nil {
		t.Fatalf("EncryptionKeyBytes: %v", err)
	}
	got[0] ^= 0xff
	if !bytes.Equal(priv.Bytes(), orig) {
		t.Error("mutating the returned slice changed the concrete key")
	}
}

func TestEncryptionKeyBytes_DoesNotAliasRaw(t *testing.T) {
	raw := bytes.Repeat([]byte{0x42}, 32)
	snapshot := bytes.Clone(raw)
	k := &KeyPackagePrivateKeys{EncryptionKeyRaw: raw}
	got, err := k.EncryptionKeyBytes()
	if err != nil {
		t.Fatalf("EncryptionKeyBytes: %v", err)
	}
	got[0] ^= 0xff
	if !bytes.Equal(k.EncryptionKeyRaw, snapshot) {
		t.Error("mutating the returned slice changed the raw field")
	}
}

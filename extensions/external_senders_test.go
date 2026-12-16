package extensions_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"strings"
	"testing"

	"github.com/thomas-vilte/mls-go/credentials"
	"github.com/thomas-vilte/mls-go/extensions"
	"github.com/thomas-vilte/mls-go/internal/tls"
)

// generateTestCredential creates a test credential.
func generateTestCredential(t *testing.T) *credentials.Credential {
	t.Helper()
	return credentials.NewBasicCredentialFromString("test-sender")
}

// TestExternalSendersExtension_New tests creation.
func TestExternalSendersExtension_New(t *testing.T) {
	ext := extensions.NewExternalSendersExtension()
	if ext == nil {
		t.Fatal("NewExternalSendersExtension returned nil")
	}
	if ext.Len() != 0 {
		t.Errorf("Len() = %d, want 0", ext.Len())
	}
}

// TestExternalSendersExtension_AddSenderValid tests adding valid sender.
func TestExternalSendersExtension_AddSenderValid(t *testing.T) {
	ext := extensions.NewExternalSendersExtension()
	cred := generateTestCredential(t)

	// Create sender with minimal valid data
	sender := extensions.ExternalSender{
		Credential: cred,
		PublicKey:  nil, // Will be validated by AddSender
	}

	// AddSender will fail because PublicKey is nil, which is expected
	if err := ext.AddSender(sender); err == nil {
		t.Error("AddSender() should fail with nil PublicKey")
	}
}

// TestExternalSendersExtension_ValidateNilCredential tests validation with nil credential.
func TestExternalSendersExtension_ValidateNilCredential(t *testing.T) {
	ext := extensions.NewExternalSendersExtension()

	sender := extensions.ExternalSender{
		Credential: nil,
		PublicKey:  nil,
	}

	ext.Senders = append(ext.Senders, sender)
	if err := ext.Validate(); err == nil {
		t.Error("Validate() should fail with nil credential")
	}
}

// TestExternalSendersExtension_ValidateNilPubKey tests validation with nil public key.
func TestExternalSendersExtension_ValidateNilPubKey(t *testing.T) {
	ext := extensions.NewExternalSendersExtension()
	cred := generateTestCredential(t)

	sender := extensions.ExternalSender{
		Credential: cred,
		PublicKey:  nil,
	}

	ext.Senders = append(ext.Senders, sender)
	if err := ext.Validate(); err == nil {
		t.Error("Validate() should fail with nil public key")
	}
}

// TestExternalSendersExtension_FindSender tests search by credential.
func TestExternalSendersExtension_FindSender(t *testing.T) {
	ext := extensions.NewExternalSendersExtension()
	cred := generateTestCredential(t)

	sender := extensions.ExternalSender{
		Credential: cred,
		PublicKey:  nil,
	}
	ext.Senders = append(ext.Senders, sender)

	found, ok := ext.FindSender(cred)
	if !ok {
		t.Fatal("FindSender() returned false")
	}
	if found == nil {
		t.Error("FindSender() returned nil sender")
	}
}

// TestExternalSendersExtension_ToExtension tests conversion to generic Extension.
func TestExternalSendersExtension_ToExtension(t *testing.T) {
	ext := extensions.NewExternalSendersExtension()
	cred := generateTestCredential(t)
	privKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey: %v", err)
	}

	// Direct append with only PublicKey set: v1.x supports this, and
	// Marshal/Validate derive the signature key from PublicKey.
	ext.Senders = append(ext.Senders, extensions.ExternalSender{
		Credential: cred,
		PublicKey:  &privKey.PublicKey,
	})

	genericExt, err := ext.ToExtension()
	if err != nil {
		t.Fatalf("ToExtension failed: %v", err)
	}

	if genericExt.Type != extensions.ExtensionTypeExternalSenders {
		t.Errorf("Wrong extension type: got %d, want %d", genericExt.Type, extensions.ExtensionTypeExternalSenders)
	}
}

// TestExternalSenderEqual tests sender comparison.
func TestExternalSenderEqual(t *testing.T) {
	cred := generateTestCredential(t)

	sender1 := extensions.ExternalSender{
		Credential: cred,
		PublicKey:  nil,
	}
	sender2 := extensions.ExternalSender{
		Credential: cred,
		PublicKey:  nil,
	}

	if !sender1.Equal(&sender2) {
		t.Error("Equal senders not equal")
	}
}

// TestExternalSendersExtension_Marshal tests basic marshaling.
func TestExternalSendersExtension_Marshal(t *testing.T) {
	ext := extensions.NewExternalSendersExtension()
	data := ext.Marshal()
	if len(data) == 0 {
		t.Error("Marshal() returned empty data")
	}
}

// TestExternalSendersExtension_Empty tests empty extension.
func TestExternalSendersExtension_Empty(t *testing.T) {
	ext := extensions.NewExternalSendersExtension()
	if err := ext.Validate(); err != nil {
		t.Errorf("Validate() error = %v, want nil", err)
	}
	if ext.Len() != 0 {
		t.Errorf("Len() = %d, want 0", ext.Len())
	}
}

// TestExternalSendersExtension_MultipleSenders tests with multiple senders.
func TestExternalSendersExtension_MultipleSenders(t *testing.T) {
	ext := extensions.NewExternalSendersExtension()
	cred1 := generateTestCredential(t)
	cred2 := generateTestCredential(t)

	sender1 := extensions.ExternalSender{Credential: cred1, PublicKey: nil}
	sender2 := extensions.ExternalSender{Credential: cred2, PublicKey: nil}

	// Both should fail validation (nil PublicKey)
	if err := ext.AddSender(sender1); err == nil {
		t.Error("AddSender() should fail with nil PublicKey")
	}
	if err := ext.AddSender(sender2); err == nil {
		t.Error("AddSender() should fail with nil PublicKey")
	}
}

// TestExternalSendersExtension_AddSenderInvalid tests adding invalid sender.
func TestExternalSendersExtension_AddSenderInvalid(t *testing.T) {
	ext := extensions.NewExternalSendersExtension()
	sender := extensions.ExternalSender{Credential: nil, PublicKey: nil}

	if err := ext.AddSender(sender); err == nil {
		t.Error("AddSender() should fail with invalid sender")
	}
}

// ============================================================================
// unmarshalECDSAPublicKey via round-trip (RFC 9420 §5.1.1)
// ============================================================================

// newExtWithKey builds an ExternalSendersExtension with a real P-256 key,
// bypassing AddSender validation for testing internal parse paths.
func newExtWithKey(t *testing.T, privKey *ecdsa.PrivateKey) []byte {
	t.Helper()
	cred := credentials.NewBasicCredentialFromString("sender")
	ext := extensions.NewExternalSendersExtension()
	ext.Senders = append(ext.Senders, extensions.ExternalSender{
		Credential: cred,
		PublicKey:  &privKey.PublicKey,
	})
	return ext.Marshal()
}

// TestUnmarshalExternalSenders_ValidKey verifies that a valid P-256 uncompressed
// public key (0x04 || X || Y) is correctly parsed into a non-zero *ecdsa.PublicKey.
func TestUnmarshalExternalSenders_ValidKey(t *testing.T) {
	privKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey: %v", err)
	}
	data := newExtWithKey(t, privKey)

	got, err := extensions.UnmarshalExternalSendersExtension(data)
	if err != nil {
		t.Fatalf("UnmarshalExternalSendersExtension: %v", err)
	}
	if len(got.Senders) != 1 {
		t.Fatalf("expected 1 sender, got %d", len(got.Senders))
	}
	pub := got.Senders[0].PublicKey
	if pub == nil {
		t.Fatal("PublicKey is nil — unmarshalECDSAPublicKey did not parse the key")
	}
	if !pub.Equal(&privKey.PublicKey) {
		t.Error("parsed PublicKey does not match original")
	}
}

// TestUnmarshalExternalSenders_OffCurveKey verifies that a 65-byte 0x04-prefixed
// key whose point is not on P-256 is rejected during unmarshal.
func TestUnmarshalExternalSenders_OffCurveKey(t *testing.T) {
	privKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey: %v", err)
	}
	data := newExtWithKey(t, privKey)

	// Locate the serialized key inside the extension and overwrite it with
	// 0x04 || 64 zero bytes: (0, 0) is not a point on P-256.
	ecdhKey, err := privKey.ECDH()
	if err != nil {
		t.Fatalf("ECDH: %v", err)
	}
	idx := bytes.Index(data, ecdhKey.PublicKey().Bytes())
	if idx < 0 {
		t.Fatal("key bytes not found in marshaled extension")
	}
	copy(data[idx:], append([]byte{0x04}, make([]byte, 64)...))

	if _, err := extensions.UnmarshalExternalSendersExtension(data); err == nil {
		t.Fatal("UnmarshalExternalSendersExtension should reject an off-curve key")
	}
}

// TestUnmarshalExternalSenders_RoundTrip verifies Marshal → Unmarshal round-trip.
func TestUnmarshalExternalSenders_RoundTrip(t *testing.T) {
	privKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey: %v", err)
	}
	cred := credentials.NewBasicCredentialFromString("alice")

	orig := extensions.NewExternalSendersExtension()
	orig.Senders = append(orig.Senders, extensions.ExternalSender{
		Credential: cred,
		PublicKey:  &privKey.PublicKey,
	})

	data := orig.Marshal()

	got, err := extensions.UnmarshalExternalSendersExtension(data)
	if err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	if got.Len() != 1 {
		t.Fatalf("sender count = %d, want 1", got.Len())
	}
	if !got.Senders[0].PublicKey.Equal(&privKey.PublicKey) {
		t.Error("public key mismatch after round-trip")
	}
}

func TestNewExternalSender_Ed25519RoundTrip(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	cred := mustNewCredential(t)

	sender, err := extensions.NewExternalSender(cred, pub)
	if err != nil {
		t.Fatalf("NewExternalSender: %v", err)
	}
	if sender.PublicKey != nil {
		t.Error("Ed25519 sender has a non-nil PublicKey")
	}
	if !bytes.Equal(sender.SignatureKey, pub) {
		t.Error("SignatureKey does not equal the Ed25519 key")
	}

	ext := extensions.NewExternalSendersExtension()
	if err := ext.AddSender(sender); err != nil {
		t.Fatalf("AddSender: %v", err)
	}
	wire, err := ext.ToExtension()
	if err != nil {
		t.Fatalf("ToExtension: %v", err)
	}

	got, err := extensions.UnmarshalExternalSendersExtension(wire.Data)
	if err != nil {
		t.Fatalf("UnmarshalExternalSendersExtension: %v", err)
	}
	if len(got.Senders) != 1 {
		t.Fatalf("got %d senders, want 1", len(got.Senders))
	}
	if !bytes.Equal(got.Senders[0].SignatureKey, pub) {
		t.Error("round-tripped SignatureKey does not match")
	}
	if got.Senders[0].PublicKey != nil {
		t.Error("round-tripped Ed25519 sender has a non-nil PublicKey")
	}
}

func TestNewExternalSender_P521RoundTrip(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	cred := mustNewCredential(t)

	sender, err := extensions.NewExternalSender(cred, &priv.PublicKey)
	if err != nil {
		t.Fatalf("NewExternalSender: %v", err)
	}
	if len(sender.SignatureKey) != 133 {
		t.Errorf("SignatureKey length = %d, want 133", len(sender.SignatureKey))
	}

	ext := extensions.NewExternalSendersExtension()
	if err := ext.AddSender(sender); err != nil {
		t.Fatalf("AddSender: %v", err)
	}
	wire, err := ext.ToExtension()
	if err != nil {
		t.Fatalf("ToExtension: %v", err)
	}
	got, err := extensions.UnmarshalExternalSendersExtension(wire.Data)
	if err != nil {
		t.Fatalf("UnmarshalExternalSendersExtension: %v", err)
	}
	if !bytes.Equal(got.Senders[0].SignatureKey, sender.SignatureKey) {
		t.Error("P-521 SignatureKey did not round-trip")
	}
	if got.Senders[0].PublicKey != nil {
		t.Error("133-byte P-521 went through the P-256 parser and populated PublicKey")
	}
}

func TestExternalSender_ValidateMismatchedFields(t *testing.T) {
	priv1, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	priv2, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	cred := mustNewCredential(t)

	ecdh1, _ := priv1.PublicKey.ECDH()
	sender := extensions.ExternalSender{
		Credential:   cred,
		SignatureKey: ecdh1.Bytes(),
		PublicKey:    &priv2.PublicKey, // different key
	}
	err := sender.Validate()
	if err == nil {
		t.Fatal("expected error")
	}
	if !strings.Contains(err.Error(), "disagree") {
		t.Errorf("err = %v, want disagree", err)
	}
}

func TestExternalSender_OffCurveRejected(t *testing.T) {
	cred := mustNewCredential(t)
	// 65 bytes starting with 0x04 but not on P-256: X=1, Y=1.
	bad := make([]byte, 65)
	bad[0] = 0x04
	bad[32] = 0x01
	bad[64] = 0x01

	sender := extensions.ExternalSender{
		Credential:   cred,
		SignatureKey: bad,
	}
	ext := extensions.NewExternalSendersExtension()
	if err := ext.AddSender(sender); err != nil {
		t.Fatalf("AddSender: %v", err)
	}
	data := ext.Marshal()
	if !bytes.Contains(data, bad) {
		t.Error("key bytes not found in marshaled extension")
	}
	_, err := extensions.UnmarshalExternalSendersExtension(data)
	if err == nil {
		t.Error("expected off-curve error")
	}
}

func TestParseSingleExternalSender_Ed25519(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	cred := mustNewCredential(t)

	w := tls.NewWriter()
	w.WriteVLBytes(pub)
	w.WriteRaw(cred.Marshal())

	sender, err := extensions.ParseSingleExternalSender(w.Bytes())
	if err != nil {
		t.Fatalf("ParseSingleExternalSender: %v", err)
	}
	if !bytes.Equal(sender.SignatureKey, pub) {
		t.Error("SignatureKey does not match")
	}
	if sender.PublicKey != nil {
		t.Error("Ed25519 sender has a non-nil PublicKey")
	}
}

func TestToExtension_RejectsEmptyKey(t *testing.T) {
	cred := mustNewCredential(t)
	ext := extensions.NewExternalSendersExtension()
	ext.Senders = []extensions.ExternalSender{{Credential: cred}}
	if _, err := ext.ToExtension(); err == nil {
		t.Fatal("expected error for empty SignatureKey")
	}
}

func mustNewCredential(t *testing.T) *credentials.Credential {
	t.Helper()
	cwk, _, err := credentials.GenerateCredentialWithKey([]byte("sender"))
	if err != nil {
		t.Fatalf("GenerateCredentialWithKey: %v", err)
	}
	return cwk.Credential
}

func TestNewExternalSender_NilCredential(t *testing.T) {
	_, err := extensions.NewExternalSender(nil, &ecdsa.PublicKey{})
	if err == nil {
		t.Fatal("expected error for nil credential")
	}
	if !strings.Contains(err.Error(), "credential is nil") {
		t.Errorf("err = %v, want credential is nil", err)
	}
}

func TestNewExternalSender_Ed25519WrongLength(t *testing.T) {
	cred := generateTestCredential(t)
	_, err := extensions.NewExternalSender(cred, ed25519.PublicKey([]byte{1, 2, 3}))
	if err == nil {
		t.Fatal("expected error for short ed25519 key")
	}
}

func TestNewExternalSender_UnsupportedKeyType(t *testing.T) {
	cred := generateTestCredential(t)
	_, err := extensions.NewExternalSender(cred, &rsa.PublicKey{})
	if err == nil {
		t.Fatal("expected error for unsupported key type")
	}
	if !strings.Contains(err.Error(), "unsupported public key type") {
		t.Errorf("err = %v, want unsupported public key type", err)
	}
}

// invalidECDSAKey returns a *ecdsa.PublicKey that PublicKey.Bytes() rejects.
// A nil Curve is not one of the four standard curves, so Bytes reports an
// unsupported curve.
func invalidECDSAKey() *ecdsa.PublicKey {
	return &ecdsa.PublicKey{}
}

func TestNewExternalSender_InvalidECDSA(t *testing.T) {
	cred := generateTestCredential(t)
	_, err := extensions.NewExternalSender(cred, invalidECDSAKey())
	if err == nil {
		t.Fatal("expected error for invalid ECDSA key")
	}
	if !strings.Contains(err.Error(), "converting ECDSA key") {
		t.Errorf("err = %v, want converting ECDSA key", err)
	}
}

func TestAddSender_InvalidECDSA(t *testing.T) {
	ext := extensions.NewExternalSendersExtension()
	cred := generateTestCredential(t)
	err := ext.AddSender(extensions.ExternalSender{
		Credential: cred,
		PublicKey:  invalidECDSAKey(),
	})
	if err == nil {
		t.Fatal("expected error for invalid ECDSA key")
	}
}

func TestExternalSender_ValidateInvalidECDSA(t *testing.T) {
	cred := generateTestCredential(t)
	sender := extensions.ExternalSender{
		Credential:   cred,
		SignatureKey: []byte{0x04}, // non-empty so the ECDH branch is reached
		PublicKey:    invalidECDSAKey(),
	}
	err := sender.Validate()
	if err == nil {
		t.Fatal("expected error for invalid ECDSA key")
	}
	if !strings.Contains(err.Error(), "invalid public key") {
		t.Errorf("err = %v, want invalid public key", err)
	}
}

func TestFindSenderByPublicKey_NilAndInvalid(t *testing.T) {
	ext := extensions.NewExternalSendersExtension()
	if _, ok := ext.FindSenderByPublicKey(nil); ok {
		t.Error("nil key should not match")
	}
	if _, ok := ext.FindSenderByPublicKey(invalidECDSAKey()); ok {
		t.Error("invalid ECDSA key should not match")
	}
}

func TestParseSingleExternalSender_Empty(t *testing.T) {
	if _, err := extensions.ParseSingleExternalSender(nil); err == nil {
		t.Fatal("expected error for empty input")
	}
}

func TestParseSingleExternalSender_TruncatedKey(t *testing.T) {
	// Two-byte VL prefix claiming 65 bytes (0x4041), none follow.
	if _, err := extensions.ParseSingleExternalSender([]byte{0x40, 0x41}); err == nil {
		t.Fatal("expected error for truncated key")
	}
}

func TestParseSingleExternalSender_TrailingBytes(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey: %v", err)
	}
	ecdhKey, err := priv.PublicKey.ECDH()
	if err != nil {
		t.Fatalf("ECDH: %v", err)
	}
	cred := generateTestCredential(t)

	w := tls.NewWriter()
	w.WriteVLBytes(ecdhKey.Bytes())
	w.WriteRaw(cred.Marshal())
	w.WriteRaw([]byte{0xff, 0xff})

	if _, err := extensions.ParseSingleExternalSender(w.Bytes()); err == nil {
		t.Fatal("expected error for trailing bytes")
	}
}

func TestExternalSenderEqual_DifferentPublicKeys(t *testing.T) {
	priv1, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey: %v", err)
	}
	priv2, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey: %v", err)
	}
	cred := generateTestCredential(t)
	a := extensions.ExternalSender{Credential: cred, PublicKey: &priv1.PublicKey}
	b := extensions.ExternalSender{Credential: cred, PublicKey: &priv2.PublicKey}
	if a.Equal(&b) {
		t.Error("senders with different PublicKey and no SignatureKey compare equal")
	}
}

func TestNewExternalSender_TypedNilECDSA(t *testing.T) {
	cred := generateTestCredential(t)
	_, err := extensions.NewExternalSender(cred, (*ecdsa.PublicKey)(nil))
	if err == nil {
		t.Fatal("expected error for typed nil *ecdsa.PublicKey")
	}
}

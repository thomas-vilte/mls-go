package ciphersuite

import (
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"hash"
	"runtime"
)

// Secret represents a secret value with secure handling.
// The hashNew field carries the cipher suite's hash constructor so that
// HKDF and HMAC operations use the correct hash for CS5 (SHA-512).
type Secret struct {
	Value   []byte
	hashNew func() hash.Hash
	// erased is set by Erase. Zeroed bytes are still a valid HKDF or HMAC key, so an erased secret refuses to
	// derive anything instead of producing values that look valid.
	erased bool
}

// ErrSecretErased is returned when an erased secret is used to derive a value.
var ErrSecretErased = errors.New("ciphersuite: secret was erased")

// Erase zeroes the secret in place and marks it as unusable: HKDFExpand, DeriveSecret, KdfExpandLabel,
// HKDFExtract and Hmac return ErrSecretErased afterwards. A caller that kept a pointer to a secret that its
// owner erased (for example the one EpochSecrets returned before a commit) gets an error instead of values
// derived from zeros (RFC 9420 §9.2 asks for the secrets of an old epoch to be deleted). Erase on nil is a no-op.
func (s *Secret) Erase() {
	if s == nil {
		return
	}
	s.SecureZero()
	s.erased = true
}

// hashFunc returns the hash constructor, defaulting to SHA-256 for backward compat.
func (s *Secret) hashFunc() func() hash.Hash {
	if s != nil && s.hashNew != nil {
		return s.hashNew
	}
	return sha256.New
}

// NewSecret creates a Secret from bytes (uses SHA-256 by default).
func NewSecret(value []byte) *Secret {
	copyBytes := make([]byte, len(value))
	copy(copyBytes, value)
	return &Secret{Value: copyBytes}
}

// NewSecretForCS creates a Secret carrying the cipher suite's hash constructor.
func NewSecretForCS(cs CipherSuite, value []byte) *Secret {
	copyBytes := make([]byte, len(value))
	copy(copyBytes, value)
	h := cs.HashFunction()
	if h == nil {
		h = sha256.New
	}
	return &Secret{Value: copyBytes, hashNew: h}
}

// NewSecretRandom generates a random Secret of the specified length.
func NewSecretRandom(length int) (*Secret, error) {
	value := make([]byte, length)
	if _, err := rand.Read(value); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInsufficientRandom, err)
	}
	return &Secret{Value: value}, nil
}

// NewSecretRandomCS generates a random Secret with ciphersuite hash length and hash function.
func NewSecretRandomCS(cs CipherSuite) (*Secret, error) {
	value := make([]byte, cs.HashLength())
	if _, err := rand.Read(value); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInsufficientRandom, err)
	}
	h := cs.HashFunction()
	if h == nil {
		h = sha256.New
	}
	return &Secret{Value: value, hashNew: h}, nil
}

// ZeroSecret creates an all-zero Secret of given length.
func ZeroSecret(length int) *Secret {
	return &Secret{Value: make([]byte, length)}
}

// ZeroSecretCS creates an all-zero Secret with ciphersuite hash length and hash function.
func ZeroSecretCS(ciphersuite CipherSuite) *Secret {
	return NewSecretForCS(ciphersuite, make([]byte, ciphersuite.HashLength()))
}

// FromSlice creates a Secret from a byte slice.
func (s *Secret) FromSlice(bytes []byte) *Secret {
	return NewSecret(bytes)
}

// AsSlice returns the secret value as a byte slice.
func (s *Secret) AsSlice() []byte {
	if s == nil {
		return nil
	}
	return s.Value
}

// Len returns the length of the secret.
func (s *Secret) Len() int {
	if s == nil || s.Value == nil {
		return 0
	}
	return len(s.Value)
}

// Clone creates a copy of the Secret, preserving the hash function.
func (s *Secret) Clone() *Secret {
	if s == nil {
		return &Secret{Value: nil}
	}
	if s.Value == nil {
		return &Secret{erased: s.erased}
	}
	cp := NewSecret(s.Value)
	cp.hashNew = s.hashNew
	cp.erased = s.erased
	return cp
}

// HKDFExtract performs HKDF-Extract with this Secret as salt.
//
// CRITICAL: Uses runtime.KeepAlive() to prevent the GC from moving
// secrets before hkdfExtract completes, and to ensure SecureZero()
// is not optimized away by the compiler.
func (s *Secret) HKDFExtract(ikm *Secret) (*Secret, error) {
	if s == nil {
		return nil, fmt.Errorf("salt is nil")
	}
	if s.erased || (ikm != nil && ikm.erased) {
		return nil, ErrSecretErased
	}
	if ikm == nil {
		ikm = ZeroSecret(len(s.Value))
	}

	hf := s.hashFunc()
	prk := hkdfExtractWithHash(hf, s.Value, ikm.Value)

	// CRITICAL: Keep alive until hkdfExtract completes
	runtime.KeepAlive(s)
	runtime.KeepAlive(ikm)

	// Zero out after use
	s.SecureZero()
	ikm.SecureZero()

	return &Secret{Value: prk, hashNew: hf}, nil
}

// HKDFExpand performs HKDF-Expand with this Secret as PRK.
func (s *Secret) HKDFExpand(info []byte, length int) (*Secret, error) {
	if s == nil {
		return nil, fmt.Errorf("prk is nil")
	}
	if s.erased {
		return nil, ErrSecretErased
	}
	if length <= 0 {
		return nil, ErrInvalidLength
	}

	hf := s.hashFunc()
	okm, err := hkdfExpandWithHash(hf, s.Value, info, length)
	if err != nil {
		return nil, fmt.Errorf("hkdf expand failed: %w", err)
	}
	if len(okm) == 0 {
		return nil, errors.New("ciphersuite: hkdf produced empty output")
	}

	// CRITICAL: Keep alive until hkdfExpand completes
	runtime.KeepAlive(s)

	return &Secret{Value: okm, hashNew: hf}, nil
}

// DeriveSecret derives a new Secret with the given label as defined in RFC 9420 §8.
//
// Implements:
//
//	DeriveSecret(secret, label) = KDF-Expand-Label(secret, label, "", Hash.Length)
//
// Used in the MLS key schedule (RFC 9420 §8) to derive encryption_secret,
// exporter_secret, and epoch_authenticator among others.
//
// See also: RFC 9420 §8.4 for secret tree derivation
func (s *Secret) DeriveSecret(ciphersuite CipherSuite, label string) (*Secret, error) {
	return s.KdfExpandLabel(label, []byte{}, ciphersuite.HashLength())
}

// KdfExpandLabel expands with a label as defined in RFC 9420 §8.
//
// Implements KDF-Expand-Label from RFC 9420 §8:
//
//	KDF-Expand-Label(secret, label, context, length) =
//	  KDF-Expand(secret, KdfLabel, length)
//
// Where KdfLabel is:
//
//	struct {
//	    uint16 length = Length;
//	    opaque label<V> = "MLS 1.0 " + Label;
//	    opaque context<V> = Context;
//	} KdfLabel;
//
// The "MLS 1.0 " prefix ensures domain separation as required by RFC 9420 §8.
func (s *Secret) KdfExpandLabel(label string, context []byte, length int) (*Secret, error) {
	if length > 65535 {
		return nil, ErrKdfLabelTooLarge
	}

	fullLabel := LabelPrefix + label
	info := SerializeKdfLabel(fullLabel, context, uint16(length))
	return s.HKDFExpand(info, length)
}

// Hmac computes HMAC with this Secret as key.
func (s *Secret) Hmac(message []byte) ([]byte, error) {
	if s == nil {
		return nil, fmt.Errorf("key is nil")
	}
	if s.erased {
		return nil, ErrSecretErased
	}

	result := hmacWithHash(s.hashFunc(), s.Value, message)

	// CRITICAL: Keep alive until HMAC completes
	runtime.KeepAlive(s)

	return result, nil
}

// Equal performs constant-time comparison.
func (s *Secret) Equal(other *Secret) bool {
	if s == nil || other == nil {
		return s == other
	}
	return EqualCT(s.Value, other.Value)
}

// SecureZero clears the secret value from memory.
//
// CRITICAL: Uses runtime.KeepAlive() to ensure the compiler
// does not optimize away this function (it might consider it has no side effects).
func (s *Secret) SecureZero() {
	if s != nil && s.Value != nil {
		for i := range s.Value {
			s.Value[i] = 0
		}
		// Ensure SecureZero is not optimized away
		runtime.KeepAlive(s)
	}
}

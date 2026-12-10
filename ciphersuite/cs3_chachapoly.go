// Package ciphersuite - Cipher Suite 3 (MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519)
//
// Native implementation using Go 1.26 crypto/ecdh and crypto/hpke.
package ciphersuite

import (
	"fmt"

	"golang.org/x/crypto/chacha20poly1305"
)

// ChaCha20Poly1305Encrypt encrypts using ChaCha20-Poly1305 directly, through golang.org/x/crypto/chacha20poly1305.
// The nonce must be 12 bytes (RFC 8439); any other length is an error.
func ChaCha20Poly1305Encrypt(key, nonce, plaintext, aad []byte) ([]byte, error) {
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		return nil, err
	}
	if len(nonce) != aead.NonceSize() {
		return nil, fmt.Errorf("chacha20poly1305: nonce length %d, want %d", len(nonce), aead.NonceSize())
	}
	return aead.Seal(nil, nonce, plaintext, aad), nil
}

// ChaCha20Poly1305Decrypt decrypts using ChaCha20-Poly1305 directly. The nonce must be 12 bytes (RFC 8439);
// any other length is an error.
func ChaCha20Poly1305Decrypt(key, nonce, ciphertext, aad []byte) ([]byte, error) {
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		return nil, err
	}
	if len(nonce) != aead.NonceSize() {
		return nil, fmt.Errorf("chacha20poly1305: nonce length %d, want %d", len(nonce), aead.NonceSize())
	}
	return aead.Open(nil, nonce, ciphertext, aad)
}

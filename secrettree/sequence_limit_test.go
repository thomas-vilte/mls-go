package secrettree

import (
	"errors"
	"testing"
)

// TestSequenceNumberBeyondTheGenerationLimitIsRefused checks that a sequence number that does not fit the
// 32-bit generation is refused by Encrypt, Decrypt, EncryptionKey and Nonce (RFC 9420 §9.1).
func TestSequenceNumberBeyondTheGenerationLimitIsRefused(t *testing.T) {
	for _, seq := range []uint64{1 << 32, 1<<32 + 5, 1 << 63} {
		leaf := newRatchetTestLeaf(t)
		if _, err := leaf.Encrypt([]byte("x"), nil, seq); !errors.Is(err, errSequenceBeyondLimit) {
			t.Errorf("Encrypt(seq=%d) error = %v, want the sequence limit error", seq, err)
		}
		if _, err := leaf.Decrypt([]byte("x"), nil, seq); !errors.Is(err, errSequenceBeyondLimit) {
			t.Errorf("Decrypt(seq=%d) error = %v, want the sequence limit error", seq, err)
		}
		if _, err := leaf.EncryptionKey(seq); !errors.Is(err, errSequenceBeyondLimit) {
			t.Errorf("EncryptionKey(seq=%d) error = %v, want the sequence limit error", seq, err)
		}
		if _, err := leaf.Nonce(seq); !errors.Is(err, errSequenceBeyondLimit) {
			t.Errorf("Nonce(seq=%d) error = %v, want the sequence limit error", seq, err)
		}
	}
}

// TestSequenceNumberAtTheGenerationLimitPassesTheLimitCheck checks that 2^32-1, the last valid sequence number,
// is not refused by the limit itself. Deriving it is still refused by the forward-distance limit, which is a
// different error.
func TestSequenceNumberAtTheGenerationLimitPassesTheLimitCheck(t *testing.T) {
	const lastSequence uint64 = (1 << 32) - 1
	leaf := newRatchetTestLeaf(t)
	if _, err := leaf.Encrypt([]byte("x"), nil, lastSequence); errors.Is(err, errSequenceBeyondLimit) {
		t.Fatalf("Encrypt(seq=2^32-1) was refused by the sequence limit: %v", err)
	}
	if _, err := leaf.Decrypt([]byte("x"), nil, lastSequence); errors.Is(err, errSequenceBeyondLimit) {
		t.Fatalf("Decrypt(seq=2^32-1) was refused by the sequence limit: %v", err)
	}
	if _, err := leaf.EncryptionKey(lastSequence); errors.Is(err, errSequenceBeyondLimit) {
		t.Fatalf("EncryptionKey(seq=2^32-1) was refused by the sequence limit: %v", err)
	}
	if _, err := leaf.Nonce(lastSequence); errors.Is(err, errSequenceBeyondLimit) {
		t.Fatalf("Nonce(seq=2^32-1) was refused by the sequence limit: %v", err)
	}
}

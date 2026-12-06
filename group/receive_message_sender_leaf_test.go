package group

import (
	"bytes"
	"errors"
	"testing"

	"github.com/thomas-vilte/mls-go/ciphersuite"
	"github.com/thomas-vilte/mls-go/framing"
	"github.com/thomas-vilte/mls-go/treesync"
)

// TestReceiveMessageRejectsUnexpectedSenderLeafWithoutConsumingGeneration checks that ReceiveMessage refuses with
// ErrSenderLeafMismatch a PrivateMessage whose encrypted SenderData names a leaf other than the sender the caller
// gave, and that the refused message does not consume the generation: the same message is then accepted with the
// right sender (RFC 9420 §6.1, §6.3.2).
func TestReceiveMessageRejectsUnexpectedSenderLeafWithoutConsumingGeneration(t *testing.T) {
	alice, bob, alicePriv, _ := setupTwoMemberGroup(t)
	payload := []byte("message from Alice")
	message, err := alice.SendMessage(payload, ciphersuite.NewSignaturePrivateKey(alicePriv.SignatureKey))
	if err != nil {
		t.Fatalf("SendMessage: %v", err)
	}

	if _, err := bob.ReceiveMessage(message, bob.ownLeafIndex); !errors.Is(err, ErrSenderLeafMismatch) {
		t.Fatalf("ReceiveMessage with the wrong expected leaf: got %v, want ErrSenderLeafMismatch", err)
	}

	got, err := bob.ReceiveMessage(message, alice.ownLeafIndex)
	if err != nil {
		t.Fatalf("ReceiveMessage with the correct expected leaf: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatal("received payload differs from the original")
	}
}

// TestReceiveMessageChecksTheSignatureAgainstTheStoredSenderKey checks that ReceiveMessage still refuses with
// ErrVerificationFailed a message whose signature does not verify with the key stored for the sender, and accepts
// it again once the key is right, so the failed verification does not consume the generation.
func TestReceiveMessageChecksTheSignatureAgainstTheStoredSenderKey(t *testing.T) {
	alice, bob, alicePriv, _ := setupTwoMemberGroup(t)
	payload := []byte("message from Alice")
	message, err := alice.SendMessage(payload, ciphersuite.NewSignaturePrivateKey(alicePriv.SignatureKey))
	if err != nil {
		t.Fatalf("SendMessage: %v", err)
	}

	sender := bob.ratchetTree.GetLeaf(treesync.LeafIndex(alice.ownLeafIndex)).LeafData
	receiver := bob.ratchetTree.GetLeaf(treesync.LeafIndex(bob.ownLeafIndex)).LeafData
	savedKey := sender.SignatureKeyRaw
	// Keep the message authentic and simulate an inconsistent verification key on the receiver.
	sender.SignatureKeyRaw = receiver.SigKeyBytes()
	_, err = bob.ReceiveMessage(message, alice.ownLeafIndex)
	sender.SignatureKeyRaw = savedKey
	if !errors.Is(err, framing.ErrVerificationFailed) {
		t.Fatalf("ReceiveMessage with the wrong verification key: got %v, want ErrVerificationFailed", err)
	}

	got, err := bob.ReceiveMessage(message, alice.ownLeafIndex)
	if err != nil {
		t.Fatalf("ReceiveMessage after restoring the verification key: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatal("received payload differs from the original")
	}
}

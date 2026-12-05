package framing_test

import (
	"errors"
	"testing"

	"github.com/thomas-vilte/mls-go/framing"
)

// TestDecryptRefusesOwnMessage checks that a member refuses a PrivateMessage from its own leaf with ErrOwnMessage,
// before it derives any key, so the generation stays available. Another receiver leaf opens the same message.
func TestDecryptRefusesOwnMessage(t *testing.T) {
	env := newDecryptionOrderTestEnv(t)
	pm := env.seal(t, env.legitTree, env.legitPriv, "mine")

	own := uint32(0)
	params := env.decrypt
	params.OwnLeafIndex = &own
	if _, err := framing.Decrypt(pm, params); !errors.Is(err, framing.ErrOwnMessage) {
		t.Fatalf("Decrypt(own message): err = %v, want ErrOwnMessage", err)
	}
	if gen := env.receiverLeaf(t).CurrentGeneration(); gen != 0 {
		t.Fatalf("refused own message moved the ratchet to generation %d, want 0", gen)
	}

	other := uint32(1)
	params.OwnLeafIndex = &other
	ac, err := framing.Decrypt(pm, params)
	if err != nil {
		t.Fatalf("Decrypt(message from another leaf): %v", err)
	}
	if app, ok := ac.Content.Body.(framing.ApplicationData); !ok || string(app.Data) != "mine" {
		t.Fatalf("Decrypt body = %#v, want %q", ac.Content.Body, "mine")
	}
}

// TestEncryptMovesTheSenderRatchetPastTheSentGeneration checks that after Encrypt the sender's tree no longer
// holds the secrets of the generation it sent, for application and handshake content (RFC 9420 §9.2).
func TestEncryptMovesTheSenderRatchetPastTheSentGeneration(t *testing.T) {
	for _, tc := range []struct {
		name string
		body framing.FramedContentBody
	}{
		{"application", framing.ApplicationData{Data: []byte("app")}},
		{"handshake", framing.ProposalBody{Data: []byte{0x00, 0x03, 0x00, 0x00, 0x00, 0x01}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := newDecryptionOrderTestEnv(t)
			if _, err := framing.Encrypt(framing.EncryptParams{
				Content: framing.FramedContent{
					GroupID:           []byte("test-group-id"),
					Epoch:             1,
					Sender:            framing.Sender{Type: framing.SenderTypeMember, LeafIndex: 0},
					AuthenticatedData: []byte("aad"),
					Body:              tc.body,
				},
				SenderLeafIndex:  0,
				CipherSuite:      env.cs,
				SenderDataSecret: env.decrypt.SenderDataSecret,
				SecretTree:       env.legitTree,
				SigKey:           env.legitPriv,
				GroupContext:     env.gc,
			}); err != nil {
				t.Fatalf("Encrypt: %v", err)
			}
			leaf, err := env.legitTree.LeafForIndex(0)
			if err != nil {
				t.Fatalf("LeafForIndex: %v", err)
			}
			if gen := leaf.CurrentGeneration(); gen != 1 {
				t.Fatalf("sender ratchet at generation %d after sending generation 0, want 1", gen)
			}
			if _, err := leaf.ApplicationKey(0); err == nil {
				t.Fatal("the sender still derives the application key of the generation it sent")
			}
			if _, err := leaf.HandshakeKey(0); err == nil {
				t.Fatal("the sender still derives the handshake key of the generation it sent")
			}
		})
	}
}

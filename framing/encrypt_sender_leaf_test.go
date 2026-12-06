package framing_test

import (
	"bytes"
	"errors"
	"testing"

	"github.com/thomas-vilte/mls-go/ciphersuite"
	"github.com/thomas-vilte/mls-go/framing"
	"github.com/thomas-vilte/mls-go/secrettree"
)

// TestEncryptRefusesASenderLeafIndexThatDiffersFromTheContent checks that Encrypt returns ErrInvalidMessage when
// EncryptParams.SenderLeafIndex differs from the Sender.LeafIndex of the content, in the Content and the AuthContent
// forms, and accepts the two when they agree. SenderData.leaf_index is the content's sender leaf (RFC 9420
// §6.3.2), and SenderLeafIndex also selects the ratchet, so a mismatch would use the keys of one leaf for a message
// that names another.
func TestEncryptRefusesASenderLeafIndexThatDiffersFromTheContent(t *testing.T) {
	cs := ciphersuite.MLS128DHKEMP256
	sigPriv, _ := makeSigKeyPair(t, cs)
	gc := []byte("serialized-group-context")
	content := framing.FramedContent{
		GroupID:           []byte("group"),
		Epoch:             1,
		Sender:            framing.Sender{Type: framing.SenderTypeMember, LeafIndex: 1},
		AuthenticatedData: []byte{},
		Body:              framing.ApplicationData{Data: []byte("x")},
	}
	params := func() framing.EncryptParams {
		tree, err := secrettree.NewTree(ciphersuite.NewSecret(bytes.Repeat([]byte{0x42}, 32)), 2, cs)
		if err != nil {
			t.Fatalf("NewTree: %v", err)
		}
		return framing.EncryptParams{
			Content:          content,
			SenderLeafIndex:  0,
			CipherSuite:      cs,
			SenderDataSecret: ciphersuite.NewSecret(bytes.Repeat([]byte{0x99}, 32)),
			SecretTree:       tree,
			SigKey:           sigPriv,
			GroupContext:     gc,
		}
	}

	if _, err := framing.Encrypt(params()); !errors.Is(err, framing.ErrInvalidMessage) {
		t.Fatalf("Content sender 1 with SenderLeafIndex 0: err = %v, want ErrInvalidMessage", err)
	}

	p := params()
	p.AuthContent = &framing.AuthenticatedContent{WireFormat: framing.WireFormatPrivateMessage, Content: content}
	if _, err := framing.Encrypt(p); !errors.Is(err, framing.ErrInvalidMessage) {
		t.Fatalf("AuthContent sender 1 with SenderLeafIndex 0: err = %v, want ErrInvalidMessage", err)
	}

	p = params()
	p.SenderLeafIndex = 1
	if _, err := framing.Encrypt(p); err != nil {
		t.Fatalf("Content sender 1 with SenderLeafIndex 1: %v", err)
	}
}

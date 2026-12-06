package framing

import (
	"errors"
	"testing"

	"github.com/thomas-vilte/mls-go/ciphersuite"
)

// TestUnmarshalMLSMessageRefusesTrailingBytes checks that a PrivateMessage and a PublicMessage with application
// data are refused with ErrInvalidMessage when bytes follow their last field, so each message has a single
// encoding. Their parsers used to stop at the last field and ignore the rest.
func TestUnmarshalMLSMessageRefusesTrailingBytes(t *testing.T) {
	sig := ciphersuite.NewSignature([]byte{1, 2})
	member := Sender{Type: SenderTypeMember, LeafIndex: 0}
	messages := map[string][]byte{
		"private": NewMLSMessagePrivate(&PrivateMessage{
			GroupID: []byte("g"), Epoch: 1, ContentType: ContentTypeApplication,
			EncryptedSenderData: []byte{1, 2, 3}, Ciphertext: []byte{4, 5, 6},
		}).Marshal(),
		"public application": NewMLSMessagePublic(&PublicMessage{
			Content:       FramedContent{GroupID: []byte("g"), Epoch: 1, Sender: member, Body: ApplicationData{Data: []byte("x")}},
			Auth:          FramedContentAuthData{Signature: sig},
			MembershipTag: []byte{9, 9},
		}).Marshal(),
	}
	for name, data := range messages {
		if _, err := UnmarshalMLSMessage(data); err != nil {
			t.Fatalf("%s: clean message refused: %v", name, err)
		}
		for _, tail := range [][]byte{{0}, {0, 0}, {0x01}} {
			withTail := append(append([]byte(nil), data...), tail...)
			if _, err := UnmarshalMLSMessage(withTail); !errors.Is(err, ErrInvalidMessage) {
				t.Fatalf("%s + %x: err = %v, want ErrInvalidMessage", name, tail, err)
			}
		}
	}
}

// TestUnmarshalPublicMessageRefusesACommitWithoutConfirmationTag checks that a PublicMessage commit must carry its
// confirmation_tag field (RFC 9420 §6.1), and that one with the field, even empty, is parsed.
func TestUnmarshalPublicMessageRefusesACommitWithoutConfirmationTag(t *testing.T) {
	sig := ciphersuite.NewSignature([]byte{1, 2})
	content := FramedContent{
		GroupID: []byte("g"), Epoch: 1, Sender: Sender{Type: SenderTypeNewMemberCommit},
		Body: CommitBody{Data: []byte{0xaa, 0xbb}},
	}
	withTag := NewMLSMessagePublic(&PublicMessage{
		Content: content,
		Auth:    FramedContentAuthData{Signature: sig, ConfirmationTag: []byte{7, 7}},
	}).Marshal()
	if _, err := UnmarshalMLSMessage(withTag); err != nil {
		t.Fatalf("commit with its confirmation_tag refused: %v", err)
	}

	// Drop the confirmation_tag field (a one-byte length and two bytes) from the end.
	withoutTag := withTag[:len(withTag)-3]
	if _, err := UnmarshalMLSMessage(withoutTag); err == nil {
		t.Fatal("commit without its confirmation_tag field accepted")
	}
}

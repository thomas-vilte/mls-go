package mls

import (
	"context"
	"errors"
	"testing"

	"github.com/thomas-vilte/mls-go/framing"
	memorystore "github.com/thomas-vilte/mls-go/storage/memory"
)

// TestClientRefusesItsOwnMessages checks that a client refuses the copy of its own PrivateMessage that a
// delivery service sends back, an application message or a commit, with framing.ErrOwnMessage. The other member
// receives the application message. The sender reloads its state from storage before each operation.
func TestClientRefusesItsOwnMessages(t *testing.T) {
	ctx := context.Background()
	store := memorystore.NewStore()
	alice, bob, gid := newTwoMemberClientGroup(t, store, CacheNone)

	msg, err := bob.SendMessage(ctx, gid, []byte("hello"))
	if err != nil {
		t.Fatalf("bob SendMessage: %v", err)
	}
	if got, err := alice.ReceiveMessage(ctx, gid, msg); err != nil || string(got.Plaintext) != "hello" {
		t.Fatalf("alice ReceiveMessage = %v, %v", got, err)
	}
	if _, err := bob.ReceiveMessage(ctx, gid, msg); !errors.Is(err, framing.ErrOwnMessage) {
		t.Fatalf("bob ReceiveMessage(own message): err = %v, want framing.ErrOwnMessage", err)
	}

	g := loadGroupForTest(t, alice, gid)
	staged, err := g.CommitWithFormat(alice.sigKey, alice.sigKey.PublicKey(), nil, framing.WireFormatPrivateMessage)
	if err != nil {
		t.Fatalf("CommitWithFormat: %v", err)
	}
	pm, err := framing.Encrypt(framing.EncryptParams{
		AuthContent:      staged.AuthenticatedContent(),
		SenderLeafIndex:  uint32(g.OwnLeafIndex()),
		CipherSuite:      g.CipherSuite(),
		SenderDataSecret: g.EpochSecrets().SenderDataSecret,
		SecretTree:       g.SecretTree(),
	})
	if err != nil {
		t.Fatalf("framing.Encrypt: %v", err)
	}
	commit := framing.NewMLSMessagePrivate(pm).Marshal()
	if err := alice.ProcessCommit(ctx, gid, commit); !errors.Is(err, framing.ErrOwnMessage) {
		t.Fatalf("alice ProcessCommit(own private commit): err = %v, want framing.ErrOwnMessage", err)
	}
}

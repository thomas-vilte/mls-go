package group

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"testing"

	"github.com/thomas-vilte/mls-go/ciphersuite"
	"github.com/thomas-vilte/mls-go/framing"
	"github.com/thomas-vilte/mls-go/schedule"
)

// TestCommitRejectsPSKsOutsideProposals checks that every Commit entry point refuses PSKs passed as an
// argument and leaves the group untouched. RFC 9420 §8.4 lets a PSK enter the key schedule only through
// a PreSharedKey proposal of the Commit; mixing it into the committer's psk_secret alone made the
// committer advance while every other member rejected the Commit.
func TestCommitRejectsPSKsOutsideProposals(t *testing.T) {
	alice, _, alicePriv, _ := setupTwoMemberGroup(t)
	sig := ciphersuite.NewSignaturePrivateKey(alicePriv.SignatureKey)
	ext := []schedule.Psk{{
		PskType:  schedule.PskTypeExternal,
		PskID:    []byte("x"),
		PskNonce: make([]byte, alice.cipherSuite.HashLength()),
		Psk:      bytes.Repeat([]byte{7}, 32),
	}}

	calls := map[string]func() (*StagedCommit, error){
		"Commit": func() (*StagedCommit, error) {
			return alice.Commit(sig, sig.PublicKey(), ext)
		},
		"CommitWithFormat": func() (*StagedCommit, error) {
			return alice.CommitWithFormat(sig, sig.PublicKey(), ext, framing.WireFormatPublicMessage)
		},
		"CommitWithContext": func() (*StagedCommit, error) {
			return alice.CommitWithContext(context.Background(), sig, sig.PublicKey(), ext, framing.WireFormatPublicMessage)
		},
	}
	for name, call := range calls {
		t.Run(name, func(t *testing.T) {
			epoch := alice.Epoch().AsUint64()
			if _, err := call(); !errors.Is(err, ErrInvalidProposal) {
				t.Fatalf("err = %v, want ErrInvalidProposal", err)
			}
			if alice.Epoch().AsUint64() != epoch || alice.pendingCommit != nil {
				t.Fatalf("the refused Commit changed the group: epoch %d, pending commit %v",
					alice.Epoch().AsUint64(), alice.pendingCommit != nil)
			}
		})
	}
}

// TestCommitMixesPSKsFromProposals checks that a PSK committed through a PreSharedKey proposal still
// reaches the other members, which is the supported way to commit with a PSK.
func TestCommitMixesPSKsFromProposals(t *testing.T) {
	alice, bob, alicePriv, _ := setupTwoMemberGroup(t)
	sig := ciphersuite.NewSignaturePrivateKey(alicePriv.SignatureKey)
	nonce := make([]byte, alice.cipherSuite.HashLength())
	if _, err := rand.Read(nonce); err != nil {
		t.Fatal(err)
	}
	value := bytes.Repeat([]byte{7}, 32)

	alice.LoadPsk([]byte("x"), value)
	bob.LoadPsk([]byte("x"), value)
	psk := NewPreSharedKeyProposal(uint8(schedule.PskTypeExternal), []byte("x"))
	psk.PreSharedKey.PskID.Nonce = nonce
	alice.proposals.AddProposal(psk, alice.ownLeafIndex)

	sc, err := alice.Commit(sig, sig.PublicKey(), nil)
	if err != nil {
		t.Fatalf("Commit with a PreSharedKey proposal: %v", err)
	}
	if len(sc.PskIDs()) != 1 {
		t.Fatalf("Commit names %d PSKs, want 1", len(sc.PskIDs()))
	}
	if err := receiveCommit(bob, alice, sc); err != nil {
		t.Fatalf("bob ProcessReceivedCommit: %v", err)
	}
}

package group

import (
	"crypto/x509"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/thomas-vilte/mls-go/ciphersuite"
	"github.com/thomas-vilte/mls-go/framing"
)

// TestMemberRefusesItsOwnMessage checks that the copy of its own message that a delivery service sends back is
// refused with framing.ErrOwnMessage by every receive path, in the current epoch and in an earlier one, while the
// other member opens it and the sender keeps sending.
func TestMemberRefusesItsOwnMessage(t *testing.T) {
	aliceGroup, bobGroup, alice, _ := makeTwoMemberGroups(t)
	for _, text := range []string{"first", "second"} {
		pm, err := aliceGroup.SendMessage([]byte(text), alice.sigPriv)
		if err != nil {
			t.Fatalf("alice SendMessage(%q): %v", text, err)
		}
		if _, err := aliceGroup.ReceiveMessage(pm, aliceGroup.ownLeafIndex); !errors.Is(err, framing.ErrOwnMessage) {
			t.Fatalf("alice ReceiveMessage(own %q): err = %v, want framing.ErrOwnMessage", text, err)
		}
		if _, _, _, err := aliceGroup.ReceiveApplicationMessage(pm); !errors.Is(err, framing.ErrOwnMessage) {
			t.Fatalf("alice ReceiveApplicationMessage(own %q): err = %v, want framing.ErrOwnMessage", text, err)
		}
		got, err := bobGroup.ReceiveMessage(pm, aliceGroup.ownLeafIndex)
		if err != nil || string(got) != text {
			t.Fatalf("bob ReceiveMessage = %q, %v; want %q", got, err, text)
		}
	}

	// A message of an epoch the sender has left is refused from the epoch history as well.
	old, err := aliceGroup.SendMessage([]byte("before the commit"), alice.sigPriv)
	if err != nil {
		t.Fatalf("alice SendMessage: %v", err)
	}
	staged, err := aliceGroup.Commit(alice.sigPriv, alice.sigPriv.PublicKey(), nil)
	if err != nil {
		t.Fatalf("Commit: %v", err)
	}
	if err := aliceGroup.MergeCommit(staged); err != nil {
		t.Fatalf("MergeCommit: %v", err)
	}
	if _, _, _, err := aliceGroup.ReceiveApplicationMessage(old); !errors.Is(err, framing.ErrOwnMessage) {
		t.Fatalf("alice ReceiveApplicationMessage(own message of the previous epoch): err = %v, want framing.ErrOwnMessage", err)
	}
}

func readV160Fixture(t *testing.T, parts ...string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(append([]string{"testdata", "v160"}, parts...)...))
	if err != nil {
		t.Fatalf("reading fixture: %v", err)
	}
	return b
}

// TestV160SenderStateIsSettledOnLoad checks a sender state saved by v1.6.0, which kept the secrets of the last
// message it sent. Once loaded, those secrets are gone and the sender keeps sending; the receiver's v1.6.0 state
// opens both the message that was in flight and the ones sent after the upgrade.
func TestV160SenderStateIsSettledOnLoad(t *testing.T) {
	aliceGroup, err := UnmarshalGroupState(readV160Fixture(t, "cont", "alice.json"))
	if err != nil {
		t.Fatalf("UnmarshalGroupState(alice): %v", err)
	}
	bobGroup, err := UnmarshalGroupState(readV160Fixture(t, "cont", "bob.json"))
	if err != nil {
		t.Fatalf("UnmarshalGroupState(bob): %v", err)
	}
	own := uint32(aliceGroup.ownLeafIndex)
	leaf, err := aliceGroup.secretTree.LeafForIndex(own)
	if err != nil {
		t.Fatalf("LeafForIndex: %v", err)
	}
	if seq := aliceGroup.secretTree.SequenceNumber(own); uint64(leaf.CurrentGeneration()) != seq {
		t.Fatalf("own leaf ratchet at %d with sequence number %d: the last sent generation was not deleted", leaf.CurrentGeneration(), seq)
	}

	msg, err := framing.UnmarshalMLSMessage(readV160Fixture(t, "cont", "inflight"))
	if err != nil {
		t.Fatalf("UnmarshalMLSMessage: %v", err)
	}
	inflight, ok := msg.AsPrivate()
	if !ok {
		t.Fatal("the in-flight fixture is not a PrivateMessage")
	}
	if _, err := framing.Decrypt(inflight, framing.DecryptParams{
		CipherSuite:      aliceGroup.cipherSuite,
		SenderDataSecret: aliceGroup.epochSecrets.SenderDataSecret,
		SecretTree:       aliceGroup.secretTree,
		GroupContext:     aliceGroup.groupContext.Marshal(),
	}); err == nil {
		t.Fatal("the loaded sender state still opens the message it sent before the upgrade")
	}
	if _, _, _, err := bobGroup.ReceiveApplicationMessage(inflight); err != nil {
		t.Fatalf("bob ReceiveApplicationMessage(in-flight message): %v", err)
	}

	key, err := x509.ParseECPrivateKey(readV160Fixture(t, "cont", "alice.sig"))
	if err != nil {
		t.Fatalf("ParseECPrivateKey: %v", err)
	}
	pm, err := aliceGroup.SendMessage([]byte("after the upgrade"), ciphersuite.NewSignaturePrivateKey(key))
	if err != nil {
		t.Fatalf("alice SendMessage after the upgrade: %v", err)
	}
	if got, _, _, err := bobGroup.ReceiveApplicationMessage(pm); err != nil || string(got) != "after the upgrade" {
		t.Fatalf("bob ReceiveApplicationMessage = %q, %v", got, err)
	}
}

// TestUnmarshalGroupStateRefusesASentSequenceBeyondTheForwardLimit checks that a saved state whose own sequence
// number is further ahead of the ratchet than the forward limit is refused, instead of moving the ratchet that far.
func TestUnmarshalGroupStateRefusesASentSequenceBeyondTheForwardLimit(t *testing.T) {
	aliceGroup, _, alice, _ := makeTwoMemberGroups(t)
	if _, err := aliceGroup.SendMessage([]byte("hello"), alice.sigPriv); err != nil {
		t.Fatalf("SendMessage: %v", err)
	}
	data, err := aliceGroup.MarshalState()
	if err != nil {
		t.Fatalf("MarshalState: %v", err)
	}
	if _, err := UnmarshalGroupState(data); err != nil {
		t.Fatalf("restoring the original state: %v", err)
	}
	var state StateData
	if err := json.Unmarshal(data, &state); err != nil {
		t.Fatalf("decoding the saved group: %v", err)
	}
	own := state.OwnLeafIndex
	leaf, ok := state.SecretTree.LeafStates[own]
	if !ok {
		t.Fatalf("the saved secret tree has no state for the own leaf %d", own)
	}
	leaf.SequenceNumber = leaf.Generation + uint64(aliceGroup.secretTree.MaxForwardDistance()) + 1
	state.SecretTree.LeafStates[own] = leaf
	tampered, err := json.Marshal(&state)
	if err != nil {
		t.Fatalf("encoding the group state: %v", err)
	}
	if _, err := UnmarshalGroupState(tampered); err == nil {
		t.Fatal("a saved sequence number beyond the forward limit was accepted")
	}
}

package secrettree

import (
	"encoding/json"
	"testing"

	"github.com/thomas-vilte/mls-go/ciphersuite"
)

// receiverLeaf returns leaf leafIndex of a new four-leaf tree built from encSecret: what another member of the
// epoch holds for that sender.
func receiverLeaf(t *testing.T, encSecret *ciphersuite.Secret, leafIndex uint32) *LeafSecret {
	t.Helper()
	tree, err := NewTree(encSecret.Clone(), 4, ciphersuite.MLS128DHKEMP256)
	if err != nil {
		t.Fatalf("NewTree: %v", err)
	}
	leaf, err := tree.LeafForIndex(leafIndex)
	if err != nil {
		t.Fatalf("LeafForIndex(%d): %v", leafIndex, err)
	}
	return leaf
}

// newSenderTree returns a four-leaf tree and its root secret.
func newSenderTree(t *testing.T) (*Tree, *ciphersuite.Secret) {
	t.Helper()
	encSecret, err := ciphersuite.NewSecretRandomCS(ciphersuite.MLS128DHKEMP256)
	if err != nil {
		t.Fatalf("NewSecretRandomCS: %v", err)
	}
	tree, err := NewTree(encSecret.Clone(), 4, ciphersuite.MLS128DHKEMP256)
	if err != nil {
		t.Fatalf("NewTree: %v", err)
	}
	return tree, encSecret
}

// restoreTreeState saves and restores a tree through JSON. With dropMarks, the consumed-generation marks are
// removed from the saved state, so a restored tree has only its ratchet position to go by.
func restoreTreeState(t *testing.T, tree *Tree, dropMarks bool) *Tree {
	t.Helper()
	raw, err := json.Marshal(tree.MarshalFull())
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	var state TreeState
	if err := json.Unmarshal(raw, &state); err != nil {
		t.Fatalf("json.Unmarshal: %v", err)
	}
	if dropMarks {
		for i, l := range state.LeafStates {
			l.UsedApplicationGenerations, l.UsedHandshakeGenerations = nil, nil
			state.LeafStates[i] = l
		}
	}
	restored, err := UnmarshalFull(&state, ciphersuite.MLS128DHKEMP256)
	if err != nil {
		t.Fatalf("UnmarshalFull: %v", err)
	}
	return restored
}

// TestSenderDeletesTheGenerationItSent checks that once a leaf has encrypted with a generation, its ratchet is
// past it: neither the leaf nor its saved state can open the message (RFC 9420 §9.2). Another tree of the epoch
// still opens it.
func TestSenderDeletesTheGenerationItSent(t *testing.T) {
	tree, encSecret := newSenderTree(t)
	leaf, err := tree.LeafForIndex(1)
	if err != nil {
		t.Fatalf("LeafForIndex: %v", err)
	}
	seq := leaf.NextSequenceNumber()
	ct, err := leaf.Encrypt([]byte("secret text"), []byte("aad"), seq)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	if got := leaf.CurrentGeneration(); got != uint32(seq)+1 {
		t.Fatalf("sender ratchet at generation %d after sending %d, want %d", got, seq, seq+1)
	}
	if pt, err := leaf.Decrypt(ct, []byte("aad"), seq); err == nil {
		t.Fatalf("the sender opens the message it sent: %q", pt)
	}
	for _, dropMarks := range []bool{false, true} {
		restored := restoreTreeState(t, tree, dropMarks)
		rleaf, err := restored.LeafForIndex(1)
		if err != nil {
			t.Fatalf("restored LeafForIndex: %v", err)
		}
		if pt, err := rleaf.Decrypt(ct, []byte("aad"), seq); err == nil {
			t.Fatalf("dropMarks=%v: the sender's saved state opens the message it sent: %q", dropMarks, pt)
		}
	}
	if pt, err := receiverLeaf(t, encSecret, 1).Decrypt(ct, []byte("aad"), seq); err != nil || string(pt) != "secret text" {
		t.Fatalf("another member: Decrypt = %q, %v", pt, err)
	}
}

// TestSentGenerationsAreNotCached checks that a sender does not keep the secrets of its own generations for
// out-of-order decryption, whether it sent with them or only reserved them: after many sends its cache is empty and
// an earlier key cannot be derived.
func TestSentGenerationsAreNotCached(t *testing.T) {
	tree, _ := newSenderTree(t)
	leaf, err := tree.LeafForIndex(0)
	if err != nil {
		t.Fatalf("LeafForIndex: %v", err)
	}
	// A sequence number reserved and never sent with is skipped by the next send.
	leaf.NextSequenceNumber()
	for range 100 {
		seq := leaf.NextSequenceNumber()
		if _, err := leaf.Encrypt([]byte("m"), nil, seq); err != nil {
			t.Fatalf("Encrypt(%d): %v", seq, err)
		}
	}
	if n := len(leaf.secretCache); n != 0 {
		t.Fatalf("the sender kept %d secrets of generations it sent, want 0", n)
	}
	if _, err := leaf.ApplicationKey(0); err == nil {
		t.Fatal("the key of a generation already sent can still be derived")
	}
	if _, err := leaf.HandshakeKey(0); err == nil {
		t.Fatal("the handshake key of a generation already sent can still be derived")
	}
}

// TestReceiverKeepsSkippedGenerations checks that a receiver still keeps the secrets of the generations it
// skipped, so messages that arrive out of order are opened.
func TestReceiverKeepsSkippedGenerations(t *testing.T) {
	tree, encSecret := newSenderTree(t)
	sender, err := tree.LeafForIndex(0)
	if err != nil {
		t.Fatalf("LeafForIndex: %v", err)
	}
	var cts [][]byte
	for range 5 {
		seq := sender.NextSequenceNumber()
		ct, err := sender.Encrypt([]byte("m"), []byte("aad"), seq)
		if err != nil {
			t.Fatalf("Encrypt(%d): %v", seq, err)
		}
		cts = append(cts, ct)
	}
	receiver := receiverLeaf(t, encSecret, 0)
	for _, i := range []int{4, 0, 2, 1, 3} {
		if _, err := receiver.Decrypt(cts[i], []byte("aad"), uint64(i)); err != nil {
			t.Fatalf("Decrypt(generation %d, out of order): %v", i, err)
		}
	}
}

// TestFinishSendOnlyMovesFromTheCurrentGeneration checks that FinishSend moves the ratchet only when it is at the
// generation that was sent, without caching that generation, and leaves the last generation of the epoch in place.
func TestFinishSendOnlyMovesFromTheCurrentGeneration(t *testing.T) {
	leaf := newRatchetTestLeaf(t)
	if err := leaf.FinishSend(3); err != nil {
		t.Fatalf("FinishSend(ahead of the ratchet): %v", err)
	}
	if got := leaf.CurrentGeneration(); got != 0 {
		t.Fatalf("FinishSend(3) at generation 0 moved the ratchet to %d", got)
	}
	if err := leaf.FinishSend(maxAEADSequence); err != nil {
		t.Fatalf("FinishSend(2^32-1): %v", err)
	}
	if got := leaf.CurrentGeneration(); got != 0 {
		t.Fatalf("FinishSend(2^32-1) moved the ratchet to %d", got)
	}
	if err := leaf.FinishSend(0); err != nil {
		t.Fatalf("FinishSend(0): %v", err)
	}
	if got := leaf.CurrentGeneration(); got != 1 {
		t.Fatalf("FinishSend(0) left the ratchet at %d, want 1", got)
	}
	if n := len(leaf.secretCache); n != 0 {
		t.Fatalf("FinishSend(0) cached %d generations, want 0", n)
	}
}

// TestSettleSentGenerationsDeletesWhatAnOlderSenderKept checks the state that a sender saved before it moved its
// ratchet after each send: the ratchet at the last generation sent and the sequence number one past it. After
// SettleSentGenerations the restored sender no longer opens that message.
func TestSettleSentGenerationsDeletesWhatAnOlderSenderKept(t *testing.T) {
	tree, encSecret := newSenderTree(t)
	leaf, err := tree.LeafForIndex(0)
	if err != nil {
		t.Fatalf("LeafForIndex: %v", err)
	}
	// What an older sender left behind: the key of generation 0 derived, the counter at 1 and no mark.
	if _, err := leaf.ApplicationKey(0); err != nil {
		t.Fatalf("ApplicationKey: %v", err)
	}
	leaf.SetSequenceNumber(1)
	ct, err := receiverLeaf(t, encSecret, 0).Encrypt([]byte("in flight"), nil, 0)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}

	old := restoreTreeState(t, tree, false)
	if err := old.SettleSentGenerations(0); err != nil {
		t.Fatalf("SettleSentGenerations: %v", err)
	}
	oleaf, err := old.LeafForIndex(0)
	if err != nil {
		t.Fatalf("LeafForIndex: %v", err)
	}
	if got := oleaf.CurrentGeneration(); got != 1 {
		t.Fatalf("settled ratchet at generation %d, want 1", got)
	}
	if pt, err := oleaf.Decrypt(ct, nil, 0); err == nil {
		t.Fatalf("the settled sender state still opens the message it sent: %q", pt)
	}
	// A leaf the tree never derived, and a leaf with nothing left to settle, are left alone.
	if err := old.SettleSentGenerations(3); err != nil {
		t.Fatalf("SettleSentGenerations(leaf not derived): %v", err)
	}
	if err := old.SettleSentGenerations(0); err != nil {
		t.Fatalf("SettleSentGenerations(settled leaf): %v", err)
	}
	if got := oleaf.CurrentGeneration(); got != 1 {
		t.Fatalf("settling again moved the ratchet to %d", got)
	}
}

// TestSettleSentGenerationsRefusesAJumpBeyondTheForwardLimit checks that a saved sequence number far ahead of the
// ratchet is refused instead of moving the ratchet past the forward limit.
func TestSettleSentGenerationsRefusesAJumpBeyondTheForwardLimit(t *testing.T) {
	tree, _ := newSenderTree(t)
	leaf, err := tree.LeafForIndex(2)
	if err != nil {
		t.Fatalf("LeafForIndex: %v", err)
	}
	leaf.SetSequenceNumber(uint64(tree.MaxForwardDistance()) + 1)
	if err := tree.SettleSentGenerations(2); err == nil {
		t.Fatal("a sequence number beyond the forward limit was settled")
	}
	if got := leaf.CurrentGeneration(); got != 0 {
		t.Fatalf("the refused settle moved the ratchet to %d", got)
	}
}

package secrettree

import (
	"bytes"
	"encoding/json"
	"testing"
	"time"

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

// advanceInOrder consumes generations [0, upTo) in order, as an honest sender's messages arrive.
func advanceInOrder(t *testing.T, leaf *LeafSecret, upTo uint32) {
	t.Helper()
	for gen := range upTo {
		if _, err := leaf.ApplicationKey(gen); err != nil {
			t.Fatalf("in-order ApplicationKey(%d): %v", gen, err)
		}
	}
}

// TestRatchetCacheEvictsOldestGeneration checks bounded cache eviction while retaining recently skipped generations.
func TestRatchetCacheEvictsOldestGeneration(t *testing.T) {
	leaf := newRatchetTestLeaf(t)
	advanceInOrder(t, leaf, 2100)
	if got := len(leaf.secretCache); got != maxCachedGenerations {
		t.Fatalf("cache size after 2100 in-order generations = %d, want %d", got, maxCachedGenerations)
	}

	// Generation 2100 is skipped, then 2101 arrives first, and 2100 arrives late.
	if _, err := leaf.ApplicationKey(2101); err != nil {
		t.Fatalf("ApplicationKey(2101): %v", err)
	}
	if _, err := leaf.ApplicationKey(2100); err != nil {
		t.Fatalf("late ApplicationKey(2100) with a full cache: %v", err)
	}
	if got := len(leaf.secretCache); got != maxCachedGenerations {
		t.Fatalf("cache size after eviction = %d, want %d", got, maxCachedGenerations)
	}
	if got := len(leaf.secretCacheOrder); got != maxCachedGenerations {
		t.Fatalf("cache order size = %d, want %d (order and map must stay in step)", got, maxCachedGenerations)
	}
}

// TestRatchetForwardJumpRetainsSkippedGenerations checks that delayed generations remain available after an allowed forward jump.
func TestRatchetForwardJumpRetainsSkippedGenerations(t *testing.T) {
	leaf := newRatchetTestLeaf(t)
	advanceInOrder(t, leaf, 2100)
	if _, err := leaf.ApplicationKey(2100 + DefaultMaxForwardDistance - 1); err != nil {
		t.Fatalf("jump to the edge of the forward window: %v", err)
	}
	for gen := uint32(2100); gen < 2110; gen++ {
		if _, err := leaf.ApplicationKey(gen); err != nil {
			t.Errorf("honest ApplicationKey(%d) after a forward jump: %v", gen, err)
		}
	}
}

// TestPendingDecryptionCommitsRatchetAdvance checks that provisional decryption changes the ratchet only when committed.
func TestPendingDecryptionCommitsRatchetAdvance(t *testing.T) {
	leaf := newRatchetTestLeaf(t)

	pending, err := leaf.BeginDecryption(5)
	if err != nil {
		t.Fatalf("BeginDecryption(5): %v", err)
	}
	if gen := leaf.CurrentGeneration(); gen != 0 {
		t.Fatalf("BeginDecryption moved the ratchet to %d, want 0", gen)
	}
	pendingKey, err := pending.Key(false)
	if err != nil {
		t.Fatalf("pending.Key: %v", err)
	}
	pending.Discard()
	if got := len(leaf.secretCache); got != 0 {
		t.Fatalf("Discard left %d cached generation(s), want 0", got)
	}
	if gen := leaf.CurrentGeneration(); gen != 0 {
		t.Fatalf("Discard moved the ratchet to %d, want 0", gen)
	}

	// The keys derived by BeginDecryption are the keys that the committing API derives.
	directKey, err := leaf.ApplicationKey(5)
	if err != nil {
		t.Fatalf("ApplicationKey(5): %v", err)
	}
	if !bytes.Equal(pendingKey, directKey) {
		t.Fatal("pending key for generation 5 differs from ApplicationKey(5)")
	}

	// A committed pending decryption moves the leaf to its generation.
	committed, err := leaf.BeginDecryption(9)
	if err != nil {
		t.Fatalf("BeginDecryption(9): %v", err)
	}
	committedKey, err := committed.Key(false)
	if err != nil {
		t.Fatalf("committed.Key: %v", err)
	}
	committed.Commit()
	if gen := leaf.CurrentGeneration(); gen != 9 {
		t.Fatalf("after Commit the ratchet is at %d, want 9", gen)
	}
	afterCommit, err := leaf.ApplicationKey(9)
	if err != nil {
		t.Fatalf("ApplicationKey(9) after Commit: %v", err)
	}
	if !bytes.Equal(committedKey, afterCommit) {
		t.Fatal("committed key for generation 9 differs from ApplicationKey(9)")
	}
}

// TestPendingDecryptionRejectsExcessiveForwardDistance checks rejection of excessive provisional derivation without moving the ratchet.
func TestPendingDecryptionRejectsExcessiveForwardDistance(t *testing.T) {
	leaf := newRatchetTestLeaf(t)
	if _, err := leaf.BeginDecryption(DefaultMaxForwardDistance + 1); err == nil {
		t.Fatal("BeginDecryption beyond the forward window: err = nil, want rejection")
	}
	if gen := leaf.CurrentGeneration(); gen != 0 {
		t.Fatalf("refused generation moved the ratchet to %d, want 0", gen)
	}
}

// TestRatchetForwardDistanceConfiguration checks default and custom forward limits, invalid settings, existing and new leaves, and restoration defaults.
func TestRatchetForwardDistanceConfiguration(t *testing.T) {
	encSecret, err := ciphersuite.NewSecretRandom(32)
	if err != nil {
		t.Fatalf("NewSecretRandom: %v", err)
	}
	tree, err := NewTree(encSecret, 4, ciphersuite.MLS128DHKEMP256)
	if err != nil {
		t.Fatalf("NewTree: %v", err)
	}

	if got := tree.MaxForwardDistance(); got != DefaultMaxForwardDistance {
		t.Fatalf("MaxForwardDistance() = %d, want default %d", got, DefaultMaxForwardDistance)
	}
	if DefaultMaxForwardDistance != 1000 {
		t.Errorf("DefaultMaxForwardDistance = %d, want 1000 (see its documentation)", DefaultMaxForwardDistance)
	}

	existing, err := tree.LeafForIndex(0)
	if err != nil {
		t.Fatalf("LeafForIndex(0): %v", err)
	}

	// A zero limit would reject the next in-order generation, so it must be refused
	// and the current limit must stay in place.
	if err := tree.SetMaxForwardDistance(0); err == nil {
		t.Fatal("SetMaxForwardDistance(0) succeeded, want error")
	}
	if got := tree.MaxForwardDistance(); got != DefaultMaxForwardDistance {
		t.Errorf("failed SetMaxForwardDistance(0) changed the limit to %d", got)
	}

	if err := tree.SetMaxForwardDistance(10); err != nil {
		t.Fatalf("SetMaxForwardDistance(10): %v", err)
	}
	if got := tree.MaxForwardDistance(); got != 10 {
		t.Fatalf("MaxForwardDistance() = %d after set, want 10", got)
	}

	// The leaf created before the change honours the new limit: 10 steps are
	// allowed, and 11 steps beyond the current generation (10) are not.
	if _, err := existing.ApplicationKey(10); err != nil {
		t.Errorf("existing leaf: ApplicationKey(10) within limit 10: %v", err)
	}
	if _, err := existing.ApplicationKey(21); err == nil {
		t.Error("existing leaf: ApplicationKey(21) succeeded, want rejection beyond limit 10")
	}

	// A leaf created after the change gets the same limit.
	fresh, err := tree.LeafForIndex(1)
	if err != nil {
		t.Fatalf("LeafForIndex(1): %v", err)
	}
	if _, err := fresh.ApplicationKey(11); err == nil {
		t.Error("fresh leaf: ApplicationKey(11) succeeded, want rejection beyond limit 10")
	}
	if got := fresh.CurrentGeneration(); got != 0 {
		t.Errorf("fresh leaf: CurrentGeneration = %d after rejected jump, want 0", got)
	}
	if _, err := fresh.ApplicationKey(10); err != nil {
		t.Errorf("fresh leaf: ApplicationKey(10) within limit 10: %v", err)
	}

	// The limit is local policy: a restored tree starts again from the default.
	restored, err := UnmarshalFull(tree.MarshalFull(), ciphersuite.MLS128DHKEMP256)
	if err != nil {
		t.Fatalf("UnmarshalFull: %v", err)
	}
	if got := restored.MaxForwardDistance(); got != DefaultMaxForwardDistance {
		t.Errorf("restored MaxForwardDistance() = %d, want default %d", got, DefaultMaxForwardDistance)
	}
}

// TestRatchetForwardDistance checks fast rejection of excessive generation jumps without advancing the leaf and preserves valid reordered keys.
func TestRatchetForwardDistance(t *testing.T) {
	const hostileGen = uint32(1000000)

	ops := []struct {
		name string
		call func(ls *LeafSecret, gen uint32) error
	}{
		{"ApplicationKey", func(ls *LeafSecret, gen uint32) error {
			_, err := ls.ApplicationKey(gen)
			return err
		}},
		{"ApplicationNonce", func(ls *LeafSecret, gen uint32) error {
			_, err := ls.ApplicationNonce(gen)
			return err
		}},
		{"HandshakeKey", func(ls *LeafSecret, gen uint32) error {
			_, err := ls.HandshakeKey(gen)
			return err
		}},
		{"HandshakeNonce", func(ls *LeafSecret, gen uint32) error {
			_, err := ls.HandshakeNonce(gen)
			return err
		}},
	}

	for _, op := range ops {
		t.Run("reject_"+op.name, func(t *testing.T) {
			leaf := newRatchetTestLeaf(t)

			start := time.Now()
			err := op.call(leaf, hostileGen)
			elapsed := time.Since(start)
			if err == nil {
				t.Fatalf("%s(%d) succeeded after %v, want forward-distance rejection", op.name, hostileGen, elapsed)
			}
			if elapsed > 50*time.Millisecond {
				t.Errorf("%s(%d) rejected after %v, want < 50ms", op.name, hostileGen, elapsed)
			}
			if got := leaf.CurrentGeneration(); got != 0 {
				t.Fatalf("CurrentGeneration = %d after rejected jump, want 0", got)
			}
			// The leaf must still serve the legitimate next generation.
			if _, err := leaf.ApplicationKey(1); err != nil {
				t.Errorf("ApplicationKey(1) after rejected jump: %v", err)
			}
		})
	}

	t.Run("control_in_order_and_reordered_within_window", func(t *testing.T) {
		leaf := newRatchetTestLeaf(t)

		// Normal in-order receive over 500 generations.
		keys := make([][]byte, 500)
		for gen := range uint32(500) {
			key, err := leaf.ApplicationKey(gen)
			if err != nil {
				t.Fatalf("in-order ApplicationKey(%d): %v", gen, err)
			}
			keys[gen] = key
		}

		// Reordered delivery: generation 250 is behind the ratchet and must still decrypt.
		key250, err := leaf.ApplicationKey(250)
		if err != nil {
			t.Fatalf("reordered ApplicationKey(250): %v", err)
		}
		if !bytes.Equal(key250, keys[250]) {
			t.Error("reordered ApplicationKey(250) differs from the in-order key")
		}

		// A jump of exactly 1000 steps from generation 499 is still allowed.
		if _, err := leaf.ApplicationKey(499 + 1000); err != nil {
			t.Fatalf("ApplicationKey(1499) at the window edge: %v", err)
		}
		// One step beyond the window is rejected and leaves the leaf at 1499.
		if _, err := leaf.ApplicationKey(1499 + 1001); err == nil {
			t.Fatal("ApplicationKey(2500) succeeded, want rejection beyond the forward window")
		}
		if got := leaf.CurrentGeneration(); got != 1499 {
			t.Errorf("CurrentGeneration = %d after rejected jump, want 1499", got)
		}
	})
}

// newRatchetTestLeaf returns leaf 0 of a fresh four-leaf secret tree, at generation 0.
func newRatchetTestLeaf(t *testing.T) *LeafSecret {
	t.Helper()
	encSecret, err := ciphersuite.NewSecretRandom(32)
	if err != nil {
		t.Fatalf("NewSecretRandom: %v", err)
	}
	tree, err := NewTree(encSecret, 4, ciphersuite.MLS128DHKEMP256)
	if err != nil {
		t.Fatalf("NewTree: %v", err)
	}
	leaf, err := tree.LeafForIndex(0)
	if err != nil {
		t.Fatalf("LeafForIndex(0): %v", err)
	}
	return leaf
}

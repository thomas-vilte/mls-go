package secrettree

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/thomas-vilte/mls-go/ciphersuite"
	"github.com/thomas-vilte/mls-go/internal/tls"
)

// ============================================================================
// Tree creation
// ============================================================================

func TestSecretTreeCreation(t *testing.T) {
	encSecret, err := ciphersuite.NewSecretRandom(32)
	if err != nil {
		t.Fatalf("NewSecretRandom: %v", err)
	}
	tree, err := NewTree(encSecret, 4, ciphersuite.MLS128DHKEMP256)
	if err != nil {
		t.Fatalf("NewTree: %v", err)
	}
	if tree.LeafCount() != 4 {
		t.Errorf("LeafCount = %d, want 4", tree.LeafCount())
	}
	if tree.Generation() != 0 {
		t.Errorf("Generation = %d, want 0", tree.Generation())
	}
}

func TestLeafForIndex_OutOfRange(t *testing.T) {
	encSecret, _ := ciphersuite.NewSecretRandom(32)
	tree, _ := NewTree(encSecret, 4, ciphersuite.MLS128DHKEMP256)
	if _, err := tree.LeafForIndex(4); err == nil {
		t.Error("expected error for out-of-range leaf index")
	}
}

// ============================================================================
// Application ratchet — RFC 9420 §9.1
// ============================================================================

func TestApplicationKey_SizeAndDiverge(t *testing.T) {
	encSecret, _ := ciphersuite.NewSecretRandom(32)
	tree, _ := NewTree(encSecret, 4, ciphersuite.MLS128DHKEMP256)
	leaf, _ := tree.LeafForIndex(0)

	k0, err := leaf.ApplicationKey(0)
	if err != nil {
		t.Fatalf("ApplicationKey(0): %v", err)
	}
	if len(k0) != 16 {
		t.Errorf("key len = %d, want 16", len(k0))
	}

	n0, err := leaf.ApplicationNonce(0)
	if err != nil {
		t.Fatalf("ApplicationNonce(0): %v", err)
	}
	if len(n0) != 12 {
		t.Errorf("nonce len = %d, want 12", len(n0))
	}

	// Different generations → different outputs.
	k1, _ := leaf.ApplicationKey(1)
	if bytes.Equal(k0, k1) {
		t.Error("ApplicationKey: gen 0 and gen 1 must differ")
	}
	n1, _ := leaf.ApplicationNonce(1)
	if bytes.Equal(n0, n1) {
		t.Error("ApplicationNonce: gen 0 and gen 1 must differ")
	}
}

// ============================================================================
// Handshake ratchet — RFC 9420 §9.1
// ============================================================================

func TestHandshakeKey_SizeAndDiverge(t *testing.T) {
	encSecret, _ := ciphersuite.NewSecretRandom(32)
	tree, _ := NewTree(encSecret, 4, ciphersuite.MLS128DHKEMP256)
	leaf, _ := tree.LeafForIndex(0)

	hk0, err := leaf.HandshakeKey(0)
	if err != nil {
		t.Fatalf("HandshakeKey(0): %v", err)
	}
	if len(hk0) != 16 {
		t.Errorf("key len = %d, want 16", len(hk0))
	}

	hn0, err := leaf.HandshakeNonce(0)
	if err != nil {
		t.Fatalf("HandshakeNonce(0): %v", err)
	}
	if len(hn0) != 12 {
		t.Errorf("nonce len = %d, want 12", len(hn0))
	}

	hk1, _ := leaf.HandshakeKey(1)
	if bytes.Equal(hk0, hk1) {
		t.Error("HandshakeKey: gen 0 and gen 1 must differ")
	}
}

// TestHandshakeAppKeysDiffer verifies that handshake and application ratchets
// produce distinct keys for the same generation (RFC 9420 §9.1).
func TestHandshakeAppKeysDiffer(t *testing.T) {
	encSecret, _ := ciphersuite.NewSecretRandom(32)
	tree, _ := NewTree(encSecret, 4, ciphersuite.MLS128DHKEMP256)
	leaf, _ := tree.LeafForIndex(0)

	appKey, _ := leaf.ApplicationKey(0)
	hsKey, _ := leaf.HandshakeKey(0)
	if bytes.Equal(appKey, hsKey) {
		t.Error("application and handshake keys must differ for the same generation")
	}
}

// ============================================================================
// Advance — forward secrecy (RFC 9420 §9.1)
// ============================================================================

// TestAdvance_ForwardSecrecy verifies that Advance() bumps CurrentGeneration and
// that keys derived after Advance differ from those before.
func TestAdvance_ForwardSecrecy(t *testing.T) {
	encSecret, _ := ciphersuite.NewSecretRandom(32)
	tree, _ := NewTree(encSecret, 4, ciphersuite.MLS128DHKEMP256)
	leaf, _ := tree.LeafForIndex(0)

	// Derive gen-0 key before advancing.
	keyBefore, err := leaf.ApplicationKey(0)
	if err != nil {
		t.Fatalf("ApplicationKey(0) before Advance: %v", err)
	}

	if err := leaf.Advance(); err != nil {
		t.Fatalf("Advance: %v", err)
	}
	if leaf.CurrentGeneration() != 1 {
		t.Errorf("CurrentGeneration = %d, want 1", leaf.CurrentGeneration())
	}

	// After advancing, gen-1 key must differ from gen-0.
	keyAfter, err := leaf.ApplicationKey(1)
	if err != nil {
		t.Fatalf("ApplicationKey(1) after Advance: %v", err)
	}
	if bytes.Equal(keyBefore, keyAfter) {
		t.Error("key must change after Advance")
	}
}

// ============================================================================
// CurrentGeneration
// ============================================================================

func TestCurrentGeneration(t *testing.T) {
	encSecret, _ := ciphersuite.NewSecretRandom(32)
	tree, _ := NewTree(encSecret, 4, ciphersuite.MLS128DHKEMP256)
	leaf, _ := tree.LeafForIndex(0)

	if leaf.CurrentGeneration() != 0 {
		t.Errorf("initial generation = %d, want 0", leaf.CurrentGeneration())
	}
	if err := leaf.Advance(); err != nil {
		t.Fatalf("Advance: %v", err)
	}
	if leaf.CurrentGeneration() != 1 {
		t.Errorf("after Advance generation = %d, want 1", leaf.CurrentGeneration())
	}
	if err := leaf.Advance(); err != nil {
		t.Fatalf("Advance: %v", err)
	}
	if leaf.CurrentGeneration() != 2 {
		t.Errorf("after 2x Advance generation = %d, want 2", leaf.CurrentGeneration())
	}
}

// ============================================================================
// DeleteLeaf — RFC 9420 §9.1 forward secrecy
// ============================================================================

// TestDeleteLeaf verifies that after DeleteLeaf the ratchet secrets are zeroed
// so that subsequent decrypt attempts fail (keys are no longer meaningful).
func TestDeleteLeaf(t *testing.T) {
	encSecret, _ := ciphersuite.NewSecretRandom(32)
	tree, _ := NewTree(encSecret, 4, ciphersuite.MLS128DHKEMP256)
	leaf, _ := tree.LeafForIndex(0)

	// Encrypt a message before deletion.
	plaintext := []byte("secret message")
	seqNum := leaf.NextSequenceNumber()
	ciphertext, err := leaf.Encrypt(plaintext, nil, seqNum)
	if err != nil {
		t.Fatalf("Encrypt before DeleteLeaf: %v", err)
	}

	leaf.DeleteLeaf()

	// After deletion, secrets are nil — key derivation MUST fail (RFC §9.2).
	if _, err := leaf.ApplicationKey(0); err == nil {
		t.Error("ApplicationKey after DeleteLeaf should fail: secrets are deleted")
	}

	// Decryption after deletion must also fail.
	if _, err := leaf.Decrypt(ciphertext, nil, seqNum); err == nil {
		t.Error("Decrypt after DeleteLeaf should fail: secrets are deleted")
	}
}

// ============================================================================
// Encrypt / Decrypt roundtrip
// ============================================================================

func TestEncryptDecrypt(t *testing.T) {
	encSecret, _ := ciphersuite.NewSecretRandom(32)
	tree, _ := NewTree(encSecret, 4, ciphersuite.MLS128DHKEMP256)
	leaf, _ := tree.LeafForIndex(0)

	plaintext := []byte("Hello, MLS!")
	aad := []byte("additional data")
	seqNum := leaf.NextSequenceNumber()

	ct, err := leaf.Encrypt(plaintext, aad, seqNum)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	// The sender deleted the secrets of the generation it sent, so another tree of the epoch opens the message.
	receiver := receiverLeaf(t, encSecret, 0)
	got, err := receiver.Decrypt(ct, aad, seqNum)
	if err != nil {
		t.Fatalf("Decrypt: %v", err)
	}
	if !bytes.Equal(plaintext, got) {
		t.Errorf("decrypted = %q, want %q", got, plaintext)
	}
}

func TestDecrypt_WrongAAD(t *testing.T) {
	encSecret, _ := ciphersuite.NewSecretRandom(32)
	tree, _ := NewTree(encSecret, 4, ciphersuite.MLS128DHKEMP256)
	leaf, _ := tree.LeafForIndex(0)

	seqNum := leaf.NextSequenceNumber()
	ct, _ := leaf.Encrypt([]byte("msg"), []byte("aad"), seqNum)
	receiver := receiverLeaf(t, encSecret, 0)
	if _, err := receiver.Decrypt(ct, []byte("wrong-aad"), seqNum); err == nil {
		t.Error("Decrypt should fail with wrong AAD")
	}
}

// ============================================================================
// SequenceNumber
// ============================================================================

func TestSequenceNumber(t *testing.T) {
	encSecret, _ := ciphersuite.NewSecretRandom(32)
	tree, _ := NewTree(encSecret, 4, ciphersuite.MLS128DHKEMP256)
	leaf, _ := tree.LeafForIndex(0)

	if leaf.NextSequenceNumber() != 0 {
		t.Error("first NextSequenceNumber should be 0")
	}
	if leaf.NextSequenceNumber() != 1 {
		t.Error("second NextSequenceNumber should be 1")
	}
	leaf.SetSequenceNumber(100)
	if leaf.NextSequenceNumber() != 100 {
		t.Error("after SetSequenceNumber(100), next should be 100")
	}
}

func TestMarshalFullRoundTripPreservesLeafState(t *testing.T) {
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
		t.Fatalf("LeafForIndex: %v", err)
	}

	if err := leaf.Advance(); err != nil {
		t.Fatalf("Advance: %v", err)
	}
	seq0 := leaf.NextSequenceNumber()
	if seq0 != 0 {
		t.Fatalf("first sequence = %d, want 0", seq0)
	}
	seq1 := leaf.NextSequenceNumber()
	if seq1 != 1 {
		t.Fatalf("second sequence = %d, want 1", seq1)
	}

	beforeKey, err := leaf.ApplicationKey(1)
	if err != nil {
		t.Fatalf("ApplicationKey(1): %v", err)
	}
	beforeNonce, err := leaf.ApplicationNonce(1)
	if err != nil {
		t.Fatalf("ApplicationNonce(1): %v", err)
	}

	state := tree.MarshalFull()
	restored, err := UnmarshalFull(state, ciphersuite.MLS128DHKEMP256)
	if err != nil {
		t.Fatalf("UnmarshalFull: %v", err)
	}
	restoredLeaf, err := restored.LeafForIndex(0)
	if err != nil {
		t.Fatalf("restored LeafForIndex: %v", err)
	}

	if got := restoredLeaf.CurrentGeneration(); got != 1 {
		t.Fatalf("restored generation = %d, want 1", got)
	}
	if got := restoredLeaf.NextSequenceNumber(); got != 2 {
		t.Fatalf("restored next sequence = %d, want 2", got)
	}

	afterKey, err := restoredLeaf.ApplicationKey(1)
	if err != nil {
		t.Fatalf("restored ApplicationKey(1): %v", err)
	}
	afterNonce, err := restoredLeaf.ApplicationNonce(1)
	if err != nil {
		t.Fatalf("restored ApplicationNonce(1): %v", err)
	}
	if !bytes.Equal(beforeKey, afterKey) {
		t.Fatal("restored application key mismatch")
	}
	if !bytes.Equal(beforeNonce, afterNonce) {
		t.Fatal("restored application nonce mismatch")
	}
}

// ============================================================================
// IncrementGeneration
// ============================================================================

func TestGenerationIncrement(t *testing.T) {
	encSecret, _ := ciphersuite.NewSecretRandom(32)
	tree, _ := NewTree(encSecret, 4, ciphersuite.MLS128DHKEMP256)

	if tree.Generation() != 0 {
		t.Error("initial tree generation should be 0")
	}
	tree.IncrementGeneration()
	if tree.Generation() != 1 {
		t.Errorf("after IncrementGeneration = %d, want 1", tree.Generation())
	}

	leaf, _ := tree.LeafForIndex(0)
	if leaf.generation != 1 {
		t.Errorf("leaf generation = %d, want 1", leaf.generation)
	}
}

// ============================================================================
// Multiple leaves produce distinct secrets
// ============================================================================

func TestMultipleLeaves_DistinctKeys(t *testing.T) {
	encSecret, _ := ciphersuite.NewSecretRandom(32)
	tree, _ := NewTree(encSecret, 8, ciphersuite.MLS128DHKEMP256)

	keys := make([][]byte, 3)
	for i := range keys {
		leaf, _ := tree.LeafForIndex(uint32(i))
		k, err := leaf.ApplicationKey(0)
		if err != nil {
			t.Fatalf("ApplicationKey leaf %d: %v", i, err)
		}
		keys[i] = k
	}
	for i := 0; i < len(keys); i++ {
		for j := i + 1; j < len(keys); j++ {
			if bytes.Equal(keys[i], keys[j]) {
				t.Errorf("leaves %d and %d share the same key", i, j)
			}
		}
	}
}

// ============================================================================
// Marshal / Unmarshal
// ============================================================================

func TestMarshalUnmarshal(t *testing.T) {
	encSecret, _ := ciphersuite.NewSecretRandom(32)
	tree, _ := NewTree(encSecret, 4, ciphersuite.MLS128DHKEMP256)
	tree.IncrementGeneration()

	data := tree.Marshal()
	tree2, err := Unmarshal(data, ciphersuite.MLS128DHKEMP256)
	if err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	if tree2.LeafCount() != tree.LeafCount() {
		t.Errorf("LeafCount = %d, want %d", tree2.LeafCount(), tree.LeafCount())
	}
	if tree2.Generation() != tree.Generation() {
		t.Errorf("Generation = %d, want %d", tree2.Generation(), tree.Generation())
	}
}

// TestZeroErasesTreeSecrets checks that Zero wipes the root and a cached leaf, and rejects later leaf lookups.
func TestZeroErasesTreeSecrets(t *testing.T) {
	tree := newRestoreTestTree(t, 2)
	leaf, err := tree.LeafForIndex(0)
	if err != nil {
		t.Fatalf("LeafForIndex(0): %v", err)
	}
	root := tree.encryptionSecret.AsSlice()
	tree.Zero()

	if len(root) == 0 || !allZero(root) {
		t.Error("root secret was not erased")
	}
	if leaf.leafSecret != nil || leaf.handshakeRatchetSecret != nil || leaf.applicationRatchetSecret != nil {
		t.Error("cached leaf still has secrets after Zero")
	}
	if len(tree.leafCache) != 0 {
		t.Error("leaf cache was not cleared")
	}
	if _, err := tree.LeafForIndex(1); err == nil {
		t.Error("LeafForIndex accepted an erased tree")
	}
}

// TestUnmarshalFullKeepsSuiteHash checks that a CS5 tree restored with UnmarshalFull derives the same keys as the
// original, both for a leaf that was already cached (restored ratchet keys) and for a new leaf (restored
// encryption_secret). Restoring the secrets with the SHA-256 default of ciphersuite.NewSecret gave different keys.
func TestUnmarshalFullKeepsSuiteHash(t *testing.T) {
	cs := ciphersuite.MLS256DHKEMP521AES256GCM
	encSecret, err := ciphersuite.NewSecretRandomCS(cs)
	if err != nil {
		t.Fatalf("NewSecretRandomCS: %v", err)
	}
	tree, err := NewTree(encSecret, 4, cs)
	if err != nil {
		t.Fatalf("NewTree: %v", err)
	}

	appKey := func(tr *Tree, index uint32) []byte {
		t.Helper()
		leaf, err := tr.LeafForIndex(index)
		if err != nil {
			t.Fatalf("LeafForIndex(%d): %v", index, err)
		}
		key, err := leaf.ApplicationKey(0)
		if err != nil {
			t.Fatalf("ApplicationKey(%d): %v", index, err)
		}
		return key
	}
	// Leaf 1 is cached when the tree is saved. Leaf 2 is derived after the restore.
	want1 := appKey(tree, 1)
	want2 := appKey(tree, 2)

	restored, err := UnmarshalFull(tree.MarshalFull(), cs)
	if err != nil {
		t.Fatalf("UnmarshalFull: %v", err)
	}
	if got := appKey(restored, 1); !bytes.Equal(got, want1) {
		t.Errorf("cached leaf 1: key differs after UnmarshalFull (cs=%v)", cs)
	}
	if got := appKey(restored, 2); !bytes.Equal(got, want2) {
		t.Errorf("derived leaf 2: key differs after UnmarshalFull (cs=%v)", cs)
	}
}

// TestUnmarshalRejectsUnsupportedSuite checks that a cipher suite that is not implemented is rejected, instead of
// restoring the tree with SHA-256 without an error.
func TestUnmarshalRejectsUnsupportedSuite(t *testing.T) {
	const unsupported = ciphersuite.MLS256DHKEMX448AES256GCM

	cs := ciphersuite.MLS256DHKEMP521AES256GCM
	encSecret, err := ciphersuite.NewSecretRandomCS(cs)
	if err != nil {
		t.Fatalf("NewSecretRandomCS: %v", err)
	}
	tree, err := NewTree(encSecret, 2, cs)
	if err != nil {
		t.Fatalf("NewTree: %v", err)
	}

	if _, err := UnmarshalFull(tree.MarshalFull(), unsupported); !errors.Is(err, ciphersuite.ErrUnsupportedSuite) {
		t.Errorf("UnmarshalFull(cs=%v): err = %v, want ErrUnsupportedSuite", unsupported, err)
	}
	if _, err := Unmarshal(tree.Marshal(), unsupported); !errors.Is(err, ciphersuite.ErrUnsupportedSuite) {
		t.Errorf("Unmarshal(cs=%v): err = %v, want ErrUnsupportedSuite", unsupported, err)
	}
}

const restoreTestSuite = ciphersuite.MLS128DHKEMP256

func newRestoreTestTree(t *testing.T, leaves uint32) *Tree {
	t.Helper()
	root, err := ciphersuite.NewSecretRandomCS(restoreTestSuite)
	if err != nil {
		t.Fatalf("NewSecretRandomCS: %v", err)
	}
	tree, err := NewTree(root, leaves, restoreTestSuite)
	if err != nil {
		t.Fatalf("NewTree: %v", err)
	}
	return tree
}

// saveTreeState round-trips a tree state through JSON, as a store does.
func saveTreeState(t *testing.T, ts *TreeState) *TreeState {
	t.Helper()
	raw, err := json.Marshal(ts)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	var out TreeState
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("json.Unmarshal: %v", err)
	}
	return &out
}

// assertLeafSecretsDeleted checks the in-memory representation of a deleted leaf after restore.
func assertLeafSecretsDeleted(t *testing.T, leaf *LeafSecret) {
	t.Helper()
	if leaf.leafSecret != nil || leaf.handshakeRatchetSecret != nil || leaf.applicationRatchetSecret != nil {
		t.Fatal("restore created secrets for a deleted leaf")
	}
}

// TestDeletedLeafStaysDeletedAfterRestore checks that saving and restoring the tree preserves the
// deletion marker for one leaf and allows another leaf to be initialized.
func TestDeletedLeafStaysDeletedAfterRestore(t *testing.T) {
	tree := newRestoreTestTree(t, 4)
	leaf, err := tree.LeafForIndex(1)
	if err != nil {
		t.Fatalf("LeafForIndex: %v", err)
	}
	leaf.DeleteLeaf()

	restored, err := UnmarshalFull(saveTreeState(t, tree.MarshalFull()), restoreTestSuite)
	if err != nil {
		t.Fatalf("UnmarshalFull: %v", err)
	}
	restoredLeaf, err := restored.LeafForIndex(1)
	if err != nil {
		t.Fatalf("LeafForIndex(1): %v", err)
	}
	assertLeafSecretsDeleted(t, restoredLeaf)

	other, err := restored.LeafForIndex(2)
	if err != nil {
		t.Fatalf("LeafForIndex(2): %v", err)
	}
	if other.leafSecret == nil || other.handshakeRatchetSecret == nil || other.applicationRatchetSecret == nil {
		t.Fatal("restore did not initialize the live leaf's secrets")
	}
}

// TestOneLeafTreeKeepsRootAfterDeleteLeaf checks that deleting the only leaf of a tree erases the leaf and not
// the root it was derived from, so the tree can still be saved and restored, and the leaf stays deleted.
func TestOneLeafTreeKeepsRootAfterDeleteLeaf(t *testing.T) {
	tree := newRestoreTestTree(t, 1)
	leaf, err := tree.LeafForIndex(0)
	if err != nil {
		t.Fatalf("LeafForIndex: %v", err)
	}
	root := tree.MarshalFull().EncryptionSecret
	leaf.DeleteLeaf()

	saved := saveTreeState(t, tree.MarshalFull())
	if !bytes.Equal(saved.EncryptionSecret, root) {
		t.Fatal("deleting the leaf changed the saved tree root")
	}
	restored, err := UnmarshalFull(saved, restoreTestSuite)
	if err != nil {
		t.Fatalf("UnmarshalFull after DeleteLeaf on a one-leaf tree: %v", err)
	}
	restoredLeaf, err := restored.LeafForIndex(0)
	if err != nil {
		t.Fatalf("LeafForIndex: %v", err)
	}
	assertLeafSecretsDeleted(t, restoredLeaf)
}

// TestRestoreRejectsMalformedTreeSecrets checks that UnmarshalFull refuses a root or leaf secret that is not Nh
// bytes or is all zeros, and a leaf that has only some of its secrets. A valid state is restored.
func TestRestoreRejectsMalformedTreeSecrets(t *testing.T) {
	nh := restoreTestSuite.HashLength()
	build := func() *TreeState {
		tree := newRestoreTestTree(t, 4)
		if _, err := tree.LeafForIndex(0); err != nil {
			t.Fatalf("LeafForIndex: %v", err)
		}
		return saveTreeState(t, tree.MarshalFull())
	}
	if _, err := UnmarshalFull(build(), restoreTestSuite); err != nil {
		t.Fatalf("a valid state was refused: %v", err)
	}

	type leafField struct {
		name string
		get  func(*LeafState) *[]byte
	}
	fields := []leafField{
		{"leaf_secret", func(l *LeafState) *[]byte { return &l.LeafSecret }},
		{"handshake_secret", func(l *LeafState) *[]byte { return &l.HandshakeSecret }},
		{"application_secret", func(l *LeafState) *[]byte { return &l.ApplicationSecret }},
	}
	tamperLeaf := func(f leafField, value func([]byte) []byte) func(*TreeState) {
		return func(s *TreeState) {
			l := s.LeafStates[0]
			p := f.get(&l)
			*p = value(*p)
			s.LeafStates[0] = l
		}
	}

	type malformedCase struct {
		name   string
		tamper func(*TreeState)
		want   string
	}
	cases := []malformedCase{
		{"root/zeros", func(s *TreeState) { s.EncryptionSecret = make([]byte, nh) }, "encryption_secret is all zeros"},
		{"root/short", func(s *TreeState) { s.EncryptionSecret = s.EncryptionSecret[:nh-1] }, fmt.Sprintf("encryption_secret is %d bytes, want %d", nh-1, nh)},
		{"root/long", func(s *TreeState) { s.EncryptionSecret = append(s.EncryptionSecret, 1) }, fmt.Sprintf("encryption_secret is %d bytes, want %d", nh+1, nh)},
	}
	for _, f := range fields {
		cases = append(cases,
			malformedCase{f.name + "/zeros", tamperLeaf(f, func(b []byte) []byte { return make([]byte, len(b)) }), "leaf 0 " + f.name + " is all zeros"},
			malformedCase{f.name + "/short", tamperLeaf(f, func(b []byte) []byte { return b[:nh-1] }), fmt.Sprintf("leaf 0 %s is %d bytes, want %d", f.name, nh-1, nh)},
			malformedCase{f.name + "/missing", tamperLeaf(f, func([]byte) []byte { return nil }), fmt.Sprintf("leaf 0 %s is 0 bytes, want %d", f.name, nh)},
		)
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			st := build()
			tc.tamper(st)
			_, err := UnmarshalFull(st, restoreTestSuite)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("UnmarshalFull error = %v, want one containing %q", err, tc.want)
			}
		})
	}
}

// encodeCompactTree encodes a tree in the format of Tree.Marshal: VL(encryption_secret) || leaf_count || generation.
func encodeCompactTree(secret []byte, leafCount uint32, trailing ...byte) []byte {
	w := tls.NewWriter()
	w.WriteVLBytes(secret)
	w.WriteUint32(leafCount)
	w.WriteUint64(0)
	return append(w.Bytes(), trailing...)
}

// TestUnmarshalRefusesWhatUnmarshalFullRefuses checks that Unmarshal applies the checks of UnmarshalFull:
// no trailing bytes, leaf_count > 0, and an encryption_secret of Nh bytes that is not all zeros.
func TestUnmarshalRefusesWhatUnmarshalFullRefuses(t *testing.T) {
	cs := ciphersuite.MLS128DHKEMP256
	good := bytes.Repeat([]byte{7}, cs.HashLength())
	if _, err := Unmarshal(encodeCompactTree(good, 2), cs); err != nil {
		t.Fatalf("Unmarshal(valid): %v", err)
	}
	cases := []struct {
		name string
		data []byte
	}{
		{"trailing bytes", encodeCompactTree(good, 2, 0xAA, 0xBB)},
		{"leaf_count 0", encodeCompactTree(good, 0)},
		{"short secret", encodeCompactTree(good[:16], 2)},
		{"all-zero secret", encodeCompactTree(make([]byte, cs.HashLength()), 2)},
	}
	for _, c := range cases {
		if _, err := Unmarshal(c.data, cs); err == nil {
			t.Errorf("%s: Unmarshal accepted the input", c.name)
		}
	}
}

// TestTreeSequenceNumber checks that SequenceNumber reports the sequence number that the next message of a leaf
// uses: 0 for a nil tree and for a leaf whose ratchet is not loaded, and the number of messages sent for a
// leaf that has encrypted.
func TestTreeSequenceNumber(t *testing.T) {
	var nilTree *Tree
	if got := nilTree.SequenceNumber(0); got != 0 {
		t.Fatalf("nil tree: SequenceNumber(0) = %d, want 0", got)
	}

	secret, err := ciphersuite.NewSecretRandom(32)
	if err != nil {
		t.Fatalf("NewSecretRandom: %v", err)
	}
	tree, err := NewTree(secret, 4, ciphersuite.MLS128DHKEMP256)
	if err != nil {
		t.Fatalf("NewTree: %v", err)
	}
	if got := tree.SequenceNumber(2); got != 0 {
		t.Fatalf("leaf without a loaded ratchet: SequenceNumber(2) = %d, want 0", got)
	}

	leaf, err := tree.LeafForIndex(0)
	if err != nil {
		t.Fatalf("LeafForIndex(0): %v", err)
	}
	for i := uint64(0); i < 3; i++ {
		if got := tree.SequenceNumber(0); got != i {
			t.Fatalf("after %d messages SequenceNumber(0) = %d, want %d", i, got, i)
		}
		seq := leaf.NextSequenceNumber()
		if _, err := leaf.Encrypt([]byte("message"), nil, seq); err != nil {
			t.Fatalf("Encrypt: %v", err)
		}
	}
	if got := tree.SequenceNumber(0); got != 3 {
		t.Fatalf("after 3 messages SequenceNumber(0) = %d, want 3", got)
	}
	if got := tree.SequenceNumber(1); got != 0 {
		t.Fatalf("another leaf: SequenceNumber(1) = %d, want 0", got)
	}
}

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

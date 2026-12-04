package secrettree

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/thomas-vilte/mls-go/ciphersuite"
)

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

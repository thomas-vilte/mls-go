package group

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"errors"
	"testing"

	"github.com/thomas-vilte/mls-go/ciphersuite"
	"github.com/thomas-vilte/mls-go/keypackages"
)

// TestJoinerPathNodeKeyMustMatchTheTree checks that the joiner derives a key only when it corresponds
// to the public key of the current node.
func TestJoinerPathNodeKeyMustMatchTheTree(t *testing.T) {
	cs := ciphersuite.MLS128DHKEMP256
	pathSecret, err := ciphersuite.NewSecretRandomCS(cs)
	if err != nil {
		t.Fatal(err)
	}
	nodeSecret, err := pathSecret.DeriveSecret(cs, "node")
	if err != nil {
		t.Fatal(err)
	}
	expected, err := ciphersuite.DeriveKeyPair(cs, nodeSecret.AsSlice())
	if err != nil {
		t.Fatal(err)
	}
	other, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		key  *ecdh.PublicKey
	}{
		{name: "different public key", key: other.PublicKey()},
		{name: "missing public key"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			priv, next, err := deriveJoinerPathNodeKey(cs, pathSecret, tc.key)
			if err == nil || priv != nil || next != nil {
				t.Fatal("expected an error and no derived key or next path secret")
			}
		})
	}
	priv, next, err := deriveJoinerPathNodeKey(cs, pathSecret, expected.PublicKey())
	if err != nil {
		t.Fatalf("deriving the key for the matching node: %v", err)
	}
	if !bytes.Equal(priv, expected.Bytes()) {
		t.Error("derived a different private key")
	}
	expectedNext, err := pathSecret.DeriveSecret(cs, "path")
	if err != nil {
		t.Fatal(err)
	}
	if next == nil || !bytes.Equal(next.AsSlice(), expectedNext.AsSlice()) {
		t.Error("derived a different next path secret")
	}
}

// TestJoinFromWelcomeChecksPathKeysAgainstTheTree checks that a joiner stores path keys that match the tree
// after an ordinary Welcome, and refuses a Welcome whose path_secret does not derive them (RFC 9420 §12.4.3.1).
func TestJoinFromWelcomeChecksPathKeysAgainstTheTree(t *testing.T) {
	alice := newTestUser(t, "alice")
	g := newGroupWithMembers(t, alice, newTestUser(t, "bob"), newTestUser(t, "charlie"))[0]
	dave := newTestUser(t, "dave")
	if _, err := g.AddMember(dave.kp); err != nil {
		t.Fatalf("AddMember(dave): %v", err)
	}
	sc, err := g.Commit(alice.sigPriv, alice.sigPub, nil)
	if err != nil {
		t.Fatalf("Commit: %v", err)
	}
	if err := g.MergeCommit(sc); err != nil {
		t.Fatalf("MergeCommit: %v", err)
	}

	// Control: the path_secret of the commit gives the keys of the tree.
	w, err := g.CreateWelcomeWithOpts([]*keypackages.KeyPackage{dave.kp}, alice.sigPriv,
		WithJoinerSecret(sc.JoinerSecret()), WithStagedCommit(sc))
	if err != nil {
		t.Fatalf("CreateWelcome: %v", err)
	}
	dg, err := JoinFromWelcome(w, dave.kp, dave.priv, nil)
	if err != nil {
		t.Fatalf("JoinFromWelcome with the commit's path_secret: %v", err)
	}
	if len(dg.pathNodePrivKeys) == 0 {
		t.Fatal("joiner derived no path keys")
	}
	for idx, priv := range dg.pathNodePrivKeys {
		pk, err := ecdh.P256().NewPrivateKey(priv)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(pk.PublicKey().Bytes(), dg.ratchetTree.Nodes[idx].EncryptionKey.Bytes()) {
			t.Errorf("node %d: derived key does not match the tree", idx)
		}
	}

	bad := make([]byte, 32)
	if _, err := rand.Read(bad); err != nil {
		t.Fatal(err)
	}
	w, err = g.CreateWelcomeWithOpts([]*keypackages.KeyPackage{dave.kp}, alice.sigPriv,
		WithJoinerSecret(sc.JoinerSecret()), WithPathSecret(bad))
	if err != nil {
		t.Fatalf("CreateWelcome: %v", err)
	}
	if _, err := JoinFromWelcome(w, dave.kp, dave.priv, nil); !errors.Is(err, ErrWelcomeInvalidGroupSecrets) {
		t.Errorf("JoinFromWelcome with a path_secret that does not match the tree: err=%v, want ErrWelcomeInvalidGroupSecrets", err)
	}
}

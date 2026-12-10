package group

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"errors"
	"testing"

	"github.com/thomas-vilte/mls-go/ciphersuite"
)

// savedTwoMemberState returns the saved state of a two-member group, after Alice added Bob and merged.
func savedTwoMemberState(t *testing.T) []byte {
	t.Helper()
	alice, _, alicePriv, _ := setupTwoMemberGroup(t)
	sig := ciphersuite.NewSignaturePrivateKey(alicePriv.SignatureKey)
	sc, err := alice.Commit(sig, sig.PublicKey(), nil)
	if err != nil {
		t.Fatalf("Commit: %v", err)
	}
	if err := alice.MergeCommit(sc); err != nil {
		t.Fatalf("MergeCommit: %v", err)
	}
	data, err := alice.MarshalState()
	if err != nil {
		t.Fatalf("MarshalState: %v", err)
	}
	return data
}

// tamperState applies f to the decoded state and encodes it again.
func tamperState(t *testing.T, data []byte, f func(*StateData)) []byte {
	t.Helper()
	var st StateData
	if err := json.Unmarshal(data, &st); err != nil {
		t.Fatalf("json.Unmarshal: %v", err)
	}
	f(&st)
	out, err := json.Marshal(&st)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	return out
}

// TestRestoredStateIsCheckedAgainstTheRatchetTree checks that UnmarshalGroupState refuses a state whose
// secret tree leaf count, member entries or own leaf HPKE private key do not match the ratchet tree.
func TestRestoredStateIsCheckedAgainstTheRatchetTree(t *testing.T) {
	data := savedTwoMemberState(t)
	if _, err := UnmarshalGroupState(data); err != nil {
		t.Fatalf("UnmarshalGroupState(untouched): %v", err)
	}
	randomKey := make([]byte, 32)
	if _, err := rand.Read(randomKey); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name string
		f    func(*StateData)
	}{
		{"secret tree leaf count", func(s *StateData) { s.SecretTree.LeafCount = 1 }},
		{"member outside the tree", func(s *StateData) {
			m := *s.Members[1]
			m.LeafIndex = 99
			s.Members[99] = &m
		}},
		{"member at another index", func(s *StateData) {
			m := *s.Members[1]
			m.LeafIndex = 0
			s.Members[1] = &m
		}},
		{"own leaf key of another key pair", func(s *StateData) { s.MyLeafEncryptionKey = randomKey }},
		{"own leaf key that is not a private key", func(s *StateData) { s.MyLeafEncryptionKey = bytes.Repeat([]byte{0xFF}, 32) }},
	}
	for _, c := range cases {
		_, err := UnmarshalGroupState(tamperState(t, data, c.f))
		if !errors.Is(err, ErrInvalidGroupState) {
			t.Errorf("%s: UnmarshalGroupState err = %v, want ErrInvalidGroupState", c.name, err)
		}
	}
}

// threeMemberStateAfterRemoving returns the saved state of Alice's group after she added Bob and Carol and
// then removed the member at leaf removed.
func threeMemberStateAfterRemoving(t *testing.T, removed LeafNodeIndex) []byte {
	t.Helper()
	alice := newTestUser(t, "alice")
	groupID, err := NewGroupIDRandom()
	if err != nil {
		t.Fatalf("NewGroupIDRandom: %v", err)
	}
	g, err := NewGroup(groupID, ciphersuite.MLS128DHKEMP256, alice.kp, alice.priv)
	if err != nil {
		t.Fatalf("NewGroup: %v", err)
	}
	for _, name := range []string{"bob", "carol"} {
		if _, err := g.AddMember(newTestUser(t, name).kp); err != nil {
			t.Fatalf("AddMember(%s): %v", name, err)
		}
	}
	commit := func() {
		t.Helper()
		sc, err := g.Commit(alice.sigPriv, alice.sigPub, nil)
		if err != nil {
			t.Fatalf("Commit: %v", err)
		}
		if err := g.MergeCommit(sc); err != nil {
			t.Fatalf("MergeCommit: %v", err)
		}
	}
	commit()
	if _, err := g.RemoveMember(removed); err != nil {
		t.Fatalf("RemoveMember(%d): %v", removed, err)
	}
	commit()
	data, err := g.MarshalState()
	if err != nil {
		t.Fatalf("MarshalState: %v", err)
	}
	return data
}

// TestRestoredStateKeepsARemovedMemberOutsideTheTree checks that a state is restored when the entry of a
// removed member stays in the member map after its leaf was truncated from the tree.
func TestRestoredStateKeepsARemovedMemberOutsideTheTree(t *testing.T) {
	data := threeMemberStateAfterRemoving(t, 2)
	var st StateData
	if err := json.Unmarshal(data, &st); err != nil {
		t.Fatalf("json.Unmarshal: %v", err)
	}
	if m := st.Members[2]; m == nil || m.Active {
		t.Fatalf("state member 2 = %+v, want an inactive entry", m)
	}
	g, err := UnmarshalGroupState(data)
	if err != nil {
		t.Fatalf("UnmarshalGroupState: %v", err)
	}
	if g.ratchetTree.NumLeaves > 2 {
		t.Fatalf("tree has %d leaves, want the removed leaf truncated", g.ratchetTree.NumLeaves)
	}
}

// TestRestoredStateRefusesAnActiveMemberOnABlankLeaf checks that UnmarshalGroupState refuses a state that
// marks as active a member whose leaf is blank.
func TestRestoredStateRefusesAnActiveMemberOnABlankLeaf(t *testing.T) {
	data := tamperState(t, threeMemberStateAfterRemoving(t, 1), func(s *StateData) {
		if s.Members[1] == nil {
			t.Fatal("state has no entry for the removed member")
		}
		s.Members[1].Active = true
	})
	if _, err := UnmarshalGroupState(data); !errors.Is(err, ErrInvalidGroupState) {
		t.Fatalf("UnmarshalGroupState err = %v, want ErrInvalidGroupState", err)
	}
}

// TestValidateRestoredStateRefusesANilMember checks that ValidateRestoredState refuses a group whose member
// map holds a nil entry instead of panicking.
func TestValidateRestoredStateRefusesANilMember(t *testing.T) {
	g, err := UnmarshalGroupState(savedTwoMemberState(t))
	if err != nil {
		t.Fatalf("UnmarshalGroupState: %v", err)
	}
	g.members[1] = nil
	if err := g.ValidateRestoredState(); !errors.Is(err, ErrInvalidGroupState) {
		t.Fatalf("ValidateRestoredState err = %v, want ErrInvalidGroupState", err)
	}
}

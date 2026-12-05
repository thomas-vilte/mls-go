package group

import (
	"bytes"
	"errors"
	"testing"

	"github.com/thomas-vilte/mls-go/keypackages"
)

func welcomeWithSeparateTree(t *testing.T) (*Welcome, *Group, joinTestMember) {
	t.Helper()
	alice := newJoinTestMember(t, "alice")
	bob := newJoinTestMember(t, "bob")
	creator := createJoinTestGroup(t, alice)
	if _, err := creator.AddMember(bob.kp); err != nil {
		t.Fatalf("AddMember: %v", err)
	}
	staged, err := creator.Commit(alice.sig, alice.sig.PublicKey(), nil)
	if err != nil {
		t.Fatalf("Commit: %v", err)
	}
	joinerSecret := staged.JoinerSecret()
	if err := creator.MergeCommit(staged); err != nil {
		t.Fatalf("MergeCommit: %v", err)
	}
	welcome, err := creator.CreateWelcomeWithOpts([]*keypackages.KeyPackage{bob.kp}, alice.sig,
		WithJoinerSecret(joinerSecret),
		WithStagedCommit(staged),
		WithGroupInfoOptions(WithRatchetTree(false)),
	)
	if err != nil {
		t.Fatalf("CreateWelcomeWithOpts: %v", err)
	}
	parsed, err := UnmarshalWelcome(welcome.Marshal())
	if err != nil {
		t.Fatalf("UnmarshalWelcome: %v", err)
	}
	return parsed, creator, bob
}

func TestJoinFromWelcomeRequiresRatchetTree(t *testing.T) {
	welcome, _, bob := welcomeWithSeparateTree(t)
	joiners := []struct {
		name string
		join func() (*Group, error)
	}{
		{"default", func() (*Group, error) { return JoinFromWelcome(welcome, bob.kp, bob.priv, nil) }},
		{"context", func() (*Group, error) { return JoinFromWelcomeWithContext(t.Context(), welcome, bob.kp, bob.priv, nil) }},
		{"options", func() (*Group, error) { return JoinFromWelcomeWithOptions(t.Context(), welcome, bob.kp, bob.priv, nil) }},
	}
	for _, tc := range joiners {
		t.Run(tc.name, func(t *testing.T) {
			joined, err := tc.join()
			if joined != nil || !errors.Is(err, ErrRatchetTreeMissing) {
				t.Fatalf("join without a ratchet tree: got %v, want ErrRatchetTreeMissing", err)
			}
			if welcome.GroupInfo != nil {
				t.Fatal("failed join mutated Welcome.GroupInfo")
			}
		})
	}
}

func TestJoinFromWelcomeMatchesSeparatelyDeliveredTree(t *testing.T) {
	welcome, creator, bob := welcomeWithSeparateTree(t)
	unrelated := createJoinTestGroup(t, newJoinTestMember(t, "carol"))
	join := func(tree []byte) (*Group, error) {
		return JoinFromWelcomeWithOptions(t.Context(), welcome, bob.kp, bob.priv, nil, WithExternalRatchetTree(tree))
	}
	if joined, err := join(unrelated.MarshalRatchetTreeRFC()); joined != nil || !errors.Is(err, ErrTreeHashMismatch) {
		t.Fatalf("join with a different group's tree: got %v, want ErrTreeHashMismatch", err)
	}
	joined, err := join(creator.MarshalRatchetTreeRFC())
	if err != nil {
		t.Fatalf("join with the matching tree: %v", err)
	}
	if joined.OwnLeafIndex() != 1 {
		t.Fatalf("joiner leaf = %d, want 1", joined.OwnLeafIndex())
	}
	if !bytes.Equal(joined.EpochAuthenticator(), creator.EpochAuthenticator()) {
		t.Fatal("epoch authenticators differ after join")
	}
}

func TestWelcomeJoinKeepsOnlyNextInitSecret(t *testing.T) {
	welcome, creator, bob := welcomeWithSeparateTree(t)
	joined, err := JoinFromWelcomeWithOptions(t.Context(), welcome, bob.kp, bob.priv, nil,
		WithExternalRatchetTree(creator.MarshalRatchetTreeRFC()))
	if err != nil {
		t.Fatalf("join with matching tree: %v", err)
	}
	if joined.keySchedule.GetRawPskSecret() != nil {
		t.Fatal("joined group still holds the temporary schedule's raw PSK secret")
	}
	if !bytes.Equal(joined.keySchedule.InitSecret().AsSlice(), joined.epochSecrets.InitSecret.AsSlice()) {
		t.Fatal("joined group did not retain the next init secret")
	}
}

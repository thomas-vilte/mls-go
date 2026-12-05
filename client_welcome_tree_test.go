package mls

import (
	"bytes"
	"errors"
	"testing"

	"github.com/thomas-vilte/mls-go/ciphersuite"
	"github.com/thomas-vilte/mls-go/credentials"
	"github.com/thomas-vilte/mls-go/group"
	"github.com/thomas-vilte/mls-go/keypackages"
)

func clientWelcomeWithSeparateTree(t *testing.T, joiner *Client) (welcomeBytes []byte, creator *group.Group, oldTree []byte) {
	t.Helper()
	cs := ciphersuite.MLS128DHKEMP256
	cred, _, err := credentials.GenerateCredentialWithKey([]byte("alice"))
	if err != nil {
		t.Fatalf("GenerateCredentialWithKey: %v", err)
	}
	aliceKP, alicePriv, err := keypackages.Generate(cred, cs)
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	groupID, err := group.NewGroupIDRandom()
	if err != nil {
		t.Fatalf("NewGroupIDRandom: %v", err)
	}
	creator, err = group.NewGroup(groupID, cs, aliceKP, alicePriv)
	if err != nil {
		t.Fatalf("NewGroup: %v", err)
	}
	oldTree = creator.MarshalRatchetTreeRFC()

	bobKPBytes, err := joiner.FreshKeyPackageBytes(t.Context())
	if err != nil {
		t.Fatalf("FreshKeyPackageBytes: %v", err)
	}
	bobKP, err := keypackages.UnmarshalKeyPackage(bobKPBytes)
	if err != nil {
		t.Fatalf("UnmarshalKeyPackage: %v", err)
	}
	if _, err := creator.AddMember(bobKP); err != nil {
		t.Fatalf("AddMember: %v", err)
	}
	sig := ciphersuite.NewSignaturePrivateKey(alicePriv.SignatureKey)
	staged, err := creator.Commit(sig, sig.PublicKey(), nil)
	if err != nil {
		t.Fatalf("Commit: %v", err)
	}
	joinerSecret := staged.JoinerSecret()
	if err := creator.MergeCommit(staged); err != nil {
		t.Fatalf("MergeCommit: %v", err)
	}
	welcome, err := creator.CreateWelcomeWithOpts([]*keypackages.KeyPackage{bobKP}, sig,
		group.WithJoinerSecret(joinerSecret),
		group.WithStagedCommit(staged),
		group.WithGroupInfoOptions(group.WithRatchetTree(false)),
	)
	if err != nil {
		t.Fatalf("CreateWelcomeWithOpts: %v", err)
	}
	return welcome.Marshal(), creator, oldTree
}

func TestJoinGroupReportsMissingRatchetTree(t *testing.T) {
	bob := newGroupIDTestClient(t, "bob")
	welcome, _, _ := clientWelcomeWithSeparateTree(t, bob)

	if _, err := bob.JoinGroup(t.Context(), welcome); !errors.Is(err, group.ErrRatchetTreeMissing) {
		t.Fatalf("JoinGroup: got %v, want ErrRatchetTreeMissing", err)
	}
	if _, err := bob.JoinGroupWithPSKs(t.Context(), welcome, nil); !errors.Is(err, group.ErrRatchetTreeMissing) {
		t.Fatalf("JoinGroupWithPSKs: got %v, want ErrRatchetTreeMissing", err)
	}
}

func TestJoinGroupWithRatchetTreeKeepsPendingKeyPackageAfterFailure(t *testing.T) {
	bob := newGroupIDTestClient(t, "bob")
	welcome, creator, oldTree := clientWelcomeWithSeparateTree(t, bob)

	if _, err := bob.JoinGroupWithRatchetTree(t.Context(), welcome, []byte{0xff}, nil); !errors.Is(err, group.ErrRatchetTreeUnmarshal) {
		t.Fatalf("join with malformed tree: got %v, want ErrRatchetTreeUnmarshal", err)
	}
	if _, err := bob.JoinGroupWithRatchetTree(t.Context(), welcome, oldTree, nil); !errors.Is(err, group.ErrTreeHashMismatch) {
		t.Fatalf("join with previous epoch tree: got %v, want ErrTreeHashMismatch", err)
	}
	groupID, err := bob.JoinGroupWithRatchetTree(t.Context(), welcome, creator.MarshalRatchetTreeRFC(), nil)
	if err != nil {
		t.Fatalf("join with matching tree: %v", err)
	}
	if !bytes.Equal(groupID, creator.ID().AsSlice()) {
		t.Fatal("joined group ID differs from the creator's group ID")
	}
	if !bytes.Equal(mustEpochAuthenticator(t, bob, groupID), creator.EpochAuthenticator()) {
		t.Fatal("epoch authenticators differ after join")
	}
}

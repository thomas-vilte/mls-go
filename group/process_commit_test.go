package group

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/thomas-vilte/mls-go/ciphersuite"
	"github.com/thomas-vilte/mls-go/credentials"
	"github.com/thomas-vilte/mls-go/framing"
	"github.com/thomas-vilte/mls-go/keypackages"
	"github.com/thomas-vilte/mls-go/treesync"
)

// Helper: creates a 2-member group for Commit tests
func setupTwoMemberGroup(t *testing.T) (aliceGroup, bobGroup *Group, alicePriv, bobPriv *keypackages.KeyPackagePrivateKeys) {
	t.Helper()

	// Alice creates the group
	aliceCred, _, err := credentials.GenerateCredentialWithKey([]byte("Alice"))
	if err != nil {
		t.Fatalf("GenerateCredentialWithKey(Alice): %v", err)
	}

	aliceKP, alicePriv, err := keypackages.Generate(aliceCred, keypackages.MLS128DHKEMP256)
	if err != nil {
		t.Fatalf("Generate KeyPackage(Alice): %v", err)
	}

	groupID, err := NewGroupIDRandom()
	if err != nil {
		t.Fatalf("NewGroupIDRandom: %v", err)
	}

	aliceGroup, err = NewGroup(groupID, ciphersuite.MLS128DHKEMP256, aliceKP, alicePriv)
	if err != nil {
		t.Fatalf("NewGroup: %v", err)
	}

	// Bob joins
	bobCred, _, err := credentials.GenerateCredentialWithKey([]byte("Bob"))
	if err != nil {
		t.Fatalf("GenerateCredentialWithKey(Bob): %v", err)
	}

	var bobKP *keypackages.KeyPackage
	bobKP, bobPriv, err = keypackages.Generate(bobCred, keypackages.MLS128DHKEMP256)
	if err != nil {
		t.Fatalf("Generate KeyPackage(Bob): %v", err)
	}

	if _, err := aliceGroup.AddMember(bobKP); err != nil {
		t.Fatalf("AddMember: %v", err)
	}

	// Alice commits the add proposal.
	aliceSigPriv := ciphersuite.NewSignaturePrivateKey(alicePriv.SignatureKey)
	aliceSigPub := aliceSigPriv.PublicKey()

	stagedCommit, err := aliceGroup.Commit(aliceSigPriv, aliceSigPub, nil)
	if err != nil {
		t.Fatalf("Commit: %v", err)
	}

	if err := aliceGroup.MergeCommit(stagedCommit); err != nil {
		t.Fatalf("MergeCommit: %v", err)
	}

	// Create Welcome for Bob using the real joiner_secret from the StagedCommit (RFC 9420 §8).
	joinerSecret := stagedCommit.JoinerSecret()

	welcome, err := aliceGroup.CreateWelcomeWithOpts(
		[]*keypackages.KeyPackage{bobKP},
		aliceSigPriv,
		WithJoinerSecret(joinerSecret),
		WithStagedCommit(stagedCommit),
	)
	if err != nil {
		t.Fatalf("CreateWelcome: %v", err)
	}

	bobGroup, err = JoinFromWelcome(welcome, bobKP, bobPriv, nil)
	if err != nil {
		t.Fatalf("JoinFromWelcome: %v", err)
	}

	// Bob derived his epoch secrets from the Welcome. They are checked against Alice's, not copied over
	// them, so a joiner that derives a different secret fails here instead of being silently repaired.
	assertSameEpochSecrets(t, aliceGroup, bobGroup)

	return aliceGroup, bobGroup, alicePriv, bobPriv
}

func TestCreateWelcomeWithOpts_Basic(t *testing.T) {
	aliceGroup, _, alicePriv, _ := setupTwoMemberGroup(t)
	bobCred, _, err := credentials.GenerateCredentialWithKey([]byte("Bob2"))
	if err != nil {
		t.Fatalf("GenerateCredentialWithKey(Bob2): %v", err)
	}
	bobKP, bobPriv, err := keypackages.Generate(bobCred, keypackages.MLS128DHKEMP256)
	if err != nil {
		t.Fatalf("Generate KeyPackage(Bob2): %v", err)
	}

	aliceSigPriv := ciphersuite.NewSignaturePrivateKey(alicePriv.SignatureKey)
	aliceSigPub := aliceSigPriv.PublicKey()

	// Add Bob and commit so we have a real joiner_secret for the Welcome.
	if _, err := aliceGroup.AddMember(bobKP); err != nil {
		t.Fatalf("AddMember(Bob2): %v", err)
	}
	sc, err := aliceGroup.Commit(aliceSigPriv, aliceSigPub, nil)
	if err != nil {
		t.Fatalf("Commit: %v", err)
	}
	joinerSecret := sc.JoinerSecret()
	if err := aliceGroup.MergeCommit(sc); err != nil {
		t.Fatalf("MergeCommit: %v", err)
	}

	welcomeFromOptions, err := aliceGroup.CreateWelcomeWithOpts(
		[]*keypackages.KeyPackage{bobKP},
		aliceSigPriv,
		WithJoinerSecret(joinerSecret),
		WithStagedCommit(sc),
	)
	if err != nil {
		t.Fatalf("CreateWelcomeWithOpts: %v", err)
	}

	if len(welcomeFromOptions.Marshal()) == 0 {
		t.Fatal("CreateWelcomeWithOpts() returned an empty Welcome")
	}

	joinedGroup, err := JoinFromWelcome(welcomeFromOptions, bobKP, bobPriv, nil)
	if err != nil {
		t.Fatalf("JoinFromWelcome(CreateWelcomeWithOpts): %v", err)
	}
	if joinedGroup == nil {
		t.Fatal("JoinFromWelcome(CreateWelcomeWithOpts) returned nil group")
	}
}

func TestCreateWelcomeWithOpts(t *testing.T) {
	aliceGroup, _, alicePriv, _ := setupTwoMemberGroup(t)
	bobCred, _, err := credentials.GenerateCredentialWithKey([]byte("Bob3"))
	if err != nil {
		t.Fatalf("GenerateCredentialWithKey(Bob3): %v", err)
	}
	bobKP, bobPriv, err := keypackages.Generate(bobCred, keypackages.MLS128DHKEMP256)
	if err != nil {
		t.Fatalf("Generate KeyPackage(Bob3): %v", err)
	}

	aliceSigPriv := ciphersuite.NewSignaturePrivateKey(alicePriv.SignatureKey)
	aliceSigPub := aliceSigPriv.PublicKey()

	if _, err := aliceGroup.AddMember(bobKP); err != nil {
		t.Fatalf("AddMember(Bob3): %v", err)
	}
	sc, err := aliceGroup.Commit(aliceSigPriv, aliceSigPub, nil)
	if err != nil {
		t.Fatalf("Commit: %v", err)
	}
	joinerSecret := sc.JoinerSecret()
	if err := aliceGroup.MergeCommit(sc); err != nil {
		t.Fatalf("MergeCommit: %v", err)
	}

	welcome, err := aliceGroup.CreateWelcomeWithOpts(
		[]*keypackages.KeyPackage{bobKP},
		aliceSigPriv,
		WithJoinerSecret(joinerSecret),
		WithPSKIDs(sc.PskIDs()),
		WithPSKSecret(sc.RawPskSecret()),
		WithStagedCommit(sc),
		WithGroupInfoOptions(WithExternalPub(false)),
	)
	if err != nil {
		t.Fatalf("CreateWelcomeWithOpts: %v", err)
	}
	if len(welcome.Marshal()) == 0 {
		t.Fatal("CreateWelcomeWithOpts() returned an empty Welcome")
	}

	joinedGroup, err := JoinFromWelcome(welcome, bobKP, bobPriv, nil)
	if err != nil {
		t.Fatalf("JoinFromWelcome(CreateWelcomeWithOpts): %v", err)
	}
	if joinedGroup == nil {
		t.Fatal("JoinFromWelcome(CreateWelcomeWithOpts) returned nil group")
	}
}

// TestProcessCommit_Valid verifies that a valid commit is processed correctly
func TestProcessCommit_Valid(t *testing.T) {
	aliceGroup, bobGroup, alicePriv, _ := setupTwoMemberGroup(t)

	// Save Bob's previous state
	oldEpoch := bobGroup.epoch.AsUint64()
	oldTreeHash := bobGroup.ratchetTree.TreeHash()

	// Alice generates a new commit (Add proposal of a third member)
	aliceSigPriv := ciphersuite.NewSignaturePrivateKey(alicePriv.SignatureKey)
	aliceSigPub := aliceSigPriv.PublicKey()

	// Create third member
	charlieCred, _, err := credentials.GenerateCredentialWithKey([]byte("Charlie"))
	if err != nil {
		t.Fatalf("GenerateCredentialWithKey(Charlie): %v", err)
	}

	charlieKP, _, err := keypackages.Generate(charlieCred, keypackages.MLS128DHKEMP256)
	if err != nil {
		t.Fatalf("Generate KeyPackage(Charlie): %v", err)
	}

	// Alice adds Charlie
	_, err = aliceGroup.AddMember(charlieKP)
	if err != nil {
		t.Fatalf("AddMember: %v", err)
	}

	// Alice commits the add proposal.
	stagedCommit, err := aliceGroup.Commit(aliceSigPriv, aliceSigPub, nil)
	if err != nil {
		t.Fatalf("Commit: %v", err)
	}

	// Bob processes the received commit
	err = bobGroup.ProcessCommit(stagedCommit)
	if err != nil {
		t.Fatalf("ProcessCommit failed: %v", err)
	}

	// Verify that the epoch increased
	if bobGroup.epoch.AsUint64() != oldEpoch+1 {
		t.Errorf("Epoch should increment from %d to %d, got %d", oldEpoch, oldEpoch+1, bobGroup.epoch.AsUint64())
	}

	// Verify that the TreeHash changed
	if bytes.Equal(bobGroup.ratchetTree.TreeHash(), oldTreeHash) {
		t.Error("TreeHash should change after commit")
	}

	// Verify that the epoch secrets are not nil
	if bobGroup.epochSecrets == nil {
		t.Error("EpochSecrets should not be nil after commit")
	}
	if bobGroup.epochSecrets.EncryptionSecret == nil {
		t.Error("EncryptionSecret should not be nil after commit")
	}

	// Verify that the proposal was applied (Charlie should be in the group)
	if bobGroup.MemberCount() != 3 {
		t.Errorf("MemberCount should be 3 after adding Charlie, got %d", bobGroup.MemberCount())
	}
}

// TestProcessCommit_WrongEpoch verifies that a commit with incorrect epoch fails.
func TestProcessCommit_WrongEpoch(t *testing.T) {
	aliceGroup, bobGroup, alicePriv, _ := setupTwoMemberGroup(t)

	aliceSigPriv := ciphersuite.NewSignaturePrivateKey(alicePriv.SignatureKey)
	aliceSigPub := aliceSigPriv.PublicKey()

	charlieCred, _, err := credentials.GenerateCredentialWithKey([]byte("CharlieWrongEpoch"))
	if err != nil {
		t.Fatalf("GenerateCredentialWithKey: %v", err)
	}

	charlieKP, _, err := keypackages.Generate(charlieCred, keypackages.MLS128DHKEMP256)
	if err != nil {
		t.Fatalf("Generate KeyPackage: %v", err)
	}

	if _, err := aliceGroup.AddMember(charlieKP); err != nil {
		t.Fatalf("AddMember: %v", err)
	}

	stagedCommit, err := aliceGroup.Commit(aliceSigPriv, aliceSigPub, nil)
	if err != nil {
		t.Fatalf("Commit: %v", err)
	}

	stagedCommit.authenticatedContent.Content.Epoch++

	err = bobGroup.ProcessCommit(stagedCommit)
	if err == nil {
		t.Fatal("ProcessCommit should fail with wrong epoch")
	}

	var epochErr *ErrEpochMismatch
	if !errors.As(err, &epochErr) {
		t.Fatalf("ProcessCommit error = %v, want ErrEpochMismatch", err)
	}
	if epochErr.Got != stagedCommit.authenticatedContent.Content.Epoch {
		t.Fatalf("ErrEpochMismatch.Got = %d, want %d", epochErr.Got, stagedCommit.authenticatedContent.Content.Epoch)
	}
	if epochErr.Want != bobGroup.groupContext.Epoch.AsUint64() {
		t.Fatalf("ErrEpochMismatch.Want = %d, want %d", epochErr.Want, bobGroup.groupContext.Epoch.AsUint64())
	}
}

// TestProcessCommit_CorruptedUpdatePath verifies that a commit with corrupted UpdatePath fails
func TestProcessCommit_CorruptedUpdatePath(t *testing.T) {
	aliceGroup, bobGroup, alicePriv, _ := setupTwoMemberGroup(t)

	// Create a valid commit (first add a proposal)
	aliceSigPriv := ciphersuite.NewSignaturePrivateKey(alicePriv.SignatureKey)
	aliceSigPub := aliceSigPriv.PublicKey()

	// Add third member to have a proposal
	charlieCred, _, err := credentials.GenerateCredentialWithKey([]byte("Charlie3"))
	if err != nil {
		t.Fatalf("GenerateCredentialWithKey: %v", err)
	}

	charlieKP, _, err := keypackages.Generate(charlieCred, keypackages.MLS128DHKEMP256)
	if err != nil {
		t.Fatalf("Generate KeyPackage: %v", err)
	}

	if _, err := aliceGroup.AddMember(charlieKP); err != nil {
		t.Fatalf("AddMember: %v", err)
	}

	stagedCommit, err := aliceGroup.Commit(aliceSigPriv, aliceSigPub, nil)
	if err != nil {
		t.Fatalf("Commit: %v", err)
	}

	if stagedCommit.commit.Path == nil || len(stagedCommit.commit.Path.Nodes) == 0 {
		t.Fatal("setup: the commit has no UpdatePath nodes to corrupt")
	}
	// The receiver reads the serialized commit, so the key of the first path node is corrupted there.
	data, ok := stagedCommit.authenticatedContent.Content.CommitData()
	if !ok {
		t.Fatal("setup: the staged content is not a commit")
	}
	corrupted := bytes.Clone(data)
	at := bytes.Index(corrupted, stagedCommit.commit.Path.Nodes[0].EncryptionKey)
	if at < 0 {
		t.Fatal("setup: path node key not found in the serialized commit")
	}
	corrupted[at+1] ^= 0xFF
	stagedCommit.authenticatedContent.Content.Body = framing.CommitBody{Data: corrupted}

	epochBefore := bobGroup.Epoch().AsUint64()
	if err := bobGroup.ProcessCommit(stagedCommit); !errors.Is(err, ciphersuite.ErrInvalidSignature) {
		t.Fatalf("ProcessCommit(corrupted UpdatePath) = %v, want ErrInvalidSignature", err)
	} else if _, ok := errors.AsType[*ErrInvalidSignature](err); !ok {
		t.Fatalf("ProcessCommit(corrupted UpdatePath) = %T, want it to wrap *ErrInvalidSignature", err)
	}
	if got := bobGroup.Epoch().AsUint64(); got != epochBefore {
		t.Fatalf("refused commit changed the epoch: %d -> %d", epochBefore, got)
	}
}

// stagedCommitMethods are the two methods that apply a StagedCommit.
var stagedCommitMethods = []struct {
	name  string
	apply func(*Group, *StagedCommit) error
}{
	{"ProcessCommit", (*Group).ProcessCommit},
	{"MergeCommit", (*Group).MergeCommit},
}

// TestForeignStagedCommitGoesThroughCredentialValidator checks that a commit staged by another member's Group is
// validated as a received one: a credential the receiver's validator refuses, in an Add, in the UpdatePath or in
// an external commit, is refused and leaves the group unchanged.
func TestForeignStagedCommitGoesThroughCredentialValidator(t *testing.T) {
	for _, m := range stagedCommitMethods {
		for _, kind := range []string{"add", "update path", "external commit"} {
			for _, identity := range []string{"carol", rejectedIdentity} {
				t.Run(m.name+"/"+kind+"/"+identity, func(t *testing.T) {
					// This policy accepts any successor, so only ValidateCredential decides.
					policy, _, _ := newSuccessorPolicy(true)
					alice, aliceSig := newPolicyCreator(t, WithCredentialValidator(policy))
					bob, bobSig := addPolicyMemberAndJoin(t, alice, aliceSig, "bob")
					var sc *StagedCommit
					var err error
					switch kind {
					case "add":
						_, kp, _ := newPolicyMember(t, identity)
						if _, err = bob.AddMember(kp); err != nil {
							t.Fatalf("AddMember: %v", err)
						}
						sc, err = bob.Commit(bobSig, bobSig.PublicKey(), nil)
					case "update path":
						setOwnLeafCredential(t, bob, credentials.NewBasicCredential([]byte(identity)))
						sc, err = bob.Commit(bobSig, bobSig.PublicKey(), nil)
					case "external commit":
						sc = externalStagedCommit(t, bob, bobSig, identity)
					}
					if err != nil {
						t.Fatalf("Commit: %v", err)
					}

					epochBefore, membersBefore := alice.Epoch().AsUint64(), alice.MemberCount()
					err = m.apply(alice, sc)
					if identity != rejectedIdentity {
						if err != nil {
							t.Fatalf("accepted credential: %v", err)
						}
						if got := alice.Epoch().AsUint64(); got != epochBefore+1 {
							t.Fatalf("epoch = %d, want %d", got, epochBefore+1)
						}
						return
					}
					if !errors.Is(err, errNotAdmitted) {
						t.Fatalf("refused credential: err = %v, want errNotAdmitted", err)
					}
					if alice.Epoch().AsUint64() != epochBefore || alice.MemberCount() != membersBefore {
						t.Fatalf("refused commit changed the group: epoch %d -> %d, members %d -> %d",
							epochBefore, alice.Epoch().AsUint64(), membersBefore, alice.MemberCount())
					}
				})
			}
		}
	}
}

// externalStagedCommit returns the external commit with which a new member called identity joins g.
func externalStagedCommit(t *testing.T, g *Group, sig *ciphersuite.SignaturePrivateKey, identity string) *StagedCommit {
	t.Helper()
	info, err := g.GetGroupInfo(sig)
	if err != nil {
		t.Fatalf("GetGroupInfo: %v", err)
	}
	cred, _, priv := newPolicyMember(t, identity)
	joinerSig := ciphersuite.NewSignaturePrivateKey(priv.SignatureKey)
	_, sc, err := ExternalCommit(info, g.CipherSuite(), joinerSig, joinerSig.PublicKey(), nil, cred)
	if err != nil {
		t.Fatalf("ExternalCommit: %v", err)
	}
	return sc
}

// TestForeignStagedCommitKeepsBothGroupsUsable checks that applying a commit staged by another Group, before or
// after the committer merges it, does not take the committer's keys: both groups agree on the epoch and each can
// process a later commit of the other.
func TestForeignStagedCommitKeepsBothGroupsUsable(t *testing.T) {
	for _, m := range stagedCommitMethods {
		for _, receiverFirst := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s/receiverFirst=%t", m.name, receiverFirst), func(t *testing.T) {
				alice, aliceSig := newPolicyCreator(t)
				bob, bobSig := addPolicyMemberAndJoin(t, alice, aliceSig, "bob")
				groups := []*Group{alice, bob}
				sigs := []*ciphersuite.SignaturePrivateKey{aliceSig, bobSig}
				for i := range 4 {
					committer, receiver := groups[i%2], groups[(i+1)%2]
					sc, err := committer.Commit(sigs[i%2], sigs[i%2].PublicKey(), nil)
					if err != nil {
						t.Fatalf("commit %d: Commit: %v", i, err)
					}
					first, second := receiver, committer
					if !receiverFirst {
						first, second = committer, receiver
					}
					if err := m.apply(first, sc); err != nil {
						t.Fatalf("commit %d, first group: %v", i, err)
					}
					if err := m.apply(second, sc); err != nil {
						t.Fatalf("commit %d, second group: %v", i, err)
					}
					// A group erases the secrets of the epoch it leaves, so each needs its own copy.
					if alice.epochSecrets == bob.epochSecrets {
						t.Fatalf("commit %d: the groups share the secrets of the new epoch", i)
					}
					if !bytes.Equal(alice.EpochAuthenticator(), bob.EpochAuthenticator()) {
						t.Fatalf("commit %d: the groups derived different epoch authenticators", i)
					}
				}
			})
		}
	}
}

// TestStagedCommitWithoutContentIsRefused checks that a nil StagedCommit, or one without authenticated content,
// is an error and not a panic.
func TestStagedCommitWithoutContentIsRefused(t *testing.T) {
	alice, _ := newPolicyCreator(t)
	for _, m := range stagedCommitMethods {
		for _, sc := range []*StagedCommit{nil, {}} {
			if err := m.apply(alice, sc); !errors.Is(err, ErrMissingAuthenticatedContent) {
				t.Errorf("%s(%v) = %v, want ErrMissingAuthenticatedContent", m.name, sc, err)
			}
		}
	}
}

// TestStagedCommitOnReloadedGroup checks a commit that the same member staged on another instance of the group:
// the loaded group does not have its private keys, so a commit with a path is refused and nothing changes.
func TestStagedCommitOnReloadedGroup(t *testing.T) {
	alice, aliceSig := newPolicyCreator(t)
	addPolicyMemberAndJoin(t, alice, aliceSig, "bob")
	data, err := alice.MarshalState()
	if err != nil {
		t.Fatalf("MarshalState: %v", err)
	}
	reloaded, err := UnmarshalGroupState(data)
	if err != nil {
		t.Fatalf("UnmarshalGroupState: %v", err)
	}
	sc, err := alice.Commit(aliceSig, aliceSig.PublicKey(), nil)
	if err != nil {
		t.Fatalf("Commit: %v", err)
	}
	before := reloaded.Epoch().AsUint64()
	if err := reloaded.MergeCommit(sc); !errors.Is(err, ErrNoPendingCommit) {
		t.Fatalf("MergeCommit on the reloaded group = %v, want ErrNoPendingCommit", err)
	}
	if err := alice.MergeCommit(sc); err != nil {
		t.Fatalf("MergeCommit on the group that staged it: %v", err)
	}
	if _, ok := errors.AsType[*ErrEpochMismatch](alice.MergeCommit(sc)); !ok {
		t.Fatal("merging the same commit twice did not return *ErrEpochMismatch")
	}
	if got := reloaded.Epoch().AsUint64(); got != before {
		t.Fatalf("refused commit changed the epoch: %d -> %d", before, got)
	}
}

// TestUpdateMember_Valid verifies that UpdateMember generates a valid proposal
func TestUpdateMember_Valid(t *testing.T) {
	aliceGroup, _, alicePriv, _ := setupTwoMemberGroup(t)

	// Save the original encryption key
	oldLeaf := aliceGroup.ratchetTree.GetLeaf(treesync.LeafIndex(aliceGroup.ownLeafIndex))
	if oldLeaf == nil || oldLeaf.LeafData == nil {
		t.Fatal("Own leaf not found")
	}
	oldEncryptionKey := make([]byte, len(oldLeaf.LeafData.EncryptionKey))
	copy(oldEncryptionKey, oldLeaf.LeafData.EncryptionKey)

	// Generate new LeafNode
	newEncryptionKey := make([]byte, len(oldEncryptionKey))
	if _, err := rand.Read(newEncryptionKey); err != nil {
		t.Fatalf("Generating random key: %v", err)
	}

	newLeafNode := &treesync.LeafNodeData{
		EncryptionKey: newEncryptionKey,
		SignatureKey:  oldLeaf.LeafData.SignatureKey,
		Credential:    oldLeaf.LeafData.Credential,
		Capabilities:  oldLeaf.LeafData.Capabilities,
		Lifetime:      oldLeaf.LeafData.Lifetime,
	}

	// Create Update proposal
	updateProposal, err := aliceGroup.UpdateMember(newLeafNode, alicePriv)
	if err != nil {
		t.Fatalf("UpdateMember failed: %v", err)
	}

	// Verify that the proposal was created
	if updateProposal == nil {
		t.Fatal("UpdateMember should return non-nil proposal")
	}

	if updateProposal.Type != ProposalTypeUpdate {
		t.Errorf("Proposal type should be Update (%d), got %d", ProposalTypeUpdate, updateProposal.Type)
	}

	if updateProposal.Update == nil {
		t.Fatal("Update proposal body should not be nil")
	}

	// Verify that the encryption key changed
	if bytes.Equal(oldLeaf.LeafData.EncryptionKey, updateProposal.Update.LeafNode.EncryptionKey) {
		t.Error("UpdateMember should generate new encryption key")
	}

	// Verify that the proposal was stored
	if aliceGroup.proposals == nil || len(aliceGroup.proposals.Proposals) == 0 {
		t.Error("Update proposal should be stored in proposal store")
	}
}

// TestUpdateMember_NilCredential verifies that UpdateMember fails with nil credential
func TestUpdateMember_NilCredential(t *testing.T) {
	aliceGroup, _, _, _ := setupTwoMemberGroup(t)

	// Try UpdateMember with nil LeafNode
	_, err := aliceGroup.UpdateMember(nil, nil)
	if err == nil {
		t.Error("UpdateMember should fail with nil LeafNode")
	}

	// Create valid LeafNode but with nil private keys
	leaf := aliceGroup.ratchetTree.GetLeaf(treesync.LeafIndex(aliceGroup.ownLeafIndex))
	if leaf == nil || leaf.LeafData == nil {
		t.Fatal("Own leaf not found")
	}

	newLeafNode := &treesync.LeafNodeData{
		EncryptionKey: leaf.LeafData.EncryptionKey,
		SignatureKey:  leaf.LeafData.SignatureKey,
		Credential:    leaf.LeafData.Credential,
		Capabilities:  leaf.LeafData.Capabilities,
		Lifetime:      leaf.LeafData.Lifetime,
	}

	_, err = aliceGroup.UpdateMember(newLeafNode, nil)
	if err == nil {
		t.Error("UpdateMember should fail with nil private keys")
	}
}

// TestGetMember_Valid verifies that GetMember returns the correct member
func TestGetMember_Valid(t *testing.T) {
	aliceGroup, bobGroup, _, _ := setupTwoMemberGroup(t)

	// Get Alice
	aliceMember, ok := aliceGroup.GetMember(aliceGroup.ownLeafIndex)
	if !ok {
		t.Fatal("GetMember should return true for own leaf")
	}
	if aliceMember == nil {
		t.Fatal("GetMember should return non-nil member")
	}
	if !aliceMember.Active {
		t.Error("Alice member should be active")
	}

	// Get Bob from Alice's perspective
	// Bob should be at index 1 (after the Add + Commit)
	var bobIdx LeafNodeIndex
	for idx := range aliceGroup.members {
		if idx != aliceGroup.ownLeafIndex {
			bobIdx = idx
			break
		}
	}

	bobMember, ok := aliceGroup.GetMember(bobIdx)
	if !ok {
		t.Fatal("GetMember should return true for Bob's leaf")
	}
	if bobMember == nil {
		t.Fatal("GetMember should return non-nil member for Bob")
	}
	if !bobMember.Active {
		t.Error("Bob member should be active")
	}

	// Verify from Bob too
	bobMemberFromBob, ok := bobGroup.GetMember(bobGroup.ownLeafIndex)
	if !ok {
		t.Error("GetMember should return true for own leaf (Bob)")
	}
	if bobMemberFromBob == nil {
		t.Error("GetMember should return non-nil member for Bob (from Bob's group)")
	}
}

// TestGetMember_OutOfRange verifies that GetMember handles out-of-range indices
func TestGetMember_OutOfRange(t *testing.T) {
	aliceGroup, _, _, _ := setupTwoMemberGroup(t)

	// Very large index
	_, ok := aliceGroup.GetMember(9999)
	if ok {
		t.Error("GetMember should return false for out-of-range index")
	}

	// Negative index (converted to large uint32)
	_, ok = aliceGroup.GetMember(LeafNodeIndex(0xFFFFFFFF))
	if ok {
		t.Error("GetMember should return false for invalid index")
	}
}

// TestGetMembers_Count verifies that GetMembers returns the correct count
func TestGetMembers_Count(t *testing.T) {
	aliceGroup, bobGroup, _, _ := setupTwoMemberGroup(t)

	// There should be 2 members
	aliceMembers := aliceGroup.GetMembers()
	if len(aliceMembers) != 2 {
		t.Errorf("GetMembers should return 2 members, got %d", len(aliceMembers))
	}

	bobMembers := bobGroup.GetMembers()
	if len(bobMembers) != 2 {
		t.Errorf("GetMembers should return 2 members (Bob), got %d", len(bobMembers))
	}

	// Verify that all returned members are active
	for _, member := range aliceMembers {
		if !member.Active {
			t.Error("GetMembers should only return active members")
		}
	}
}

// TestValidateAddProposal_DuplicateKey verifies that KeyPackages with same InitKey cannot be added
func TestValidateAddProposal_DuplicateKey(t *testing.T) {
	aliceGroup, _, alicePriv, _ := setupTwoMemberGroup(t)
	aliceSigPriv := ciphersuite.NewSignaturePrivateKey(alicePriv.SignatureKey)
	aliceSigPub := aliceSigPriv.PublicKey()

	charlieCred, _, err := credentials.GenerateCredentialWithKey([]byte("CharlieDupInitA"))
	if err != nil {
		t.Fatalf("GenerateCredentialWithKey(CharlieDupInitA): %v", err)
	}
	charlieKP, _, err := keypackages.Generate(charlieCred, keypackages.MLS128DHKEMP256)
	if err != nil {
		t.Fatalf("Generate KeyPackage(CharlieDupInitA): %v", err)
	}

	daveCred, _, err := credentials.GenerateCredentialWithKey([]byte("CharlieDupInitB"))
	if err != nil {
		t.Fatalf("GenerateCredentialWithKey(CharlieDupInitB): %v", err)
	}
	daveKP, _, err := keypackages.Generate(daveCred, keypackages.MLS128DHKEMP256)
	if err != nil {
		t.Fatalf("Generate KeyPackage(CharlieDupInitB): %v", err)
	}

	// Force the second KeyPackage to reuse the first InitKey.
	daveKP.InitKey = append([]byte(nil), charlieKP.InitKey...)

	if _, err := aliceGroup.AddMember(charlieKP); err != nil {
		t.Fatalf("AddMember(first): %v", err)
	}
	stagedCommit, err := aliceGroup.Commit(aliceSigPriv, aliceSigPub, nil)
	if err != nil {
		t.Fatalf("Commit(first add): %v", err)
	}
	if err := aliceGroup.MergeCommit(stagedCommit); err != nil {
		t.Fatalf("MergeCommit(first add): %v", err)
	}

	if _, err := aliceGroup.AddMember(daveKP); err == nil {
		t.Fatal("AddMember should fail for duplicate InitKey")
	} else if !errors.Is(err, ErrInvalidProposal) {
		t.Fatalf("AddMember error = %v, want ErrInvalidProposal", err)
	}
}

// TestValidateUpdateProposal_InvalidLeafNode verifies that UpdateProposal with invalid LeafNode fails
func TestValidateUpdateProposal_InvalidLeafNode(t *testing.T) {
	aliceGroup, _, _, _ := setupTwoMemberGroup(t)

	// Create UpdateProposal with empty LeafNode (without EncryptionKey)
	invalidLeafNode := &treesync.LeafNodeData{
		EncryptionKey: nil, // This should be invalid
		SignatureKey:  nil,
		Credential:    nil,
	}

	_, err := aliceGroup.UpdateMember(invalidLeafNode, nil)
	if err == nil {
		t.Error("UpdateMember should fail with invalid LeafNode (nil EncryptionKey)")
	}
}

// TestGroupContext_MarshalUnmarshal verifies GroupContext roundtrip
func TestGroupContext_MarshalUnmarshal(t *testing.T) {
	aliceGroup, _, _, _ := setupTwoMemberGroup(t)

	// Marshal
	data := aliceGroup.groupContext.Marshal()
	if len(data) == 0 {
		t.Fatal("Marshal should return non-empty data")
	}

	// Unmarshal
	gc2, err := UnmarshalGroupContext(data)
	if err != nil {
		t.Fatalf("UnmarshalGroupContext failed: %v", err)
	}

	// Verify fields
	if !bytes.Equal(gc2.GroupID.AsSlice(), aliceGroup.groupContext.GroupID.AsSlice()) {
		t.Error("GroupID should match after roundtrip")
	}

	if gc2.Epoch != aliceGroup.groupContext.Epoch {
		t.Errorf("Epoch should match: got %d, want %d", gc2.Epoch, aliceGroup.groupContext.Epoch)
	}

	// Verify that the TreeHash is the same
	if !bytes.Equal(gc2.TreeHash, aliceGroup.groupContext.TreeHash) {
		t.Error("TreeHash should match after roundtrip")
	}
}

func TestProcessReceivedCommit_ConfirmationTagSecurity(t *testing.T) {
	tests := []struct {
		name      string
		tamperTag bool
	}{
		{
			name: "valid_commit_is_accepted",
		},
		{
			name:      "invalid_tag_does_not_expose_secrets",
			tamperTag: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			alice, bob, alicePriv, _ := setupTwoMemberGroup(t)
			oldEpoch := bob.Epoch().AsUint64()

			sigPriv := ciphersuite.NewSignaturePrivateKey(
				alicePriv.SignatureKey,
			)

			staged, err := alice.Commit(sigPriv, sigPriv.PublicKey(), nil)
			if err != nil {
				t.Fatalf("SETUP: creating commit: %v", err)
			}
			if staged.commit == nil || staged.commit.Path == nil {
				t.Fatal("SETUP: expected a commit with an UpdatePath")
			}
			if len(staged.commit.Proposals) != 0 {
				t.Fatal("SETUP: expected a commit without proposals")
			}
			if staged.authenticatedContent == nil {
				t.Fatal("SETUP: missing authenticated content")
			}

			ac := *staged.authenticatedContent
			sender := treesync.LeafIndex(ac.Content.Sender.LeafIndex)

			var initSecret, commitSecret []byte

			if tt.tamperTag {
				initSecret = append(
					[]byte(nil),
					bob.epochSecrets.InitSecret.AsSlice()...,
				)
				defer secureZeroBytes(initSecret)

				provisionalTree := buildProvisionalTree(
					bob.ratchetTree,
					sender,
					staged.commit.Path,
					bob.cipherSuite,
				)
				provisionalContext := bob.provisionalGroupContextBytesFromTree(
					provisionalTree,
					nil,
				)

				pathKeys := make(map[treesync.NodeIndex][]byte)
				defer zeroPathKeys(pathKeys)
				rootSecret, err := bob.decryptPathSecret(
					provisionalTree,
					sender,
					staged.commit.Path,
					bob.MyLeafEncryptionKey(),
					provisionalContext,
					nil,
					pathKeys,
				)
				if err != nil {
					t.Fatalf("SETUP: decrypting path secret: %v", err)
				}

				commitSecret = append([]byte(nil), rootSecret.AsSlice()...)
				secureZeroSecret(rootSecret)
				defer secureZeroBytes(commitSecret)

				if len(initSecret) != bob.cipherSuite.HashLength() {
					t.Fatal("SETUP: unexpected init_secret length")
				}
				if len(commitSecret) != bob.cipherSuite.HashLength() {
					t.Fatal("SETUP: unexpected commit_secret length")
				}
				if len(ac.Auth.ConfirmationTag) == 0 {
					t.Fatal("SETUP: missing confirmation tag")
				}

				ac.Auth.ConfirmationTag = append(
					[]byte(nil),
					ac.Auth.ConfirmationTag...,
				)
				ac.Auth.ConfirmationTag[0] ^= 0x01
			}

			err = bob.ProcessReceivedCommit(
				&ac,
				sender,
				bob.MyLeafEncryptionKey(),
			)

			if !tt.tamperTag {
				if err != nil {
					t.Fatalf("valid commit rejected: %v", err)
				}
				if got := bob.Epoch().AsUint64(); got != oldEpoch+1 {
					t.Fatalf("epoch = %d, want %d", got, oldEpoch+1)
				}
				return
			}

			if err == nil {
				t.Fatal("commit with an invalid confirmation tag was accepted")
			}

			message := err.Error()

			for _, secret := range []struct {
				name  string
				value []byte
			}{
				{name: "init_secret", value: initSecret},
				{name: "commit_secret", value: commitSecret},
			} {
				if bytes.Contains([]byte(message), secret.value) {
					t.Errorf("error exposes %s as raw bytes", secret.name)
				}

				encoded := hex.EncodeToString(secret.value)
				if strings.Contains(strings.ToLower(message), encoded) {
					t.Errorf("error exposes %s in hex", secret.name)
				}
			}

			for _, field := range []string{
				"initSecret",
				"commitSecret",
				"init_secret",
				"commit_secret",
			} {
				if strings.Contains(message, field) {
					t.Errorf("error contains secret field %q", field)
				}
			}

			if !errors.Is(err, ErrConfirmationTagMismatch) {
				t.Errorf(
					"error does not wrap ErrConfirmationTagMismatch; got %T",
					err,
				)
			}
		})
	}
}

// TestRejectedCommitAfterEpochErasureKeepsGroupWorking checks that a commit rejected and rolled back after an
// earlier commit erased the previous epoch's secrets leaves the group usable: both members still send and
// receive in the current epoch, a late message of the previous epoch still opens from the history, and a later
// commit is accepted.
func TestRejectedCommitAfterEpochErasureKeepsGroupWorking(t *testing.T) {
	alice, bob, alicePriv, bobPriv := setupTwoMemberGroup(t)
	aliceSig := ciphersuite.NewSignaturePrivateKey(alicePriv.SignatureKey)
	bobSig := ciphersuite.NewSignaturePrivateKey(bobPriv.SignatureKey)
	aliceLeaf := alice.ownLeafIndex

	late, err := alice.SendMessage([]byte("late"), aliceSig)
	if err != nil {
		t.Fatalf("alice SendMessage(late): %v", err)
	}

	// A successful commit erases the secrets of the epoch both members leave.
	retired := bob.epochSecrets
	commitAndProcess(t, alice, bob, aliceSig)
	if value := retired.EncryptionSecret.AsSlice(); len(value) == 0 || !bytes.Equal(value, make([]byte, len(value))) {
		t.Fatal("SETUP: the commit did not erase the previous epoch's encryption_secret")
	}

	// A commit with a flipped confirmation_tag is rejected and rolled back. Its committer discards it.
	staged, err := alice.Commit(aliceSig, aliceSig.PublicKey(), nil)
	if err != nil {
		t.Fatalf("Commit: %v", err)
	}
	tampered := *staged.authenticatedContent
	tampered.Auth.ConfirmationTag = append([]byte(nil), tampered.Auth.ConfirmationTag...)
	tampered.Auth.ConfirmationTag[0] ^= 0x01
	if err := bob.ProcessReceivedCommit(&tampered, treesync.LeafIndex(aliceLeaf), bob.MyLeafEncryptionKey()); !errors.Is(err, ErrConfirmationTagMismatch) {
		t.Fatalf("commit with a tampered confirmation_tag: err = %v, want ErrConfirmationTagMismatch", err)
	}
	if value := bob.epochSecrets.EncryptionSecret.AsSlice(); bytes.Equal(value, make([]byte, len(value))) {
		t.Fatal("the rejected commit erased the current epoch's encryption_secret")
	}
	if err := alice.DiscardPendingCommit(); err != nil {
		t.Fatalf("alice DiscardPendingCommit: %v", err)
	}

	exchange(t, alice, bob, aliceSig, bobSig, "after the rejected commit")
	if got, _, _, err := bob.ReceiveApplicationMessage(late); err != nil || string(got) != "late" {
		t.Fatalf("bob ReceiveApplicationMessage(late message of the previous epoch) = %q, %v", got, err)
	}

	// A later commit is accepted and the group keeps working in the new epoch.
	commitAndProcess(t, bob, alice, bobSig)
	exchange(t, alice, bob, aliceSig, bobSig, "in the next epoch")
}

// commitAndProcess has committer create and merge an empty commit and receiver process it.
func commitAndProcess(t *testing.T, committer, receiver *Group, sig *ciphersuite.SignaturePrivateKey) {
	t.Helper()
	staged, err := committer.Commit(sig, sig.PublicKey(), nil)
	if err != nil {
		t.Fatalf("Commit: %v", err)
	}
	if err := committer.MergeCommit(staged); err != nil {
		t.Fatalf("MergeCommit: %v", err)
	}
	sender := treesync.LeafIndex(committer.ownLeafIndex)
	if err := receiver.ProcessReceivedCommit(staged.AuthenticatedContent(), sender, receiver.MyLeafEncryptionKey()); err != nil {
		t.Fatalf("ProcessReceivedCommit: %v", err)
	}
}

// exchange has each member send a message that the other receives.
func exchange(t *testing.T, alice, bob *Group, aliceSig, bobSig *ciphersuite.SignaturePrivateKey, when string) {
	t.Helper()
	for _, step := range []struct {
		from, to *Group
		sig      *ciphersuite.SignaturePrivateKey
		text     string
	}{
		{alice, bob, aliceSig, "from alice " + when},
		{bob, alice, bobSig, "from bob " + when},
	} {
		pm, err := step.from.SendMessage([]byte(step.text), step.sig)
		if err != nil {
			t.Fatalf("SendMessage(%q): %v", step.text, err)
		}
		got, err := step.to.ReceiveMessage(pm, step.from.ownLeafIndex)
		if err != nil || string(got) != step.text {
			t.Fatalf("ReceiveMessage(%q) = %q, %v", step.text, got, err)
		}
	}
}

// TestCommitFailingAfterTheEpochAdvancedRollsBackToAWorkingGroup checks a commit that fails after it fully
// advanced the receiver to the next epoch: the rollback restores the previous epoch with its secrets intact, so
// both members still send and receive, and the same commit is accepted afterwards.
func TestCommitFailingAfterTheEpochAdvancedRollsBackToAWorkingGroup(t *testing.T) {
	alice, bob, alicePriv, bobPriv := setupTwoMemberGroup(t)
	aliceSig := ciphersuite.NewSignaturePrivateKey(alicePriv.SignatureKey)
	bobSig := ciphersuite.NewSignaturePrivateKey(bobPriv.SignatureKey)
	commitAndProcess(t, alice, bob, aliceSig)

	staged, err := alice.Commit(aliceSig, aliceSig.PublicKey(), nil)
	if err != nil {
		t.Fatalf("Commit: %v", err)
	}
	sender := treesync.LeafIndex(alice.ownLeafIndex)
	epochBefore := bob.Epoch()
	injected := errors.New("injected failure after the epoch advanced")
	err = bob.atomicCommit(func() error {
		if err := bob.processReceivedCommit(context.Background(), staged.AuthenticatedContent(), sender, bob.MyLeafEncryptionKey()); err != nil {
			return err
		}
		if bob.Epoch() == epochBefore {
			t.Fatal("SETUP: the commit did not advance the epoch before the injected failure")
		}
		return injected
	})
	if !errors.Is(err, injected) {
		t.Fatalf("atomicCommit: err = %v, want the injected failure", err)
	}
	if bob.Epoch() != epochBefore {
		t.Fatalf("epoch after the rollback = %d, want %d", bob.Epoch(), epochBefore)
	}
	if value := bob.epochSecrets.EncryptionSecret.AsSlice(); bytes.Equal(value, make([]byte, len(value))) {
		t.Fatal("the rolled-back commit erased the restored epoch's encryption_secret")
	}
	if err := alice.DiscardPendingCommit(); err != nil {
		t.Fatalf("alice DiscardPendingCommit: %v", err)
	}
	exchange(t, alice, bob, aliceSig, bobSig, "after the rollback")
	commitAndProcess(t, alice, bob, aliceSig)
	exchange(t, alice, bob, aliceSig, bobSig, "in the next epoch")
}

// TestRejectedCommitLeavesGroupUnchanged checks that a commit rejected for an invalid confirmation_tag leaves
// the group exactly as it was, so the legitimate commit that follows is still accepted.
//
// RFC 9420 §12.4.2: a commit is applied only when its confirmation_tag is valid. Processing a commit changes the
// path private keys, the epoch, the tree and the group context before the tag is checked, so a rejection has to
// restore all of them.
func TestRejectedCommitLeavesGroupUnchanged(t *testing.T) {
	alice, bob, alicePriv, _ := setupTwoMemberGroup(t)
	sigPriv := ciphersuite.NewSignaturePrivateKey(alicePriv.SignatureKey)

	assertRejectedCommitLeavesGroupUnchanged(t, alice, bob, sigPriv)
}

// TestRejectedCommitLeavesGroupUnchangedThreeMembers checks the same rejection with a third member. The
// UpdatePath then has more filtered levels, and a rejected commit stores more path private keys.
func TestRejectedCommitLeavesGroupUnchangedThreeMembers(t *testing.T) {
	alice, bob, alicePriv, _ := setupTwoMemberGroup(t)
	sigPriv := ciphersuite.NewSignaturePrivateKey(alicePriv.SignatureKey)

	charlieCred, _, err := credentials.GenerateCredentialWithKey([]byte("Charlie"))
	if err != nil {
		t.Fatalf("GenerateCredentialWithKey(Charlie): %v", err)
	}
	charlieKP, _, err := keypackages.Generate(charlieCred, keypackages.MLS128DHKEMP256)
	if err != nil {
		t.Fatalf("Generate KeyPackage(Charlie): %v", err)
	}
	if _, err := alice.AddMember(charlieKP); err != nil {
		t.Fatalf("SETUP: AddMember(Charlie): %v", err)
	}
	addStaged, err := alice.Commit(sigPriv, sigPriv.PublicKey(), nil)
	if err != nil {
		t.Fatalf("SETUP: commit adding Charlie: %v", err)
	}
	if err := alice.MergeCommit(addStaged); err != nil {
		t.Fatalf("SETUP: alice merges the add commit: %v", err)
	}
	if err := bob.ProcessReceivedCommit(addStaged.AuthenticatedContent(), treesync.LeafIndex(alice.ownLeafIndex), bob.MyLeafEncryptionKey()); err != nil {
		t.Fatalf("SETUP: bob processes the add commit: %v", err)
	}
	if got := bob.MemberCount(); got != 3 {
		t.Fatalf("SETUP: bob sees %d members, want 3", got)
	}

	assertRejectedCommitLeavesGroupUnchanged(t, alice, bob, sigPriv)
}

// assertRejectedCommitLeavesGroupUnchanged has committer create a commit and receiver reject a copy of it whose
// confirmation_tag is flipped. The group must be unchanged after the rejection, and then the original
// commit must be accepted. The whole state is compared, not only MarshalState, so the fields that MarshalState
// does not serialize are checked too.
func assertRejectedCommitLeavesGroupUnchanged(t *testing.T, committer, receiver *Group, sigPriv *ciphersuite.SignaturePrivateKey) {
	t.Helper()

	// An empty commit with an UpdatePath is valid under RFC 9420.
	staged, err := committer.Commit(sigPriv, sigPriv.PublicKey(), nil)
	if err != nil {
		t.Fatalf("SETUP: creating commit: %v", err)
	}
	if staged.commit == nil || staged.commit.Path == nil || staged.authenticatedContent == nil {
		t.Fatal("SETUP: expected a commit with an UpdatePath and authenticated content")
	}

	legit := *staged.authenticatedContent
	sender := treesync.LeafIndex(legit.Content.Sender.LeafIndex)

	// Flip one bit of a copy of the tag. The tag is outside FramedContentTBS, so the signature
	// still verifies and only the confirmation_tag check can reject the commit.
	tampered := legit
	tampered.Auth.ConfirmationTag = append([]byte(nil), legit.Auth.ConfirmationTag...)
	if len(tampered.Auth.ConfirmationTag) == 0 {
		t.Fatal("SETUP: missing confirmation tag")
	}
	tampered.Auth.ConfirmationTag[0] ^= 0x01

	before, err := receiver.MarshalState()
	if err != nil {
		t.Fatalf("MarshalState before rejected commit: %v", err)
	}
	epochBefore := receiver.Epoch()
	stateBefore := groupStateLines(receiver)

	err = receiver.ProcessReceivedCommit(&tampered, sender, receiver.MyLeafEncryptionKey())
	if !errors.Is(err, ErrConfirmationTagMismatch) {
		t.Fatalf("commit with a tampered confirmation_tag: err = %v, want ErrConfirmationTagMismatch", err)
	}

	after, err := receiver.MarshalState()
	if err != nil {
		t.Fatalf("MarshalState after rejected commit: %v", err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("rejected commit changed the serialized group state")
	}
	if receiver.Epoch() != epochBefore {
		t.Fatalf("epoch after rejected commit = %d, want %d", receiver.Epoch(), epochBefore)
	}
	// MarshalState leaves out the epoch history, the proposal refs, the pending leaf key, the last committed
	// proposals and the key schedule. The comparison below covers them, with every other field of the group.
	if diff, changed := firstStateDiff(stateBefore, groupStateLines(receiver)); changed {
		t.Fatalf("rejected commit changed the group state: %s", diff)
	}

	// The legitimate commit must be accepted from the unchanged state.
	if err := receiver.ProcessReceivedCommit(&legit, sender, receiver.MyLeafEncryptionKey()); err != nil {
		t.Fatalf("legitimate commit after rejected commit: %v", err)
	}
	if got, want := receiver.Epoch().AsUint64(), epochBefore.AsUint64()+1; got != want {
		t.Fatalf("epoch after legitimate commit = %d, want %d", got, want)
	}
	// Control: the accepted commit changes the full state, so the comparison above can detect a change.
	if _, changed := firstStateDiff(stateBefore, groupStateLines(receiver)); !changed {
		t.Fatal("control failed: an accepted commit left the full state unchanged")
	}
}

// groupStateLines returns one line per value reachable from g, so two states are equal only if every field is
// equal. Besides the fields that MarshalState does not serialize (epochHistory, proposalByRef, pendingLeafKey,
// lastCommittedProposals, keySchedule, pendingCommit and the proposal store), it covers the private keys of the
// path. Fields are read by reflection, so a field added to Group later is compared too. Sync primitives are
// skipped, and a pointer that repeats on the current walk is written as a cycle.
func groupStateLines(g *Group) []string {
	var lines []string
	walkStateLines(reflect.ValueOf(g), "group", &lines, map[uintptr]bool{})
	return lines
}

// walkStateLines appends one line per value reachable from v. Each line is a field path, a tab and the value.
// Map entries are sorted, so equal states give equal lines.
func walkStateLines(v reflect.Value, path string, lines *[]string, onPath map[uintptr]bool) {
	switch v.Kind() {
	case reflect.Interface:
		if v.IsNil() {
			*lines = append(*lines, path+"\tnil")
			return
		}
		walkStateLines(v.Elem(), path, lines, onPath)
	case reflect.Pointer:
		if v.IsNil() {
			*lines = append(*lines, path+"\tnil")
			return
		}
		if onPath[v.Pointer()] {
			*lines = append(*lines, path+"\tcycle")
			return
		}
		onPath[v.Pointer()] = true
		walkStateLines(v.Elem(), path, lines, onPath)
		delete(onPath, v.Pointer())
	case reflect.Struct:
		if strings.HasPrefix(v.Type().PkgPath(), "sync") {
			return // a lock holds no state that a commit leaves behind
		}
		for i := 0; i < v.NumField(); i++ {
			walkStateLines(v.Field(i), path+"."+v.Type().Field(i).Name, lines, onPath)
		}
	case reflect.Map:
		if v.IsNil() {
			*lines = append(*lines, path+"\tnil")
			return
		}
		if onPath[v.Pointer()] {
			*lines = append(*lines, path+"\tcycle")
			return
		}
		onPath[v.Pointer()] = true
		var entries []string
		iter := v.MapRange()
		for iter.Next() {
			walkStateLines(iter.Value(), path+"["+stateMapKey(iter.Key())+"]", &entries, onPath)
		}
		delete(onPath, v.Pointer())
		sort.Strings(entries)
		*lines = append(*lines, fmt.Sprintf("%s\tlen=%d", path, v.Len()))
		*lines = append(*lines, entries...)
	case reflect.Slice:
		if v.IsNil() {
			*lines = append(*lines, path+"\tnil")
			return
		}
		if v.Type().Elem().Kind() == reflect.Uint8 {
			*lines = append(*lines, fmt.Sprintf("%s\t%x", path, v.Bytes()))
			return
		}
		*lines = append(*lines, fmt.Sprintf("%s\tlen=%d", path, v.Len()))
		for i := 0; i < v.Len(); i++ {
			walkStateLines(v.Index(i), fmt.Sprintf("%s[%d]", path, i), lines, onPath)
		}
	case reflect.Array:
		for i := 0; i < v.Len(); i++ {
			walkStateLines(v.Index(i), fmt.Sprintf("%s[%d]", path, i), lines, onPath)
		}
	case reflect.Func, reflect.Chan, reflect.UnsafePointer:
		*lines = append(*lines, fmt.Sprintf("%s\tnil=%t", path, v.IsNil()))
	default:
		*lines = append(*lines, fmt.Sprintf("%s\t%v", path, v))
	}
}

// stateMapKey formats a map key for a state line. String keys are hex-encoded, so binary keys stay printable.
func stateMapKey(k reflect.Value) string {
	if k.Kind() == reflect.String {
		return fmt.Sprintf("%x", k.String())
	}
	return fmt.Sprintf("%v", k)
}

// firstStateDiff reports the first state line that differs between before and after, by field path, so that
// a failure does not print key material.
func firstStateDiff(before, after []string) (string, bool) {
	for i := 0; i < len(before) || i < len(after); i++ {
		var b, a string
		if i < len(before) {
			b = before[i]
		}
		if i < len(after) {
			a = after[i]
		}
		if b == a {
			continue
		}
		if pb, pa := stateLinePath(b), stateLinePath(a); pb != pa {
			return fmt.Sprintf("entry %d: %s before, %s after", i, pb, pa), true
		}
		return fmt.Sprintf("entry %d: value of %s differs", i, stateLinePath(b)), true
	}
	return "", false
}

// stateLinePath returns the field path of a state line, without its value.
func stateLinePath(line string) string {
	path, _, _ := strings.Cut(line, "\t")
	return path
}

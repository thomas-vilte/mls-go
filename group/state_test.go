package group

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"strings"
	"testing"

	"github.com/thomas-vilte/mls-go/ciphersuite"
	"github.com/thomas-vilte/mls-go/credentials"
	"github.com/thomas-vilte/mls-go/framing"
	"github.com/thomas-vilte/mls-go/keypackages"
	"github.com/thomas-vilte/mls-go/schedule"
	"github.com/thomas-vilte/mls-go/treesync"
)

func TestStateSerialization_RoundTrip(t *testing.T) {
	// Create a group with a couple of members
	credAlice, _, _ := credentials.GenerateCredentialWithKey([]byte("alice"))
	kpAlice, privAlice, _ := keypackages.Generate(credAlice, keypackages.MLS128DHKEMP256)
	groupID, _ := NewGroupIDRandom()
	aliceGroup, _ := NewGroup(groupID, ciphersuite.MLS128DHKEMP256, kpAlice, privAlice)

	credBob, _, _ := credentials.GenerateCredentialWithKey([]byte("bob"))
	kpBob, _, _ := keypackages.Generate(credBob, keypackages.MLS128DHKEMP256)

	if _, err := aliceGroup.AddMember(kpBob); err != nil {
		t.Fatalf("AddMember failed: %v", err)
	}
	sigPriv := ciphersuite.NewSignaturePrivateKey(privAlice.SignatureKey)
	sigPub := sigPriv.PublicKey()
	sc, err := aliceGroup.Commit(sigPriv, sigPub, nil)
	if err != nil {
		t.Fatalf("Commit failed: %v", err)
	}
	if err := aliceGroup.MergeCommit(sc); err != nil {
		t.Fatalf("MergeCommit failed: %v", err)
	}

	// We save some additional state to test that it is exported
	aliceGroup.cachedPsks["test-psk"] = []byte{1, 2, 3, 4}

	// 2. Serialize state
	data, err := aliceGroup.MarshalState()
	if err != nil {
		t.Fatalf("MarshalState failed: %v", err)
	}

	// 3. Deserialize state
	restoredGroup, err := UnmarshalGroupState(data)
	if err != nil {
		t.Fatalf("UnmarshalGroupState failed: %v", err)
	}

	// 4. Verify everything matches
	if restoredGroup.epoch.AsUint64() != aliceGroup.epoch.AsUint64() {
		t.Errorf("Epoch mismatch: got %d, want %d", restoredGroup.epoch.AsUint64(), aliceGroup.epoch.AsUint64())
	}

	if !bytes.Equal(restoredGroup.groupID.AsSlice(), aliceGroup.groupID.AsSlice()) {
		t.Errorf("GroupID mismatch")
	}

	if restoredGroup.cipherSuite != aliceGroup.cipherSuite {
		t.Errorf("CipherSuite mismatch")
	}

	if restoredGroup.ownLeafIndex != aliceGroup.ownLeafIndex {
		t.Errorf("OwnLeafIndex mismatch")
	}

	if !bytes.Equal(restoredGroup.interimTranscriptHash, aliceGroup.interimTranscriptHash) {
		t.Errorf("InterimTranscriptHash mismatch")
	}

	if !bytes.Equal(restoredGroup.epochSecrets.InitSecret.AsSlice(), aliceGroup.epochSecrets.InitSecret.AsSlice()) {
		t.Errorf("InitSecret mismatch")
	}

	if !bytes.Equal(restoredGroup.cachedPsks["test-psk"], []byte{1, 2, 3, 4}) {
		t.Errorf("CachedPsks mismatch")
	}

	if restoredGroup.ratchetTree.NumLeaves != aliceGroup.ratchetTree.NumLeaves {
		t.Errorf("RatchetTree.NumLeaves mismatch: got %d, want %d", restoredGroup.ratchetTree.NumLeaves, aliceGroup.ratchetTree.NumLeaves)
	}

	if restoredGroup.state != StateOperational {
		t.Errorf("state mismatch: got %d, want %d", restoredGroup.state, StateOperational)
	}
}

func TestStateSerialization_RestoredGroupCanOperate(t *testing.T) {
	// Create Alice's group and add Bob.
	credAlice, _, _ := credentials.GenerateCredentialWithKey([]byte("alice"))
	kpAlice, privAlice, _ := keypackages.Generate(credAlice, keypackages.MLS128DHKEMP256)
	groupID, _ := NewGroupIDRandom()
	aliceGroup, _ := NewGroup(groupID, ciphersuite.MLS128DHKEMP256, kpAlice, privAlice)

	credBob, _, _ := credentials.GenerateCredentialWithKey([]byte("bob"))
	kpBob, _, _ := keypackages.Generate(credBob, keypackages.MLS128DHKEMP256)
	if _, err := aliceGroup.AddMember(kpBob); err != nil {
		t.Fatalf("AddMember failed: %v", err)
	}

	sigPriv := ciphersuite.NewSignaturePrivateKey(privAlice.SignatureKey)
	sigPub := sigPriv.PublicKey()
	sc, err := aliceGroup.Commit(sigPriv, sigPub, nil)
	if err != nil {
		t.Fatalf("Commit failed: %v", err)
	}
	if err := aliceGroup.MergeCommit(sc); err != nil {
		t.Fatalf("MergeCommit failed: %v", err)
	}

	// Serialize and restore.
	data, err := aliceGroup.MarshalState()
	if err != nil {
		t.Fatalf("MarshalState: %v", err)
	}
	restoredGroup, err := UnmarshalGroupState(data)
	if err != nil {
		t.Fatalf("UnmarshalGroupState: %v", err)
	}

	// The restored group must be able to send a message.
	pm, err := restoredGroup.SendMessage([]byte("hello after restore"), sigPriv)
	if err != nil {
		t.Fatalf("restored group SendMessage: %v", err)
	}

	// The original group holds the same epoch secrets, so a copy of its secret tree opens the message sent by
	// the restored group. The group itself refuses it: the message comes from its own leaf (RFC 9420 §9.2).
	ac, err := framing.Decrypt(pm, framing.DecryptParams{
		CipherSuite:      aliceGroup.cipherSuite,
		SenderDataSecret: aliceGroup.epochSecrets.SenderDataSecret,
		SecretTree:       copyOfSecretTree(t, aliceGroup),
		GroupContext:     aliceGroup.groupContext.Marshal(),
	})
	if err != nil {
		t.Fatalf("decrypting the restored group's message with the original epoch secrets: %v", err)
	}
	if app, ok := ac.Content.Body.(framing.ApplicationData); !ok || string(app.Data) != "hello after restore" {
		t.Errorf("plaintext mismatch: got %#v, want %q", ac.Content.Body, "hello after restore")
	}
	if _, err := aliceGroup.ReceiveMessage(pm, 0); !errors.Is(err, framing.ErrOwnMessage) {
		t.Fatalf("original group ReceiveMessage(own leaf): err = %v, want framing.ErrOwnMessage", err)
	}

	// Both groups must derive the same export secret.
	keyA, err := aliceGroup.Export("test", []byte("ctx"), 32)
	if err != nil {
		t.Fatalf("original Export: %v", err)
	}
	keyR, err := restoredGroup.Export("test", []byte("ctx"), 32)
	if err != nil {
		t.Fatalf("restored Export: %v", err)
	}
	if !bytes.Equal(keyA, keyR) {
		t.Error("Export key mismatch between original and restored group")
	}
}

func TestStateSerialization_FailsIfNotOperational(t *testing.T) {
	cred, _, _ := credentials.GenerateCredentialWithKey([]byte("alice"))
	kp, priv, _ := keypackages.Generate(cred, keypackages.MLS128DHKEMP256)
	groupID, _ := NewGroupIDRandom()
	group, _ := NewGroup(groupID, ciphersuite.MLS128DHKEMP256, kp, priv)

	credBob, _, _ := credentials.GenerateCredentialWithKey([]byte("bob"))
	kpBob, _, _ := keypackages.Generate(credBob, keypackages.MLS128DHKEMP256)

	if _, err := group.AddMember(kpBob); err != nil {
		t.Fatalf("AddMember failed: %v", err)
	}
	sigPriv := ciphersuite.NewSignaturePrivateKey(priv.SignatureKey)
	sigPub := sigPriv.PublicKey()
	// After commit, state changes to StatePendingCommit
	if _, err := group.Commit(sigPriv, sigPub, nil); err != nil {
		t.Fatalf("Commit failed: %v", err)
	}

	_, err := group.MarshalState()
	if err == nil {
		t.Error("MarshalState should fail when group is not operational")
	}
}

func TestUnmarshalGroupState_FailsOnTreeHashMismatch(t *testing.T) {
	credAlice, _, _ := credentials.GenerateCredentialWithKey([]byte("alice"))
	kpAlice, privAlice, _ := keypackages.Generate(credAlice, keypackages.MLS128DHKEMP256)
	groupID, _ := NewGroupIDRandom()
	aliceGroup, _ := NewGroup(groupID, ciphersuite.MLS128DHKEMP256, kpAlice, privAlice)

	data, err := aliceGroup.MarshalState()
	if err != nil {
		t.Fatalf("MarshalState failed: %v", err)
	}

	var state StateData
	if err := json.Unmarshal(data, &state); err != nil {
		t.Fatalf("json.Unmarshal: %v", err)
	}

	gc, err := UnmarshalGroupContext(state.GroupContext)
	if err != nil {
		t.Fatalf("UnmarshalGroupContext: %v", err)
	}
	gc.TreeHash[0] ^= 0xFF
	state.GroupContext = gc.Marshal()

	tampered, err := json.Marshal(&state)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}

	_, err = UnmarshalGroupState(tampered)
	if err == nil {
		t.Fatal("UnmarshalGroupState should fail with mismatched tree hash")
	}
	if !errors.Is(err, ErrTreeHashMismatch) {
		t.Fatalf("UnmarshalGroupState error = %v, want ErrTreeHashMismatch", err)
	}
}

// TestUnmarshalGroupState_RebuildsProposalByRef is a regression test for a bug
// where UnmarshalGroupState restored stored proposals into g.proposals (the slice)
// but not into g.proposalByRef (the lookup map). Any commit received after a
// state restore would fail with "unknown proposal reference in commit" because
// the by-ref index was always initialized empty.
func TestUnmarshalGroupState_RebuildsProposalByRef(t *testing.T) {
	aliceGroup, _, alicePriv, _ := setupTwoMemberGroup(t)

	// Add a third member (Carol) so we have a pending proposal to store.
	carolCred, _, err := credentials.GenerateCredentialWithKey([]byte("Carol"))
	if err != nil {
		t.Fatalf("GenerateCredentialWithKey(Carol): %v", err)
	}
	carolKP, carolPriv, err := keypackages.Generate(carolCred, keypackages.MLS128DHKEMP256)
	if err != nil {
		t.Fatalf("Generate KeyPackage(Carol): %v", err)
	}

	// Add Carol as a pending proposal (but do NOT commit yet).
	if _, err := aliceGroup.AddMember(carolKP); err != nil {
		t.Fatalf("AddMember(Carol): %v", err)
	}

	// Verify a proposal is stored before serialization.
	if len(aliceGroup.proposals.Proposals) == 0 {
		t.Fatal("expected at least 1 stored proposal before serialization")
	}

	// AddMember stores proposals inline without a ProposalRef hash (only the
	// network-receive path via ProcessPublicMessage → StoreProposal →
	// ComputeProposalRef populates Ref). Assign a synthetic ref to simulate
	// that path so we can verify that UnmarshalGroupState rebuilds the
	// proposalByRef lookup index from the serialized proposals.
	fakeRef := make([]byte, 32)
	copy(fakeRef, "regression-proposalbyref-rebuild")
	aliceGroup.proposals.Proposals[0].Ref = fakeRef
	aliceGroup.proposalByRef[string(fakeRef)] = aliceGroup.proposals.Proposals[0].Proposal
	ref := fakeRef

	// Serialize.
	data, err := aliceGroup.MarshalState()
	if err != nil {
		t.Fatalf("MarshalState: %v", err)
	}

	// Deserialize.
	restored, err := UnmarshalGroupState(data)
	if err != nil {
		t.Fatalf("UnmarshalGroupState: %v", err)
	}

	// The proposalByRef index must have been rebuilt.
	if _, ok := restored.proposalByRef[string(ref)]; !ok {
		t.Fatalf("proposalByRef does not contain the restored proposal ref — regression: UnmarshalGroupState does not rebuild proposalByRef index")
	}

	// The restored group must be able to create a commit that references the
	// stored proposal by hash (the operation that was failing in production).
	aliceSigPriv := ciphersuite.NewSignaturePrivateKey(alicePriv.SignatureKey)
	aliceSigPub := aliceSigPriv.PublicKey()
	sc, err := restored.Commit(aliceSigPriv, aliceSigPub, nil)
	if err != nil {
		t.Fatalf("Commit on restored group failed: %v — proposalByRef index may not be rebuilt correctly", err)
	}
	if err := restored.MergeCommit(sc); err != nil {
		t.Fatalf("MergeCommit on restored group: %v", err)
	}

	// Verify Carol can join using the Welcome produced from the restored group.
	joinerSecret := sc.JoinerSecret()
	welcome, err := restored.CreateWelcomeWithOpts(
		[]*keypackages.KeyPackage{carolKP},
		aliceSigPriv,
		WithJoinerSecret(joinerSecret),
		WithStagedCommit(sc),
	)
	if err != nil {
		t.Fatalf("CreateWelcomeWithOpts: %v", err)
	}
	carolGroup, err := JoinFromWelcome(welcome, carolKP, carolPriv, nil)
	if err != nil {
		t.Fatalf("JoinFromWelcome(Carol): %v", err)
	}
	if carolGroup.epoch.AsUint64() != restored.epoch.AsUint64() {
		t.Errorf("epoch mismatch: carol=%d alice=%d", carolGroup.epoch.AsUint64(), restored.epoch.AsUint64())
	}
}

func TestUnmarshalGroupState_FailsOnOwnLeafOutOfBounds(t *testing.T) {
	credAlice, _, _ := credentials.GenerateCredentialWithKey([]byte("alice"))
	kpAlice, privAlice, _ := keypackages.Generate(credAlice, keypackages.MLS128DHKEMP256)
	groupID, _ := NewGroupIDRandom()
	aliceGroup, _ := NewGroup(groupID, ciphersuite.MLS128DHKEMP256, kpAlice, privAlice)

	data, err := aliceGroup.MarshalState()
	if err != nil {
		t.Fatalf("MarshalState failed: %v", err)
	}

	var state StateData
	if err := json.Unmarshal(data, &state); err != nil {
		t.Fatalf("json.Unmarshal: %v", err)
	}
	state.OwnLeafIndex += 10

	tampered, err := json.Marshal(&state)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}

	_, err = UnmarshalGroupState(tampered)
	if err == nil {
		t.Fatal("UnmarshalGroupState should fail with out-of-bounds own leaf")
	}
	if !errors.Is(err, ErrInvalidGroupState) {
		t.Fatalf("UnmarshalGroupState error = %v, want ErrInvalidGroupState", err)
	}
}

func TestUnmarshalGroupState_FailsOnConfirmationTagMismatch(t *testing.T) {
	credAlice, _, _ := credentials.GenerateCredentialWithKey([]byte("alice"))
	kpAlice, privAlice, _ := keypackages.Generate(credAlice, keypackages.MLS128DHKEMP256)
	groupID, _ := NewGroupIDRandom()
	aliceGroup, _ := NewGroup(groupID, ciphersuite.MLS128DHKEMP256, kpAlice, privAlice)

	credBob, _, _ := credentials.GenerateCredentialWithKey([]byte("bob"))
	kpBob, _, _ := keypackages.Generate(credBob, keypackages.MLS128DHKEMP256)
	if _, err := aliceGroup.AddMember(kpBob); err != nil {
		t.Fatalf("AddMember failed: %v", err)
	}

	sigPriv := ciphersuite.NewSignaturePrivateKey(privAlice.SignatureKey)
	sigPub := sigPriv.PublicKey()
	sc, err := aliceGroup.Commit(sigPriv, sigPub, nil)
	if err != nil {
		t.Fatalf("Commit failed: %v", err)
	}
	if err := aliceGroup.MergeCommit(sc); err != nil {
		t.Fatalf("MergeCommit failed: %v", err)
	}

	data, err := aliceGroup.MarshalState()
	if err != nil {
		t.Fatalf("MarshalState failed: %v", err)
	}

	var state StateData
	if err := json.Unmarshal(data, &state); err != nil {
		t.Fatalf("json.Unmarshal: %v", err)
	}
	state.ConfirmationTag[0] ^= 0xFF

	tampered, err := json.Marshal(&state)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}

	_, err = UnmarshalGroupState(tampered)
	if err == nil {
		t.Fatal("UnmarshalGroupState should fail with confirmation tag mismatch")
	}
	if !errors.Is(err, ErrConfirmationTagMismatch) {
		t.Fatalf("UnmarshalGroupState error = %v, want ErrConfirmationTagMismatch", err)
	}
}

// TestUnmarshalGroupStateRejectsInvalidEpochSecrets checks that each saved epoch secret has the
// suite's hash length and contains a nonzero byte before the group is restored.
func TestUnmarshalGroupStateRejectsInvalidEpochSecrets(t *testing.T) {
	for _, tc := range restoreSuites {
		t.Run(tc.name, func(t *testing.T) {
			g := newRestoreGroup(t, newRestoreMember(t, "alice", tc.cs), tc.cs)
			valid, err := g.MarshalState()
			if err != nil {
				t.Fatalf("MarshalState: %v", err)
			}
			if _, err := UnmarshalGroupState(valid); err != nil {
				t.Fatalf("restoring the original state: %v", err)
			}

			var state map[string]json.RawMessage
			if err := json.Unmarshal(valid, &state); err != nil {
				t.Fatalf("decoding the saved group: %v", err)
			}
			var secrets map[string][]byte
			if err := json.Unmarshal(state["epoch_secrets"], &secrets); err != nil {
				t.Fatalf("decoding epoch secrets: %v", err)
			}
			if len(secrets) != 9 {
				t.Fatalf("saved epoch secret fields = %d, want 9", len(secrets))
			}

			nh := tc.cs.HashLength()
			cases := []struct {
				name  string
				value []byte
				want  string
			}{
				{name: "null", value: nil, want: fmt.Sprintf("is 0 bytes, want %d", nh)},
				{name: "empty", value: []byte{}, want: fmt.Sprintf("is 0 bytes, want %d", nh)},
				{name: "short", value: bytes.Repeat([]byte{1}, nh-1), want: fmt.Sprintf("is %d bytes, want %d", nh-1, nh)},
				{name: "long", value: bytes.Repeat([]byte{1}, nh+1), want: fmt.Sprintf("is %d bytes, want %d", nh+1, nh)},
				{name: "zero", value: make([]byte, nh), want: "is all zeros"},
			}
			for name := range secrets {
				for _, invalid := range cases {
					t.Run(name+"/"+invalid.name, func(t *testing.T) {
						changedSecrets := maps.Clone(secrets)
						changedSecrets[name] = invalid.value
						encoded, err := json.Marshal(changedSecrets)
						if err != nil {
							t.Fatalf("encoding epoch secrets: %v", err)
						}
						changedState := maps.Clone(state)
						changedState["epoch_secrets"] = encoded
						data, err := json.Marshal(changedState)
						if err != nil {
							t.Fatalf("encoding the group state: %v", err)
						}
						_, err = UnmarshalGroupState(data)
						want := "epoch secret " + name + " " + invalid.want
						if !errors.Is(err, ErrInvalidGroupState) || !strings.Contains(err.Error(), want) {
							t.Fatalf("UnmarshalGroupState error = %v, want ErrInvalidGroupState with %q", err, want)
						}
					})
				}
			}
		})
	}
}

// TestUnmarshalGroupStateRejectsNullMember checks that a saved state with a null entry in its members is
// refused with ErrInvalidGroupState instead of panicking, whether the entry replaces a member or adds a
// leaf index that the group does not have.
func TestUnmarshalGroupStateRejectsNullMember(t *testing.T) {
	cs := ciphersuite.MLS128DHKEMP256
	g := newRestoreGroup(t, newRestoreMember(t, "alice", cs), cs)
	data, err := g.MarshalState()
	if err != nil {
		t.Fatalf("MarshalState: %v", err)
	}
	if _, err := UnmarshalGroupState(data); err != nil {
		t.Fatalf("restoring the original state: %v", err)
	}

	for _, leaf := range []uint32{0, 4242} {
		var state StateData
		if err := json.Unmarshal(data, &state); err != nil {
			t.Fatalf("decoding the saved group: %v", err)
		}
		state.Members[leaf] = nil
		tampered, err := json.Marshal(&state)
		if err != nil {
			t.Fatalf("encoding the group state: %v", err)
		}

		var restoreErr error
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("member %d is null: UnmarshalGroupState panicked: %v", leaf, r)
				}
			}()
			_, restoreErr = UnmarshalGroupState(tampered)
		}()
		if !errors.Is(restoreErr, ErrInvalidGroupState) {
			t.Fatalf("member %d is null: UnmarshalGroupState error = %v, want ErrInvalidGroupState", leaf, restoreErr)
		}
	}
}

func TestStateSerialization_PreservesPathNodePrivKeys(t *testing.T) {
	aliceGroup, bobGroup, alicePriv, bobPriv := setupTwoMemberGroup(t)

	bobGroup.myLeafEncryptionKey = bobPriv.EncryptionKey.Bytes()

	aliceSigPriv := ciphersuite.NewSignaturePrivateKey(alicePriv.SignatureKey)
	aliceSigPub := aliceSigPriv.PublicKey()

	charlieCred, _, err := credentials.GenerateCredentialWithKey([]byte("Charlie"))
	if err != nil {
		t.Fatalf("GenerateCredentialWithKey(Charlie): %v", err)
	}
	charlieKP, _, err := keypackages.Generate(charlieCred, keypackages.MLS128DHKEMP256)
	if err != nil {
		t.Fatalf("Generate KeyPackage(Charlie): %v", err)
	}

	if _, err := aliceGroup.AddMember(charlieKP); err != nil {
		t.Fatalf("AddMember: %v", err)
	}
	stagedCommit, err := aliceGroup.Commit(aliceSigPriv, aliceSigPub, nil)
	if err != nil {
		t.Fatalf("Commit: %v", err)
	}

	ac := stagedCommit.AuthenticatedContent()
	if err := bobGroup.ProcessReceivedCommit(ac, treesync.LeafIndex(aliceGroup.ownLeafIndex), bobGroup.myLeafEncryptionKey); err != nil {
		t.Fatalf("ProcessReceivedCommit: %v", err)
	}

	if len(bobGroup.pathNodePrivKeys) == 0 {
		t.Fatal("expected ProcessCommit to populate pathNodePrivKeys")
	}

	data, err := bobGroup.MarshalState()
	if err != nil {
		t.Fatalf("MarshalState: %v", err)
	}

	restored, err := UnmarshalGroupState(data)
	if err != nil {
		t.Fatalf("UnmarshalGroupState: %v", err)
	}

	if len(restored.pathNodePrivKeys) != len(bobGroup.pathNodePrivKeys) {
		t.Fatalf("pathNodePrivKeys count mismatch after round trip: got %d, want %d",
			len(restored.pathNodePrivKeys), len(bobGroup.pathNodePrivKeys))
	}
	for nodeIdx, key := range bobGroup.pathNodePrivKeys {
		if !bytes.Equal(restored.pathNodePrivKeys[nodeIdx], key) {
			t.Errorf("pathNodePrivKeys[%d] not preserved across round trip", nodeIdx)
		}
	}
}

func TestStateSerialization_PreservesPendingUpdatePrivKey(t *testing.T) {
	aliceGroup, _, _, _ := setupTwoMemberGroup(t)

	want := []byte("pending-self-update-priv-key")
	aliceGroup.pendingUpdatePrivKey = append([]byte(nil), want...)

	data, err := aliceGroup.MarshalState()
	if err != nil {
		t.Fatalf("MarshalState: %v", err)
	}

	restored, err := UnmarshalGroupState(data)
	if err != nil {
		t.Fatalf("UnmarshalGroupState: %v", err)
	}

	if !bytes.Equal(restored.pendingUpdatePrivKey, want) {
		t.Errorf("pendingUpdatePrivKey not preserved across round trip: got %x, want %x",
			restored.pendingUpdatePrivKey, want)
	}
}

// restoreSuites lists the cipher suites that the restore tests run with. CS5 hashes with SHA-512, the others
// with SHA-256, which is the default hash of ciphersuite.NewSecret.
var restoreSuites = []struct {
	name string
	cs   ciphersuite.CipherSuite
}{
	{"CS1", ciphersuite.MLS128DHKEMX25519},
	{"CS2", ciphersuite.MLS128DHKEMP256},
	{"CS3", ciphersuite.MLS128DHKEMX25519ChaCha20},
	{"CS5", ciphersuite.MLS256DHKEMP521AES256GCM},
}

// restoreMember holds the keys of a test member for one cipher suite.
type restoreMember struct {
	kp      *keypackages.KeyPackage
	priv    *keypackages.KeyPackagePrivateKeys
	sigPriv *ciphersuite.SignaturePrivateKey
}

func newRestoreMember(t *testing.T, name string, cs ciphersuite.CipherSuite) *restoreMember {
	t.Helper()
	cred, sigPriv, err := credentials.GenerateCredentialWithKeyForCS([]byte(name), cs)
	if err != nil {
		t.Fatalf("GenerateCredentialWithKeyForCS(%s): %v", name, err)
	}
	kp, priv, err := keypackages.Generate(cred, cs)
	if err != nil {
		t.Fatalf("keypackages.Generate(%s): %v", name, err)
	}
	return &restoreMember{kp: kp, priv: priv, sigPriv: sigPriv}
}

func newRestoreGroup(t *testing.T, m *restoreMember, cs ciphersuite.CipherSuite) *Group {
	t.Helper()
	gid, err := NewGroupIDRandom()
	if err != nil {
		t.Fatalf("NewGroupIDRandom: %v", err)
	}
	g, err := NewGroup(gid, cs, m.kp, m.priv)
	if err != nil {
		t.Fatalf("NewGroup: %v", err)
	}
	return g
}

// TestRestoredStateKeepsExporterOutput checks that Export returns the same bytes before and after the group state
// is saved and loaded. The exporter_secret is restored with the hash of the cipher suite; restoring it with the
// SHA-256 default derived different output for CS5.
func TestRestoredStateKeepsExporterOutput(t *testing.T) {
	for _, tc := range restoreSuites {
		t.Run(tc.name, func(t *testing.T) {
			g := newRestoreGroup(t, newRestoreMember(t, "alice", tc.cs), tc.cs)
			ctx := []byte("restore context")

			before, err := g.Export("restore label", ctx, 32)
			if err != nil {
				t.Fatalf("Export (original): %v", err)
			}
			state, err := g.MarshalState()
			if err != nil {
				t.Fatalf("MarshalState: %v", err)
			}
			restored, err := UnmarshalGroupState(state)
			if err != nil {
				t.Fatalf("UnmarshalGroupState: %v", err)
			}
			after, err := restored.Export("restore label", ctx, 32)
			if err != nil {
				t.Fatalf("Export (restored): %v", err)
			}
			if !bytes.Equal(before, after) {
				t.Errorf("Export differs after restore (cs=%v)", tc.cs)
			}
		})
	}
}

// TestRestoredMemberKeepsSendingToOthers checks that a member whose state was saved and loaded can keep sending
// messages that the other member decrypts. Alice sends, her state is restored, and she sends again.
func TestRestoredMemberKeepsSendingToOthers(t *testing.T) {
	for _, tc := range restoreSuites {
		t.Run(tc.name, func(t *testing.T) {
			alice := newRestoreMember(t, "alice", tc.cs)
			bob := newRestoreMember(t, "bob", tc.cs)
			aliceGroup := newRestoreGroup(t, alice, tc.cs)
			if _, err := aliceGroup.AddMember(bob.kp); err != nil {
				t.Fatalf("AddMember(bob): %v", err)
			}
			sc, err := aliceGroup.Commit(alice.sigPriv, alice.sigPriv.PublicKey(), nil)
			if err != nil {
				t.Fatalf("Commit: %v", err)
			}
			joinerSecret := sc.JoinerSecret()
			if err := aliceGroup.MergeCommit(sc); err != nil {
				t.Fatalf("MergeCommit: %v", err)
			}
			welcome, err := aliceGroup.CreateWelcomeWithOpts([]*keypackages.KeyPackage{bob.kp}, alice.sigPriv,
				WithJoinerSecret(joinerSecret), WithStagedCommit(sc))
			if err != nil {
				t.Fatalf("CreateWelcomeWithOpts: %v", err)
			}
			bobGroup, err := JoinFromWelcome(welcome, bob.kp, bob.priv, nil)
			if err != nil {
				t.Fatalf("JoinFromWelcome: %v", err)
			}

			// Control: the message sent before the restore is decrypted.
			first := []byte("before the restore")
			pm, err := aliceGroup.SendMessage(first, alice.sigPriv)
			if err != nil {
				t.Fatalf("SendMessage (before restore): %v", err)
			}
			if got, err := bobGroup.ReceiveMessage(pm, aliceGroup.ownLeafIndex); err != nil || !bytes.Equal(got, first) {
				t.Fatalf("bob receiving the message sent before the restore = %q, %v", got, err)
			}

			state, err := aliceGroup.MarshalState()
			if err != nil {
				t.Fatalf("MarshalState: %v", err)
			}
			restoredAlice, err := UnmarshalGroupState(state)
			if err != nil {
				t.Fatalf("UnmarshalGroupState: %v", err)
			}
			second := []byte("after the restore")
			pm, err = restoredAlice.SendMessage(second, alice.sigPriv)
			if err != nil {
				t.Fatalf("SendMessage (restored): %v", err)
			}
			if got, err := bobGroup.ReceiveMessage(pm, restoredAlice.ownLeafIndex); err != nil || !bytes.Equal(got, second) {
				t.Errorf("bob receiving the message sent by the restored member = %q, %v; want %q", got, err, second)
			}
		})
	}
}

// TestUnmarshalGroupStateRejectsUnsupportedSuite checks that restoring a state with a cipher suite that is not
// implemented fails with ErrUnsupportedSuite. The epoch secrets used to fall back to SHA-256 without an error.
func TestUnmarshalGroupStateRejectsUnsupportedSuite(t *testing.T) {
	const unsupported = ciphersuite.MLS256DHKEMX448AES256GCM

	data, err := json.Marshal(StateData{CipherSuite: uint16(unsupported)})
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	if _, err := UnmarshalGroupState(data); !errors.Is(err, ciphersuite.ErrUnsupportedSuite) {
		t.Errorf("UnmarshalGroupState(cs=%v): err = %v, want ErrUnsupportedSuite", unsupported, err)
	}
}

// TestRestoredReInitGroupCommitsResumptionPSK checks that a saved successor group
// keeps the resumption PSK and its permitted usage for its first Commit.
func TestRestoredReInitGroupCommitsResumptionPSK(t *testing.T) {
	alice := newTestUser(t, "alice")
	bob := newTestUser(t, "bob")
	oldGIDv := NewGroupID([]byte{0xff, 0x00, 0xfe})
	old, err := NewGroup(oldGIDv, ciphersuite.MLS128DHKEMP256, alice.kp, alice.priv)
	if err != nil {
		t.Fatal(err)
	}
	reinitProp := NewReInitProposal([]byte("new"), keypackages.MLS10, keypackages.MLS128DHKEMP256, nil)
	old.Proposals().AddProposal(reinitProp, old.OwnLeafIndex())
	sc, err := old.Commit(alice.sigPriv, alice.sigPub, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := old.MergeCommit(sc); err != nil {
		t.Fatal(err)
	}
	aNew := newTestUser(t, "alice-new")
	ng, err := NewGroupFromReInit(reinitProp.ReInit, old.EpochSecrets().ResumptionSecret.Clone(), old.ID().AsSlice(), old.Epoch().AsUint64(), aNew.kp, aNew.priv)
	if err != nil {
		t.Fatal(err)
	}
	data, err := ng.MarshalState()
	if err != nil {
		t.Fatal(err)
	}
	restored, err := UnmarshalGroupState(data)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("restored epoch=%d stored proposals=%d", restored.Epoch().AsUint64(), len(restored.Proposals().Proposals))
	if _, err := restored.AddMember(bob.kp); err != nil {
		t.Fatal(err)
	}
	staged, err := restored.Commit(aNew.sigPriv, aNew.sigPub, nil)
	if err != nil {
		t.Fatalf("first commit of restored reinit group: %v", err)
	}
	ids := staged.PskIDs()
	if len(ids) != 1 || ids[0].Usage != uint8(schedule.ResumptionUsageReinit) ||
		!bytes.Equal(ids[0].PskGroupID, old.ID().AsSlice()) || ids[0].PskEpoch != old.Epoch().AsUint64() {
		t.Fatalf("PSK IDs = %+v, want one reinit PSK for the old group", ids)
	}
}

// TestRestoredBranchGroupCommitsResumptionPSK checks that restoring a subgroup
// before its first Commit preserves its branch PSK.
func TestRestoredBranchGroupCommitsResumptionPSK(t *testing.T) {
	alice := newTestUser(t, "alice")
	bob := newTestUser(t, "bob")
	gid := NewGroupID([]byte{0xfe, 0x00, 0xff})
	old, err := NewGroup(gid, ciphersuite.MLS128DHKEMP256, alice.kp, alice.priv)
	if err != nil {
		t.Fatal(err)
	}
	aNew := newTestUser(t, "alice-new")
	bg, err := Branch(old, aNew.kp, aNew.priv, []*keypackages.KeyPackage{bob.kp})
	if err != nil {
		t.Fatal(err)
	}
	data, err := bg.MarshalState()
	if err != nil {
		t.Fatal(err)
	}
	restored, err := UnmarshalGroupState(data)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("restored epoch=%d stored proposals=%d", restored.Epoch().AsUint64(), len(restored.Proposals().Proposals))
	staged, err := restored.Commit(aNew.sigPriv, aNew.sigPub, nil)
	if err != nil {
		t.Fatalf("first commit of restored branch group: %v", err)
	}
	ids := staged.PskIDs()
	if len(ids) != 1 || ids[0].Usage != uint8(schedule.ResumptionUsageBranch) ||
		!bytes.Equal(ids[0].PskGroupID, old.ID().AsSlice()) || ids[0].PskEpoch != old.Epoch().AsUint64() {
		t.Fatalf("PSK IDs = %+v, want one branch PSK for the old group", ids)
	}
}

// TestLegacyGroupStateRestoresCachedPSKs checks that older state versions still
// restore text-keyed PSKs and write them in the current format on the next save.
func TestLegacyGroupStateRestoresCachedPSKs(t *testing.T) {
	g, _ := createTestGroup(t)
	data, err := g.MarshalState()
	if err != nil {
		t.Fatal(err)
	}
	var state StateData
	if err := json.Unmarshal(data, &state); err != nil {
		t.Fatal(err)
	}
	id := []byte("external-psk")
	value := bytes.Repeat([]byte{0x42}, 32)
	state.CachedPsks = map[string][]byte{string(id): value}
	state.CachedPsksHex = nil

	for _, tc := range []struct {
		name    string
		version int
	}{{"absent version", 0}, {"version one", 1}} {
		t.Run(tc.name, func(t *testing.T) {
			state.StateVersion = tc.version
			legacy, err := json.Marshal(&state)
			if err != nil {
				t.Fatal(err)
			}
			restored, err := UnmarshalGroupState(legacy)
			if err != nil {
				t.Fatal(err)
			}
			got, ok := restored.cachedPsk(string(id))
			if !ok || !bytes.Equal(got, value) {
				t.Fatal("restored cache lost the PSK")
			}
			saved, err := restored.MarshalState()
			if err != nil {
				t.Fatal(err)
			}
			var current StateData
			if err := json.Unmarshal(saved, &current); err != nil {
				t.Fatal(err)
			}
			if current.StateVersion != stateVersion || len(current.CachedPsksHex) != 1 {
				t.Fatalf("saved state version = %d, hex PSK count = %d; want %d and 1",
					current.StateVersion, len(current.CachedPsksHex), stateVersion)
			}
		})
	}
}

// TestLegacyBranchStateRequiresResumptionPSK checks that a saved branch can
// resume before its first Commit only when its cached PSK survived JSON encoding.
func TestLegacyBranchStateRequiresResumptionPSK(t *testing.T) {
	for _, tc := range []struct {
		name    string
		version int
		groupID []byte
		wantErr bool
	}{
		{name: "absent version", groupID: []byte("parent")},
		{name: "version one", version: 1, groupID: []byte("parent")},
		{name: "lost binary key", version: 1, groupID: []byte{0xff, 0x00}, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			alice := newTestUser(t, "alice")
			bob := newTestUser(t, "bob")
			old, err := NewGroup(NewGroupID(tc.groupID), ciphersuite.MLS128DHKEMP256, alice.kp, alice.priv)
			if err != nil {
				t.Fatal(err)
			}
			branch, err := Branch(old, alice.kp, alice.priv, []*keypackages.KeyPackage{bob.kp})
			if err != nil {
				t.Fatal(err)
			}
			data, err := branch.MarshalState()
			if err != nil {
				t.Fatal(err)
			}
			var state StateData
			if err := json.Unmarshal(data, &state); err != nil {
				t.Fatal(err)
			}
			state.StateVersion = tc.version
			state.InitialPSKUsage = 0
			// A state before version 3 kept the resumption PSKs among the cached PSKs.
			state.CachedPsksHex = nil
			state.ResumptionPsksHex = nil
			state.CachedPsks = branch.CachedPsks()
			data, err = json.Marshal(&state)
			if err != nil {
				t.Fatal(err)
			}
			restored, err := UnmarshalGroupState(data)
			if tc.wantErr {
				if !errors.Is(err, ErrInvalidGroupState) {
					t.Fatalf("restoring state with lost PSK key = %v, want ErrInvalidGroupState", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			staged, err := restored.Commit(alice.sigPriv, alice.sigPub, nil)
			if err != nil {
				t.Fatalf("first Commit of restored legacy branch: %v", err)
			}
			ids := staged.PskIDs()
			if len(ids) != 1 || ids[0].Usage != uint8(schedule.ResumptionUsageBranch) ||
				!bytes.Equal(ids[0].PskGroupID, tc.groupID) || ids[0].PskEpoch != old.Epoch().AsUint64() {
				t.Fatalf("PSK IDs = %+v, want one branch PSK for the parent group", ids)
			}
		})
	}
}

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

// roundTripState saves g the way the Client does with CacheNone (MarshalState) and loads it back
// (UnmarshalGroupState), so the next operation runs on the restored state.
func roundTripState(t *testing.T, g *Group) *Group {
	t.Helper()
	data, err := g.MarshalState()
	if err != nil {
		t.Fatalf("MarshalState: %v", err)
	}
	restored, err := UnmarshalGroupState(data)
	if err != nil {
		t.Fatalf("UnmarshalGroupState: %v", err)
	}
	return restored
}

// stripGenerationMarks rewrites a state as it was written before the used-generation marks existed: the
// used_application_generations and used_handshake_generations fields are removed from every leaf.
func stripGenerationMarks(t *testing.T, data []byte) []byte {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatalf("unmarshal state: %v", err)
	}
	tree, ok := doc["secret_tree"].(map[string]any)
	if !ok {
		t.Fatal("state has no secret_tree")
	}
	leaves, _ := tree["leaf_states"].(map[string]any)
	for _, raw := range leaves {
		if leaf, ok := raw.(map[string]any); ok {
			delete(leaf, "used_application_generations")
			delete(leaf, "used_handshake_generations")
		}
	}
	out, err := json.Marshal(doc)
	if err != nil {
		t.Fatalf("marshal legacy state: %v", err)
	}
	return out
}

// TestConsumedGenerationStaysRefusedAfterStateRoundTrip checks that a generation that was consumed stays refused
// after the group state is saved and loaded again, which the Client does on every operation with CacheNone, the
// default (RFC 9420 §9.2: a generation is not accepted twice, §6.3 the same for application messages).
func TestConsumedGenerationStaysRefusedAfterStateRoundTrip(t *testing.T) {
	t.Run("duplicate_refused_after_state_round_trip", func(t *testing.T) {
		aliceGroup, bobGroup, alice, _ := makeTwoMemberGroups(t)
		m0, err := aliceGroup.SendMessage([]byte("pay 10"), alice.sigPriv)
		if err != nil {
			t.Fatalf("alice SendMessage: %v", err)
		}
		if got, err := bobGroup.ReceiveMessage(m0, aliceGroup.ownLeafIndex); err != nil || !bytes.Equal(got, []byte("pay 10")) {
			t.Fatalf("ReceiveMessage(first) = %q, %v; want %q", got, err, "pay 10")
		}
		if got, err := bobGroup.ReceiveMessage(m0, aliceGroup.ownLeafIndex); err == nil {
			t.Fatalf("duplicate refused in memory? accepted again: %q", got)
		}

		restored := roundTripState(t, bobGroup)
		if got, err := restored.ReceiveMessage(m0, aliceGroup.ownLeafIndex); err == nil {
			t.Fatalf("duplicate accepted after state round trip: %q", got)
		}
	})

	t.Run("new_message_accepted_after_round_trip", func(t *testing.T) {
		aliceGroup, bobGroup, alice, _ := makeTwoMemberGroups(t)
		m0, err := aliceGroup.SendMessage([]byte("pay 10"), alice.sigPriv)
		if err != nil {
			t.Fatalf("alice SendMessage(m0): %v", err)
		}
		if _, err := bobGroup.ReceiveMessage(m0, aliceGroup.ownLeafIndex); err != nil {
			t.Fatalf("ReceiveMessage(m0): %v", err)
		}
		restored := roundTripState(t, bobGroup)

		m1, err := aliceGroup.SendMessage([]byte("pay 20"), alice.sigPriv)
		if err != nil {
			t.Fatalf("alice SendMessage(m1): %v", err)
		}
		got, err := restored.ReceiveMessage(m1, aliceGroup.ownLeafIndex)
		if err != nil || !bytes.Equal(got, []byte("pay 20")) {
			t.Fatalf("new message after round trip = %q, %v; want %q", got, err, "pay 20")
		}
		if got, err := restored.ReceiveMessage(m0, aliceGroup.ownLeafIndex); err == nil {
			t.Fatalf("m0 accepted after the newer m1 was received: %q", got)
		}

		// A second round trip keeps the mark of m1 and the refusal of m0.
		again := roundTripState(t, restored)
		if got, err := again.ReceiveMessage(m1, aliceGroup.ownLeafIndex); err == nil {
			t.Fatalf("duplicate of m1 accepted after a second round trip: %q", got)
		}
		if got, err := again.ReceiveMessage(m0, aliceGroup.ownLeafIndex); err == nil {
			t.Fatalf("m0 accepted after a second round trip: %q", got)
		}
	})

	t.Run("legacy_state_without_mark_fields_loads", func(t *testing.T) {
		aliceGroup, bobGroup, alice, _ := makeTwoMemberGroups(t)
		m0, err := aliceGroup.SendMessage([]byte("pay 10"), alice.sigPriv)
		if err != nil {
			t.Fatalf("alice SendMessage(m0): %v", err)
		}
		if _, err := bobGroup.ReceiveMessage(m0, aliceGroup.ownLeafIndex); err != nil {
			t.Fatalf("ReceiveMessage(m0): %v", err)
		}
		data, err := bobGroup.MarshalState()
		if err != nil {
			t.Fatalf("MarshalState: %v", err)
		}
		restored, err := UnmarshalGroupState(stripGenerationMarks(t, data))
		if err != nil {
			t.Fatalf("legacy state without the mark fields refused: %v", err)
		}

		m1, err := aliceGroup.SendMessage([]byte("pay 20"), alice.sigPriv)
		if err != nil {
			t.Fatalf("alice SendMessage(m1): %v", err)
		}
		got, err := restored.ReceiveMessage(m1, aliceGroup.ownLeafIndex)
		if err != nil || !bytes.Equal(got, []byte("pay 20")) {
			t.Fatalf("new message on a legacy state = %q, %v; want %q", got, err, "pay 20")
		}
	})
}

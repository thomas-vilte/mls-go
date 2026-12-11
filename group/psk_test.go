package group

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"testing"

	"github.com/thomas-vilte/mls-go/ciphersuite"
	"github.com/thomas-vilte/mls-go/credentials"
	"github.com/thomas-vilte/mls-go/keypackages"
)

// mapPSKStore is a trivial PSKStore implementation for tests.
type mapPSKStore struct {
	m map[string][]byte
}

func newMapPSKStore() *mapPSKStore { return &mapPSKStore{m: make(map[string][]byte)} }

func (s *mapPSKStore) GetPSK(id []byte) ([]byte, error) {
	v, ok := s.m[string(id)]
	if !ok {
		return nil, fmt.Errorf("PSK not found: %x", id)
	}
	return v, nil
}

func TestPSKResolver_ExternalPSK(t *testing.T) {
	store := newMapPSKStore()
	pskID := []byte("my-external-psk")
	secret := []byte("super-secret-bytes")
	store.m[string(pskID)] = secret

	resolver := NewPSKResolver(store)
	got, err := resolver.ResolvePSK(&PskID{PskType: 1, ID: pskID})
	if err != nil {
		t.Fatalf("ResolvePSK external: %v", err)
	}
	if !bytes.Equal(got, secret) {
		t.Errorf("got %x, want %x", got, secret)
	}
}

func TestPSKResolver_ResumptionPSK(t *testing.T) {
	store := newMapPSKStore()
	groupID := []byte{0x01, 0x02, 0x03, 0x04}
	epoch := uint64(42)
	secret := []byte("resumption-secret")

	// La clave compuesta que PSKResolver genera es groupID || epoch (big-endian 8 bytes).
	compoundKey := make([]byte, len(groupID)+8)
	copy(compoundKey, groupID)
	for i := 7; i >= 0; i-- {
		compoundKey[len(groupID)+i] = byte(epoch >> (8 * (7 - i)))
	}
	store.m[string(compoundKey)] = secret

	resolver := NewPSKResolver(store)
	got, err := resolver.ResolvePSK(&PskID{PskType: 2, PskGroupID: groupID, PskEpoch: epoch})
	if err != nil {
		t.Fatalf("ResolvePSK resumption: %v", err)
	}
	if !bytes.Equal(got, secret) {
		t.Errorf("got %x, want %x", got, secret)
	}
}

func TestPSKResolver_BranchPSK(t *testing.T) {
	store := newMapPSKStore()
	id := []byte("branch-id")
	secret := []byte("branch-secret")
	store.m[string(id)] = secret

	resolver := NewPSKResolver(store)
	got, err := resolver.ResolvePSK(&PskID{PskType: 3, ID: id})
	if err != nil {
		t.Fatalf("ResolvePSK branch: %v", err)
	}
	if !bytes.Equal(got, secret) {
		t.Errorf("got %x, want %x", got, secret)
	}
}

func TestPSKResolver_UnknownType(t *testing.T) {
	resolver := NewPSKResolver(newMapPSKStore())
	if _, err := resolver.ResolvePSK(&PskID{PskType: 99}); err == nil {
		t.Error("expected error for unsupported PSK type")
	}
}

func TestPSKResolver_NilID(t *testing.T) {
	resolver := NewPSKResolver(newMapPSKStore())
	if _, err := resolver.ResolvePSK(nil); err == nil {
		t.Error("expected error for nil PskID")
	}
}

func TestPSKResolver_NotFound(t *testing.T) {
	resolver := NewPSKResolver(newMapPSKStore())
	_, err := resolver.ResolvePSK(&PskID{PskType: 1, ID: []byte("missing")})
	if err == nil {
		t.Error("expected error when PSK not in store")
	}
}

func TestLoadPsk_StoresAndRetrieves(t *testing.T) {
	cred, _, err := credentials.GenerateCredentialWithKey([]byte("alice"))
	if err != nil {
		t.Fatalf("GenerateCredentialWithKey: %v", err)
	}
	kp, priv, err := keypackages.Generate(cred, keypackages.MLS128DHKEMP256)
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	gid, _ := NewGroupIDRandom()
	g, err := NewGroup(gid, ciphersuite.MLS128DHKEMP256, kp, priv)
	if err != nil {
		t.Fatalf("NewGroup: %v", err)
	}

	id := []byte("test-psk-id")
	secret := []byte("test-psk-secret")
	g.LoadPsk(id, secret)

	got, ok := g.cachedPsks[string(id)]
	if !ok {
		t.Fatal("LoadPsk did not store PSK in CachedPsks")
	}
	if !bytes.Equal(got, secret) {
		t.Errorf("stored PSK = %x, want %x", got, secret)
	}
}

func TestGroup_PSKStore_SetAndGet(t *testing.T) {
	cred, _, err := credentials.GenerateCredentialWithKey([]byte("alice"))
	if err != nil {
		t.Fatalf("GenerateCredentialWithKey: %v", err)
	}
	kp, priv, err := keypackages.Generate(cred, keypackages.MLS128DHKEMP256)
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	gid, _ := NewGroupIDRandom()
	g, err := NewGroup(gid, ciphersuite.MLS128DHKEMP256, kp, priv)
	if err != nil {
		t.Fatalf("NewGroup: %v", err)
	}

	store := newMapPSKStore()
	store.m["key"] = []byte("val")
	g.PSKStore = store

	if g.PSKStore == nil {
		t.Fatal("PSKStore should be set")
	}
	got, err := g.PSKStore.GetPSK([]byte("key"))
	if err != nil {
		t.Fatalf("GetPSK: %v", err)
	}
	if !bytes.Equal(got, []byte("val")) {
		t.Errorf("got %x, want val", got)
	}
}

// TestResumptionPskCacheKeepsAWindowOfEpochs checks that the group keeps its own resumption secrets only for
// the last maxResumptionEpochs epochs, in memory and in the saved state, and that the epochs of the window
// still resolve (RFC 9420 §8.6). Every past epoch was kept.
func TestResumptionPskCacheKeepsAWindowOfEpochs(t *testing.T) {
	alice, _, alicePriv, _ := setupTwoMemberGroup(t)
	sig := ciphersuite.NewSignaturePrivateKey(alicePriv.SignatureKey)
	gid := alice.groupContext.GroupID.AsSlice()
	firstEpoch := alice.Epoch().AsUint64()
	firstSecret := append([]byte(nil), alice.EpochSecrets().ResumptionSecret.AsSlice()...)

	const commits = 12
	const window = 5 // maxResumptionEpochs
	for i := 0; i < commits; i++ {
		sc, err := alice.Commit(sig, sig.PublicKey(), nil)
		if err != nil {
			t.Fatalf("Commit %d: %v", i, err)
		}
		if err := alice.MergeCommit(sc); err != nil {
			t.Fatalf("MergeCommit %d: %v", i, err)
		}
	}

	psks := alice.CachedPsks()
	if len(psks) > window {
		t.Errorf("cache holds %d PSKs after %d commits, want at most %d", len(psks), commits, window)
	}
	if _, ok := psks[ResumptionPskCacheKey(gid, firstEpoch)]; ok {
		t.Errorf("resumption secret of epoch %d is still cached", firstEpoch)
	}
	current := alice.Epoch().AsUint64()
	for e := current - window + 1; e <= current; e++ {
		if _, ok := psks[ResumptionPskCacheKey(gid, e)]; !ok {
			t.Errorf("resumption secret of epoch %d (inside the window) is missing", e)
		}
	}

	st, err := alice.MarshalState()
	if err != nil {
		t.Fatalf("MarshalState: %v", err)
	}
	if bytes.Contains(st, []byte(base64.StdEncoding.EncodeToString(firstSecret))) {
		t.Errorf("saved state still holds the resumption secret of epoch %d", firstEpoch)
	}
	restored, err := UnmarshalGroupState(st)
	if err != nil {
		t.Fatalf("UnmarshalGroupState: %v", err)
	}
	if _, ok := restored.CachedPsks()[ResumptionPskCacheKey(gid, current)]; !ok {
		t.Errorf("restored group lost the resumption secret of the current epoch")
	}
}

// TestExternalPskIDDoesNotResolveToAResumptionSecret checks that an external psk_id equal to a resumption
// cache key resolves from the external PSKs only, never to the group's resumption secret (RFC 9420 §8.4).
// Both kinds shared one cache.
func TestExternalPskIDDoesNotResolveToAResumptionSecret(t *testing.T) {
	alice, _, _, _ := setupTwoMemberGroup(t)
	key := ResumptionPskCacheKey(alice.groupContext.GroupID.AsSlice(), alice.Epoch().AsUint64())
	resumption := alice.EpochSecrets().ResumptionSecret.AsSlice()
	external := &Proposal{Type: ProposalTypePreSharedKey, PreSharedKey: &PreSharedKeyProposal{
		PskID: PskID{PskType: 1, ID: []byte(key), Nonce: make([]byte, 32)},
	}}

	if _, err := alice.collectPSKsFromProposals([]*Proposal{external}); err == nil {
		t.Errorf("external PSK with no external value resolved (to the resumption secret)")
	}
	if _, err := alice.resolveProposalPSK(&external.PreSharedKey.PskID); err == nil {
		t.Errorf("resolveProposalPSK finds an external PSK that only exists as a resumption secret")
	}

	store := newMapPSKStore()
	storeVal := bytes.Repeat([]byte{0xAB}, 32)
	store.m[key] = storeVal
	alice.PSKStore = store
	psks, err := alice.collectPSKsFromProposals([]*Proposal{external})
	if err != nil {
		t.Fatalf("collectPSKsFromProposals: %v", err)
	}
	if bytes.Equal(psks[0].Psk, resumption) || !bytes.Equal(psks[0].Psk, storeVal) {
		t.Errorf("external PSK resolved to %x, want the PSKStore value %x", psks[0].Psk, storeVal)
	}

	// The resumption PSK of the same epoch still resolves to the resumption secret.
	resumptionProp := &Proposal{Type: ProposalTypePreSharedKey, PreSharedKey: &PreSharedKeyProposal{
		PskID: PskID{PskType: 2, Usage: 1, PskGroupID: alice.groupContext.GroupID.AsSlice(), PskEpoch: alice.Epoch().AsUint64(), Nonce: make([]byte, 32)},
	}}
	psks, err = alice.collectPSKsFromProposals([]*Proposal{resumptionProp})
	if err != nil {
		t.Fatalf("collectPSKsFromProposals(resumption): %v", err)
	}
	if !bytes.Equal(psks[0].Psk, resumption) {
		t.Errorf("resumption PSK resolved to %x, want the resumption secret", psks[0].Psk)
	}
}

// TestLegacyStateResumptionPsksAreMigratedAndPruned checks that restoring a state saved before stateVersion 3,
// which kept every resumption secret among the cached PSKs, moves them to the resumption cache and drops the
// ones outside the window.
func TestLegacyStateResumptionPsksAreMigratedAndPruned(t *testing.T) {
	alice, _, alicePriv, _ := setupTwoMemberGroup(t)
	sig := ciphersuite.NewSignaturePrivateKey(alicePriv.SignatureKey)
	for i := 0; i < 6; i++ {
		sc, err := alice.Commit(sig, sig.PublicKey(), nil)
		if err != nil {
			t.Fatalf("Commit %d: %v", i, err)
		}
		if err := alice.MergeCommit(sc); err != nil {
			t.Fatalf("MergeCommit %d: %v", i, err)
		}
	}
	gid := alice.groupContext.GroupID.AsSlice()
	current := alice.Epoch().AsUint64()
	st, err := alice.MarshalState()
	if err != nil {
		t.Fatalf("MarshalState: %v", err)
	}
	var data StateData
	if err := json.Unmarshal(st, &data); err != nil {
		t.Fatalf("json.Unmarshal: %v", err)
	}
	// Rewrite it as a version 2 state that still holds the secret of epoch 0.
	data.StateVersion = 2
	data.CachedPsksHex = data.ResumptionPsksHex
	data.ResumptionPsksHex = nil
	data.CachedPsksHex[hex.EncodeToString([]byte(ResumptionPskCacheKey(gid, 0)))] = bytes.Repeat([]byte{1}, 32)
	legacy, err := json.Marshal(&data)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	restored, err := UnmarshalGroupState(legacy)
	if err != nil {
		t.Fatalf("UnmarshalGroupState: %v", err)
	}
	psks := restored.CachedPsks()
	if _, ok := psks[ResumptionPskCacheKey(gid, 0)]; ok {
		t.Errorf("legacy state kept the resumption secret of epoch 0")
	}
	if _, ok := psks[ResumptionPskCacheKey(gid, current)]; !ok {
		t.Errorf("legacy state lost the resumption secret of the current epoch")
	}
}

// advanceEpochs has g commit its pending proposals and merge the Commit n times.
func advanceEpochs(t *testing.T, g *Group, sig *ciphersuite.SignaturePrivateKey, n int) {
	t.Helper()
	for i := 0; i < n; i++ {
		sc, err := g.Commit(sig, sig.PublicKey(), nil)
		if err != nil {
			t.Fatalf("Commit %d: %v", i, err)
		}
		if err := g.MergeCommit(sc); err != nil {
			t.Fatalf("MergeCommit %d: %v", i, err)
		}
	}
}

// TestResumptionPskCacheErasesEvictedSecrets checks that the resumption secret of an epoch that leaves the
// window is zeroed in place, not only dropped from the map, so no copy outlives it (RFC 9420 §8.6, §9.2).
func TestResumptionPskCacheErasesEvictedSecrets(t *testing.T) {
	alice, _, alicePriv, _ := setupTwoMemberGroup(t)
	sig := ciphersuite.NewSignaturePrivateKey(alicePriv.SignatureKey)
	key := ResumptionPskCacheKey(alice.groupContext.GroupID.AsSlice(), alice.Epoch().AsUint64())
	held, ok := alice.resumptionPsk(key)
	if !ok || bytes.Equal(held, make([]byte, len(held))) {
		t.Fatalf("resumption secret of the current epoch is missing or zero")
	}

	advanceEpochs(t, alice, sig, maxResumptionEpochs)
	if _, ok := alice.resumptionPsk(key); ok {
		t.Fatalf("resumption secret of the first epoch is still cached")
	}
	if !bytes.Equal(held, make([]byte, len(held))) {
		t.Errorf("evicted resumption secret was not zeroed: %x", held)
	}
}

// TestResumptionPskCacheKeepsTheSecretsOfOtherGroups checks that the window applies to the group's own
// epochs only: the resumption secret of another group, such as the source of a reinit or a branch, is kept.
func TestResumptionPskCacheKeepsTheSecretsOfOtherGroups(t *testing.T) {
	alice, _, alicePriv, _ := setupTwoMemberGroup(t)
	sig := ciphersuite.NewSignaturePrivateKey(alicePriv.SignatureKey)
	// A group ID of the same length, so that only the group ID tells the keys apart.
	other := bytes.Repeat([]byte{0xEE}, len(alice.groupContext.GroupID.AsSlice()))
	otherKey := ResumptionPskCacheKey(other, 0)
	alice.storeResumptionPsk(otherKey, bytes.Repeat([]byte{9}, 32))

	advanceEpochs(t, alice, sig, maxResumptionEpochs+1)
	if _, ok := alice.resumptionPsk(otherKey); !ok {
		t.Errorf("resumption secret of another group was evicted with the group's own epochs")
	}
}

// TestRejectedCommitRestoresTheResumptionPskCache checks that the snapshot taken before a commit is applied
// restores the resumption PSK cache, so a rejected commit leaves no resumption secret behind.
func TestRejectedCommitRestoresTheResumptionPskCache(t *testing.T) {
	alice, _, _, _ := setupTwoMemberGroup(t)
	snap := alice.snapshotForCommit()
	key := ResumptionPskCacheKey([]byte("not-applied"), 1)
	alice.storeResumptionPsk(key, bytes.Repeat([]byte{3}, 32))
	snap.restore(alice)
	if _, ok := alice.resumptionPsk(key); ok {
		t.Errorf("restoring the snapshot kept a resumption secret stored after it was taken")
	}
}

// TestStateWithANonHexResumptionPskKeyIsRefused checks that a saved state whose resumption PSK key is not hex
// is refused as an invalid group state.
func TestStateWithANonHexResumptionPskKeyIsRefused(t *testing.T) {
	alice, _, _, _ := setupTwoMemberGroup(t)
	st, err := alice.MarshalState()
	if err != nil {
		t.Fatalf("MarshalState: %v", err)
	}
	var data StateData
	if err := json.Unmarshal(st, &data); err != nil {
		t.Fatalf("json.Unmarshal: %v", err)
	}
	data.ResumptionPsksHex = map[string][]byte{"not hex": bytes.Repeat([]byte{1}, 32)}
	bad, err := json.Marshal(&data)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	if _, err := UnmarshalGroupState(bad); !errors.Is(err, ErrInvalidGroupState) {
		t.Fatalf("UnmarshalGroupState: err = %v, want ErrInvalidGroupState", err)
	}
}

// TestStateRestoresExternalAndResumptionPsksWithTheSameKey checks that a state round trip preserves
// both PSK values when the application's identifier matches a resumption cache key.
func TestStateRestoresExternalAndResumptionPsksWithTheSameKey(t *testing.T) {
	g, _, _, _ := setupTwoMemberGroup(t)
	key := ResumptionPskCacheKey(g.groupContext.GroupID.AsSlice(), g.Epoch().AsUint64())
	resumption := bytes.Repeat([]byte{1}, g.cipherSuite.HashLength())
	external := bytes.Repeat([]byte{2}, g.cipherSuite.HashLength())
	g.storeResumptionPsk(key, resumption)
	g.LoadPsk([]byte(key), external)

	state, err := g.MarshalState()
	if err != nil {
		t.Fatalf("MarshalState: %v", err)
	}
	restored, err := UnmarshalGroupState(state)
	if err != nil {
		t.Fatalf("UnmarshalGroupState: %v", err)
	}
	if got, ok := restored.cachedPsk(key); !ok || !bytes.Equal(got, external) {
		t.Error("restored external cache lost the application's PSK")
	}
	if got, ok := restored.resumptionPsk(key); !ok || !bytes.Equal(got, resumption) {
		t.Error("restored resumption cache lost the group's PSK")
	}
}

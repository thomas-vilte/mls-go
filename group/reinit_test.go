package group

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"testing"

	"github.com/thomas-vilte/mls-go/ciphersuite"
	"github.com/thomas-vilte/mls-go/credentials"
	mlsext "github.com/thomas-vilte/mls-go/extensions"
	"github.com/thomas-vilte/mls-go/keypackages"
	"github.com/thomas-vilte/mls-go/schedule"
	"github.com/thomas-vilte/mls-go/treesync"
)

func makeReInitProposal(groupID []byte) *ReInitProposal {
	return &ReInitProposal{
		GroupID:     groupID,
		Version:     keypackages.MLS10,
		CipherSuite: keypackages.MLS128DHKEMP256,
		Extensions:  nil,
	}
}

// makeSingleKP generates a KeyPackage + privKeys for ReInit tests.
func makeSingleKP(t *testing.T) (*keypackages.KeyPackage, *keypackages.KeyPackagePrivateKeys) {
	t.Helper()
	cred, _, err := credentials.GenerateCredentialWithKey([]byte("reinit-member"))
	if err != nil {
		t.Fatalf("GenerateCredentialWithKey: %v", err)
	}
	kp, priv, err := keypackages.Generate(cred, keypackages.MLS128DHKEMP256)
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	return kp, priv
}

func TestNewGroupFromReInit_Basic(t *testing.T) {
	groupID := []byte("reinit-group-id-1234")
	reInit := makeReInitProposal(groupID)

	resumptionSecret := ciphersuite.NewSecret(bytes.Repeat([]byte{0xAB}, 32))

	cred, _, err := credentials.GenerateCredentialWithKey([]byte("alice"))
	if err != nil {
		t.Fatalf("GenerateCredentialWithKey: %v", err)
	}
	kp, priv, err := keypackages.Generate(cred, keypackages.MLS128DHKEMP256)
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}

	oldGroupID := []byte("old-group-id")
	g, err := NewGroupFromReInit(reInit, resumptionSecret, oldGroupID, 0, kp, priv)
	if err != nil {
		t.Fatalf("NewGroupFromReInit: %v", err)
	}
	if g == nil {
		t.Fatal("NewGroupFromReInit returned nil")
	}
}

func TestNewGroupFromReInit_GroupIDPreserved(t *testing.T) {
	groupID := []byte("specific-group-id")
	kp, priv := makeSingleKP(t)
	g, err := NewGroupFromReInit(
		makeReInitProposal(groupID),
		ciphersuite.NewSecret(bytes.Repeat([]byte{0x11}, 32)),
		[]byte("old-group-id"),
		0,
		kp, priv,
	)
	if err != nil {
		t.Fatalf("NewGroupFromReInit: %v", err)
	}
	if !bytes.Equal(g.groupContext.GroupID.AsSlice(), groupID) {
		t.Errorf("GroupID = %x, want %x", g.groupContext.GroupID.AsSlice(), groupID)
	}
}

func TestNewGroupFromReInit_EpochZero(t *testing.T) {
	kp, priv := makeSingleKP(t)
	g, err := NewGroupFromReInit(
		makeReInitProposal([]byte("gid")),
		ciphersuite.NewSecret(bytes.Repeat([]byte{0x22}, 32)),
		[]byte("old-group-id"),
		0,
		kp, priv,
	)
	if err != nil {
		t.Fatalf("NewGroupFromReInit: %v", err)
	}
	if g.groupContext.Epoch.AsUint64() != 0 {
		t.Errorf("Epoch = %d, want 0", g.groupContext.Epoch.AsUint64())
	}
}

func TestNewGroupFromReInit_OperationalState(t *testing.T) {
	kp, priv := makeSingleKP(t)
	g, err := NewGroupFromReInit(
		makeReInitProposal([]byte("gid")),
		ciphersuite.NewSecret(bytes.Repeat([]byte{0x33}, 32)),
		[]byte("old-group-id"),
		0,
		kp, priv,
	)
	if err != nil {
		t.Fatalf("NewGroupFromReInit: %v", err)
	}
	if g.state != StateOperational {
		t.Errorf("state = %v, want StateOperational", g.state)
	}
}

func TestNewGroupFromReInit_SecretsNonNil(t *testing.T) {
	kp, priv := makeSingleKP(t)
	g, err := NewGroupFromReInit(
		makeReInitProposal([]byte("gid")),
		ciphersuite.NewSecret(bytes.Repeat([]byte{0x44}, 32)),
		[]byte("old-group-id"),
		0,
		kp, priv,
	)
	if err != nil {
		t.Fatalf("NewGroupFromReInit: %v", err)
	}
	if g.epochSecrets == nil {
		t.Fatal("EpochSecrets is nil")
	}
	if g.epochSecrets.EncryptionSecret == nil {
		t.Error("EncryptionSecret is nil")
	}
	if g.epochSecrets.ExporterSecret == nil {
		t.Error("ExporterSecret is nil")
	}
	if g.secretTree == nil {
		t.Error("SecretTree is nil")
	}
}

func TestNewGroupFromReInit_DifferentSecretsProduceDifferentEpochs(t *testing.T) {
	reInit := makeReInitProposal([]byte("gid"))
	kp, priv := makeSingleKP(t)

	g1, err := NewGroupFromReInit(reInit, ciphersuite.NewSecret(bytes.Repeat([]byte{0x01}, 32)), []byte("old-group-id"), 0, kp, priv)
	if err != nil {
		t.Fatalf("g1: %v", err)
	}

	kp2, priv2 := makeSingleKP(t)
	g2, err := NewGroupFromReInit(reInit, ciphersuite.NewSecret(bytes.Repeat([]byte{0x02}, 32)), []byte("old-group-id"), 0, kp2, priv2)
	if err != nil {
		t.Fatalf("g2: %v", err)
	}

	if bytes.Equal(
		g1.epochSecrets.EncryptionSecret.AsSlice(),
		g2.epochSecrets.EncryptionSecret.AsSlice(),
	) {
		t.Error("different resumption secrets should produce different encryption secrets")
	}
}

func TestNewGroupFromReInit_NilReInit(t *testing.T) {
	kp, priv := makeSingleKP(t)
	_, err := NewGroupFromReInit(nil, ciphersuite.NewSecret([]byte{0x01}), []byte("old-group-id"), 0, kp, priv)
	if err == nil {
		t.Error("expected error for nil ReInitProposal")
	}
}

func TestNewGroupFromReInit_NilResumptionSecret(t *testing.T) {
	kp, priv := makeSingleKP(t)
	_, err := NewGroupFromReInit(makeReInitProposal([]byte("gid")), nil, []byte("old-group-id"), 0, kp, priv)
	if err == nil {
		t.Error("expected error for nil resumption secret")
	}
}

func TestNewGroupFromReInit_NilKeyPackage(t *testing.T) {
	secret := ciphersuite.NewSecret(bytes.Repeat([]byte{0x01}, 32))
	_, err := NewGroupFromReInit(makeReInitProposal([]byte("gid")), secret, []byte("old-group-id"), 0, nil, nil)
	if err == nil {
		t.Error("expected error for nil KeyPackage")
	}
}

func decryptSecretsFor(t *testing.T, w *Welcome, kp *keypackages.KeyPackage, priv *keypackages.KeyPackagePrivateKeys) *Secrets {
	t.Helper()
	ref, err := keyPackageRef(kp, w.CipherSuite)
	if err != nil {
		t.Fatal(err)
	}
	for i := range w.Secrets {
		if !bytes.Equal(w.Secrets[i].NewMember, ref) {
			continue
		}
		pt, err := ciphersuite.DecryptWithLabel(priv.InitKey.Bytes(), "Welcome", w.EncryptedGroupInfo, &w.Secrets[i].EncryptedGroupSecrets, w.CipherSuite)
		if err != nil {
			t.Fatal(err)
		}
		s, err := UnmarshalGroupSecrets(pt)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	t.Fatal("no secrets for kp")
	return nil
}

// TestReInitWelcomeCarriesResumptionPSK follows the creator flow used by the interop
// ReInitWelcome handler: old group commits ReInit -> resumption_secret of the
// post-commit epoch -> NewGroupFromReInit -> Add + Commit -> Welcome.
func TestReInitWelcomeCarriesResumptionPSK(t *testing.T) {
	alice := newTestUser(t, "alice")
	bob := newTestUser(t, "bob")
	oldGIDv, err := NewGroupIDRandom()
	if err != nil {
		t.Fatal(err)
	}
	old, err := NewGroup(oldGIDv, ciphersuite.MLS128DHKEMP256, alice.kp, alice.priv)
	if err != nil {
		t.Fatal(err)
	}
	newGID := []byte("reinit-new-group")
	reinitProp := NewReInitProposal(newGID, keypackages.MLS10, keypackages.MLS128DHKEMP256, nil)
	old.Proposals().AddProposal(reinitProp, old.OwnLeafIndex())
	sc, err := old.Commit(alice.sigPriv, alice.sigPub, nil)
	if err != nil {
		t.Fatalf("old ReInit commit: %v", err)
	}
	if err := old.MergeCommit(sc); err != nil {
		t.Fatalf("old merge: %v", err)
	}
	oldGID := old.ID().AsSlice()
	oldEpoch := old.Epoch().AsUint64() // epoch after the Commit covering the ReInit
	resumption := old.EpochSecrets().ResumptionSecret.Clone()
	t.Logf("old group epoch after ReInit commit = %d", oldEpoch)

	// Creator: new group from ReInit.
	aNew := newTestUser(t, "alice-new")
	ng, err := NewGroupFromReInit(reinitProp.ReInit, resumption, oldGID, oldEpoch, aNew.kp, aNew.priv)
	if err != nil {
		t.Fatalf("NewGroupFromReInit: %v", err)
	}
	t.Logf("creator group epoch after NewGroupFromReInit = %d", ng.Epoch().AsUint64())
	if _, err := ng.AddMember(bob.kp); err != nil {
		t.Fatal(err)
	}
	staged, err := ng.Commit(aNew.sigPriv, aNew.sigPub, nil)
	if err != nil {
		t.Fatalf("first commit: %v", err)
	}
	t.Logf("first commit staged.PskIDs() = %d entries, RawPskSecret all-zero = %v",
		len(staged.PskIDs()), staged.RawPskSecret() == nil || bytes.Equal(staged.RawPskSecret().AsSlice(), make([]byte, 32)))
	js := staged.JoinerSecret()
	if err := ng.MergeCommit(staged); err != nil {
		t.Fatal(err)
	}
	w, err := ng.CreateWelcomeWithOpts([]*keypackages.KeyPackage{bob.kp}, aNew.sigPriv,
		WithJoinerSecret(js), WithPSKIDs(staged.PskIDs()), WithPSKSecret(staged.RawPskSecret()), WithStagedCommit(staged))
	if err != nil {
		t.Fatal(err)
	}

	// (b) epoch 1 and (a) GroupContext vs ReInit.
	gi := w.GroupInfo.GroupContext
	t.Logf("Welcome GroupInfo: epoch=%d version=%d cs=0x%04x gid=%q exts=%d",
		gi.Epoch.AsUint64(), gi.Version, uint16(gi.CipherSuite), gi.GroupID.AsSlice(), len(gi.Extensions))
	if gi.Epoch.AsUint64() != 1 {
		t.Errorf("Welcome epoch = %d, want 1", gi.Epoch.AsUint64())
	}

	// (c) Welcome MUST carry PreSharedKeyID resumption/reinit/oldGID/oldEpoch.
	sec := decryptSecretsFor(t, w, bob.kp, bob.priv)
	t.Logf("GroupSecrets.psks = %d entries", len(sec.Psks))
	found := false
	for _, p := range sec.Psks {
		t.Logf("  psk type=%d usage=%d gid=%x epoch=%d nonceLen=%d", p.PskType, p.Usage, p.PskGroupID, p.PskEpoch, len(p.Nonce))
		if p.PskType == 2 && p.Usage == uint8(schedule.ResumptionUsageReinit) && bytes.Equal(p.PskGroupID, oldGID) && p.PskEpoch == oldEpoch && len(p.Nonce) == 32 {
			found = true
		}
	}
	if !found {
		t.Errorf("Welcome GroupSecrets.psks has no PreSharedKeyID{resumption, reinit, group_id=old, epoch=%d}", oldEpoch)
	}

	// A joiner without the old resumption PSK cannot join.
	bg, err := JoinFromWelcome(w, bob.kp, bob.priv, nil)
	if err != nil {
		t.Logf("JoinFromWelcome without PSKs failed (expected for a compliant Welcome): %v", err)
	} else {
		t.Errorf("joiner without the old group's resumption_secret joined epoch %d; epoch_authenticator equal = %v",
			bg.Epoch().AsUint64(), bytes.Equal(bg.EpochAuthenticator(), ng.EpochAuthenticator()))
	}
}

// TestInitialReInitCommitCarriesExactlyOneReInitPSK checks that the first Commit
// requires the queued resumption PSK and rejects a second one.
func TestInitialReInitCommitCarriesExactlyOneReInitPSK(t *testing.T) {
	alice := newTestUser(t, "alice")
	bob := newTestUser(t, "bob")
	oldGIDv, err := NewGroupIDRandom()
	if err != nil {
		t.Fatal(err)
	}
	old, err := NewGroup(oldGIDv, ciphersuite.MLS128DHKEMP256, alice.kp, alice.priv)
	if err != nil {
		t.Fatal(err)
	}
	reinitProp := NewReInitProposal([]byte("reinit-new-2"), keypackages.MLS10, keypackages.MLS128DHKEMP256, nil)
	old.Proposals().AddProposal(reinitProp, old.OwnLeafIndex())
	sc, err := old.Commit(alice.sigPriv, alice.sigPub, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := old.MergeCommit(sc); err != nil {
		t.Fatal(err)
	}
	oldGID := old.ID().AsSlice()
	oldEpoch := old.Epoch().AsUint64()
	resumption := old.EpochSecrets().ResumptionSecret.Clone()

	aNew := newTestUser(t, "alice-new")
	ng, err := NewGroupFromReInit(reinitProp.ReInit, resumption, oldGID, oldEpoch, aNew.kp, aNew.priv)
	if err != nil {
		t.Fatal(err)
	}
	// NewGroupFromReInit queues the reinit PSK; a second reinit PSK makes the list invalid.
	nonce := make([]byte, 32)
	if _, err := rand.Read(nonce); err != nil {
		t.Fatal(err)
	}
	extra := NewBranchPSKProposal(oldGID, oldEpoch, nonce)
	extra.PreSharedKey.PskID.Usage = uint8(schedule.ResumptionUsageReinit)
	ng.Proposals().AddProposal(extra, ng.OwnLeafIndex())
	if _, err := ng.AddMember(bob.kp); err != nil {
		t.Fatal(err)
	}
	if _, err := ng.Commit(aNew.sigPriv, aNew.sigPub, nil); err == nil {
		t.Fatal("initial Commit with two reinit PSKs accepted")
	}

	// Without the extra one, the initial Commit carries exactly the queued reinit PSK.
	ng2, err := NewGroupFromReInit(reinitProp.ReInit, resumption, oldGID, oldEpoch, aNew.kp, aNew.priv)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ng2.AddMember(bob.kp); err != nil {
		t.Fatal(err)
	}
	sc2, err := ng2.Commit(aNew.sigPriv, aNew.sigPub, nil)
	if err != nil {
		t.Fatalf("initial Commit of the reinit group: %v", err)
	}
	ids := sc2.PskIDs()
	if len(ids) != 1 || ids[0].Usage != uint8(schedule.ResumptionUsageReinit) ||
		!bytes.Equal(ids[0].PskGroupID, oldGID) || ids[0].PskEpoch != oldEpoch {
		t.Fatalf("initial Commit PSK IDs = %+v, want one reinit PSK for group %x epoch %d", ids, oldGID, oldEpoch)
	}
}

// TestOldGroupCommitRejectsReInitPSK checks that this PSK is reserved for the successor group.
func TestOldGroupCommitRejectsReInitPSK(t *testing.T) {
	alice := newTestUser(t, "alice")
	gidv, err := NewGroupIDRandom()
	if err != nil {
		t.Fatal(err)
	}
	g, err := NewGroup(gidv, ciphersuite.MLS128DHKEMP256, alice.kp, alice.priv)
	if err != nil {
		t.Fatal(err)
	}
	gid := g.ID().AsSlice()
	g.LoadPsk([]byte(ResumptionPskCacheKey(gid, 0)), g.EpochSecrets().ResumptionSecret.Clone().AsSlice())
	nonce := make([]byte, 32)
	if _, err := rand.Read(nonce); err != nil {
		t.Fatal(err)
	}
	psk := NewBranchPSKProposal(gid, 0, nonce)
	psk.PreSharedKey.PskID.Usage = uint8(schedule.ResumptionUsageReinit)
	g.Proposals().AddProposal(psk, g.OwnLeafIndex())
	g.Proposals().AddProposal(NewReInitProposal([]byte("x"), keypackages.MLS10, keypackages.MLS128DHKEMP256, nil), g.OwnLeafIndex())
	sc, err := g.Commit(alice.sigPriv, alice.sigPub, nil)
	if err == nil {
		t.Errorf("PreSharedKey proposal resumption/reinit accepted in old-group Commit with ReInit; pskIDs=%d", len(sc.PskIDs()))
	} else {
		t.Logf("rejected: %v", err)
	}
}

// TestNewGroupFromReInitRejectsDifferentExtensions checks that options cannot change the ReInit extensions.
func TestNewGroupFromReInitRejectsDifferentExtensions(t *testing.T) {
	ri := makeReInitProposal([]byte("gid-ext-override"))
	kp, priv := makeSingleKP(t)
	res, _ := ciphersuite.NewSecretRandomCS(ri.CipherSuite)
	other := []Extension{{Type: mlsext.ExtensionTypeRequiredCapabilities, Data: []byte{0, 0, 0}}}
	g, err := NewGroupFromReInit(ri, res, []byte("old"), 1, kp, priv, WithExtensions(other))
	if err != nil {
		t.Logf("rejected: %v", err)
		return
	}
	t.Errorf("GroupContext.extensions=%d entries, ReInit.extensions=%d entries; no error",
		len(g.GroupContext().Extensions), len(ri.Extensions))
}

// TestNewGroupFromReInitRejectsDifferentKeyPackageSuite checks that the creator uses the successor suite.
func TestNewGroupFromReInitRejectsDifferentKeyPackageSuite(t *testing.T) {
	ri := makeReInitProposal([]byte("gid-cs"))
	ri.CipherSuite = keypackages.MLS128DHKEMX25519
	kp, priv := makeSingleKP(t) // P-256 KeyPackage
	res, _ := ciphersuite.NewSecretRandomCS(ri.CipherSuite)
	g, err := NewGroupFromReInit(ri, res, []byte("old"), 1, kp, priv)
	if err != nil {
		t.Logf("rejected: %v", err)
		return
	}
	t.Errorf("NewGroupFromReInit accepted KP cs=0x%04x for ReInit cs=0x%04x (group cs=0x%04x)",
		uint16(kp.CipherSuite), uint16(ri.CipherSuite), uint16(g.CipherSuite()))
}

// TestInitialReInitCommitRequiresResumptionPSK checks that the first Commit of a successor group
// fails when the queued reinit PSK proposal is missing.
func TestInitialReInitCommitRequiresResumptionPSK(t *testing.T) {
	kp, priv := makeSingleKP(t)
	bobKP, _ := makeSingleKP(t)
	g, err := NewGroupFromReInit(makeReInitProposal([]byte("reinit-psk-required")),
		ciphersuite.NewSecret(bytes.Repeat([]byte{0x31}, 32)), []byte("old-group-id"), 1, kp, priv)
	if err != nil {
		t.Fatalf("NewGroupFromReInit: %v", err)
	}
	g.ClearProposals()
	if _, err := g.AddMember(bobKP); err != nil {
		t.Fatalf("AddMember: %v", err)
	}
	sig := ciphersuite.NewSignaturePrivateKey(priv.SignatureKey)
	if _, err := g.Commit(sig, sig.PublicKey(), nil); !errors.Is(err, ErrInvalidProposal) {
		t.Fatalf("first Commit without a reinit PSK: got %v, want ErrInvalidProposal", err)
	}
}

// TestNewGroupFromReInit_Epoch0UsesFreshEntropy checks that epoch 0 starts with
// fresh secrets and the resumption PSK is reserved for the first Commit.
func TestNewGroupFromReInit_Epoch0UsesFreshEntropy(t *testing.T) {
	reInit := makeReInitProposal([]byte("gid-epoch0-entropy"))
	kp, priv := makeSingleKP(t)
	resumption := ciphersuite.NewSecret(bytes.Repeat([]byte{0x5A}, 32))

	g, err := NewGroupFromReInit(reInit, resumption, []byte("old-group-id"), 3, kp, priv)
	if err != nil {
		t.Fatalf("NewGroupFromReInit: %v", err)
	}

	if g.keySchedule.GetRawPskSecret() != nil {
		t.Fatal("reinit PSK must be carried by the first Commit")
	}

	cs := reInit.CipherSuite
	gcBytes := g.groupContext.Marshal()
	zeroSeed := schedule.NewKeySchedule(cs, ciphersuite.ZeroSecretCS(cs))
	zeroSeed.SetCommitSecret(ciphersuite.ZeroSecretCS(cs))
	if _, err := zeroSeed.ComputeJoinerSecret(gcBytes); err != nil {
		t.Fatalf("ComputeJoinerSecret: %v", err)
	}
	if _, err := zeroSeed.ComputePskSecret(nil); err != nil {
		t.Fatalf("ComputePskSecret: %v", err)
	}
	if _, err := zeroSeed.ComputeEpochSecret(gcBytes); err != nil {
		t.Fatalf("ComputeEpochSecret: %v", err)
	}
	rebuilt, err := zeroSeed.DeriveEpochSecrets()
	if err != nil {
		t.Fatalf("DeriveEpochSecrets: %v", err)
	}

	if bytes.Equal(rebuilt.EncryptionSecret.AsSlice(), g.epochSecrets.EncryptionSecret.AsSlice()) {
		t.Fatal("epoch 0 equals the zero-seeded derivation; RFC 9420 §11 requires a fresh random epoch_secret")
	}
}

// TestNewGroupFromReInit_SamePSKDistinctEpochSecrets checks that two successor groups created from the same
// reinit PSK start with distinct epoch secrets.
func TestNewGroupFromReInit_SamePSKDistinctEpochSecrets(t *testing.T) {
	reInit := makeReInitProposal([]byte("gid-same-psk"))
	psk := ciphersuite.NewSecret(bytes.Repeat([]byte{0x77}, 32))
	kp1, priv1 := makeSingleKP(t)
	kp2, priv2 := makeSingleKP(t)

	g1, err := NewGroupFromReInit(reInit, psk, []byte("old-group-id"), 1, kp1, priv1)
	if err != nil {
		t.Fatalf("g1: %v", err)
	}
	g2, err := NewGroupFromReInit(reInit, psk, []byte("old-group-id"), 1, kp2, priv2)
	if err != nil {
		t.Fatalf("g2: %v", err)
	}

	if bytes.Equal(g1.epochSecrets.EncryptionSecret.AsSlice(), g2.epochSecrets.EncryptionSecret.AsSlice()) {
		t.Error("two reinit groups created from the same PSK produced identical encryption secrets")
	}
}

// newReInitPair returns the group that alice creates with NewGroupFromReInit and the one bob joins from her
// Welcome, both at epoch 1.
func newReInitPair(t *testing.T) (alice, bob *Group, bobPriv *keypackages.KeyPackagePrivateKeys) {
	t.Helper()
	reInit := makeReInitProposal([]byte("gid-reinit-join"))
	resumption, err := ciphersuite.NewSecretRandomCS(reInit.CipherSuite)
	if err != nil {
		t.Fatalf("NewSecretRandomCS: %v", err)
	}
	aliceKP, alicePriv := makeSingleKP(t)
	bobKP, bobPriv := makeSingleKP(t)

	alice, err = NewGroupFromReInit(reInit, resumption, []byte("old-group-id"), 1, aliceKP, alicePriv)
	if err != nil {
		t.Fatalf("NewGroupFromReInit: %v", err)
	}
	aliceSig := ciphersuite.NewSignaturePrivateKey(alicePriv.SignatureKey)

	if _, err := alice.AddMember(bobKP); err != nil {
		t.Fatalf("AddMember: %v", err)
	}
	staged, err := alice.Commit(aliceSig, aliceSig.PublicKey(), nil)
	if err != nil {
		t.Fatalf("Commit: %v", err)
	}
	joinerSecret := staged.JoinerSecret()
	if err := alice.MergeCommit(staged); err != nil {
		t.Fatalf("MergeCommit: %v", err)
	}

	welcome, err := alice.CreateWelcomeWithOpts(
		[]*keypackages.KeyPackage{bobKP},
		aliceSig,
		WithJoinerSecret(joinerSecret),
		WithPSKIDs(staged.PskIDs()),
		WithPSKSecret(staged.RawPskSecret()),
		WithStagedCommit(staged),
	)
	if err != nil {
		t.Fatalf("CreateWelcomeWithOpts: %v", err)
	}

	psks := map[string][]byte{ResumptionPskCacheKey([]byte("old-group-id"), 1): resumption.AsSlice()}
	rc := &ResumptionContext{Epoch: 1, ReInit: reInit, Members: []*credentials.Credential{aliceKP.LeafNode.Credential}}
	bob, err = JoinFromWelcomeWithOptions(context.Background(), welcome, bobKP, bobPriv, psks,
		WithResumptionContext(func(_ []byte, _ uint64, _ schedule.ResumptionPSKUsage) (*ResumptionContext, error) {
			return rc, nil
		}))
	if err != nil {
		t.Fatalf("JoinFromWelcomeWithOptions: %v", err)
	}
	return alice, bob, bobPriv
}

// TestNewGroupFromReInit_JoinFromWelcome checks that the successor group still admits a joiner through the
// same Commit + Welcome path that the interop ReInitWelcome handler uses.
func TestNewGroupFromReInit_JoinFromWelcome(t *testing.T) {
	alice, bob, _ := newReInitPair(t)
	if bob.epoch.AsUint64() != 1 {
		t.Fatalf("joiner epoch = %d, want 1", bob.epoch.AsUint64())
	}
	if !bytes.Equal(bob.EpochAuthenticator(), alice.EpochAuthenticator()) {
		t.Fatal("joiner and creator derived different epoch authenticators")
	}
}

// TestReInitCreatorProcessesLaterCommit checks that the member that creates the group with NewGroupFromReInit
// can process a commit from another member: the path secret is encrypted to the key of its KeyPackage leaf, so
// the group has to keep that private key.
func TestReInitCreatorProcessesLaterCommit(t *testing.T) {
	alice, bob, bobPriv := newReInitPair(t)
	// The key has to survive saving and loading the group.
	data, err := alice.MarshalState()
	if err != nil {
		t.Fatalf("MarshalState: %v", err)
	}
	if alice, err = UnmarshalGroupState(data); err != nil {
		t.Fatalf("UnmarshalGroupState: %v", err)
	}
	bobSig := ciphersuite.NewSignaturePrivateKey(bobPriv.SignatureKey)
	staged, err := bob.Commit(bobSig, bobSig.PublicKey(), nil)
	if err != nil {
		t.Fatalf("bob.Commit: %v", err)
	}
	if staged.commit.Path == nil {
		t.Fatal("setup: bob's commit has no path")
	}
	if err := alice.ProcessReceivedCommit(staged.AuthenticatedContent(), treesync.LeafIndex(bob.ownLeafIndex), alice.MyLeafEncryptionKey()); err != nil {
		t.Fatalf("alice processing bob's commit: %v", err)
	}
	if err := bob.MergeCommit(staged); err != nil {
		t.Fatalf("bob.MergeCommit: %v", err)
	}
	if !bytes.Equal(alice.EpochAuthenticator(), bob.EpochAuthenticator()) {
		t.Fatal("alice and bob derived different epoch authenticators")
	}
}

// TestNewGroupFromReInitRejectsOtherPrivateKeys checks that private keys of another KeyPackage are refused: the
// group could not decrypt with them and its saved state would not load.
func TestNewGroupFromReInitRejectsOtherPrivateKeys(t *testing.T) {
	kp, _ := makeSingleKP(t)
	_, otherPriv := makeSingleKP(t)
	secret := ciphersuite.NewSecret(bytes.Repeat([]byte{0x11}, 32))
	if _, err := NewGroupFromReInit(makeReInitProposal([]byte("gid")), secret, []byte("old-group-id"), 0, kp, otherPriv); err == nil {
		t.Fatal("NewGroupFromReInit accepted the private keys of another key package")
	}
}

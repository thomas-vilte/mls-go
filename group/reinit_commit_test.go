package group

import (
	"bytes"
	"crypto/rand"
	"errors"
	"testing"

	"github.com/thomas-vilte/mls-go/ciphersuite"
	mlsext "github.com/thomas-vilte/mls-go/extensions"
	"github.com/thomas-vilte/mls-go/keypackages"
	"github.com/thomas-vilte/mls-go/schedule"
)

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

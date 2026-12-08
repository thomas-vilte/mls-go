package group

import (
	"errors"
	"testing"

	"github.com/thomas-vilte/mls-go/ciphersuite"
	"github.com/thomas-vilte/mls-go/credentials"
	"github.com/thomas-vilte/mls-go/keypackages"
)

// newKeyPackageForSuite returns a KeyPackage of a new client for cs, its private keys and its
// signature key.
func newKeyPackageForSuite(t *testing.T, name string, cs ciphersuite.CipherSuite) (*keypackages.KeyPackage, *keypackages.KeyPackagePrivateKeys, *ciphersuite.SignaturePrivateKey) {
	t.Helper()
	cwk, sig, err := credentials.GenerateCredentialWithKeyForCS([]byte(name), cs)
	if err != nil {
		t.Fatalf("GenerateCredentialWithKeyForCS: %v", err)
	}
	kp, priv, err := keypackages.Generate(cwk, cs)
	if err != nil {
		t.Fatalf("keypackages.Generate: %v", err)
	}
	return kp, priv, sig
}

// resignKeyPackage signs the LeafNode and the KeyPackage again after one of their fields was edited.
func resignKeyPackage(t *testing.T, kp *keypackages.KeyPackage, sig *ciphersuite.SignaturePrivateKey) {
	t.Helper()
	leaf := keyPackageLeafToTreeSync(kp.LeafNode)
	leafSig, err := ciphersuite.SignWithLabel(sig, "LeafNodeTBS", leaf.MarshalTBSWithContext(nil, 0))
	if err != nil {
		t.Fatalf("signing the LeafNode: %v", err)
	}
	kp.LeafNode.Signature = leafSig.AsSlice()
	kp.Raw = nil
	kpSig, err := ciphersuite.SignWithLabel(sig, "KeyPackageTBS", kp.MarshalTBS())
	if err != nil {
		t.Fatalf("signing the KeyPackage: %v", err)
	}
	kp.Signature = kpSig.AsSlice()
}

// newGroupForSuite creates a group of a new client for cs and returns it with the creator's
// signature key.
func newGroupForSuite(t *testing.T, cs ciphersuite.CipherSuite) (*Group, *ciphersuite.SignaturePrivateKey) {
	t.Helper()
	kp, priv, sig := newKeyPackageForSuite(t, "alice", cs)
	gid, err := NewGroupIDRandom()
	if err != nil {
		t.Fatalf("NewGroupIDRandom: %v", err)
	}
	g, err := NewGroup(gid, cs, kp, priv)
	if err != nil {
		t.Fatalf("NewGroup: %v", err)
	}
	return g, sig
}

// TestAddRefusesAKeyPackageOfAnotherCipherSuite checks that a KeyPackage whose cipher_suite is not
// the one of the group cannot be added, even when its capabilities list the group suite (RFC 9420
// §10.1). It was added, and the Welcome for it could not be opened.
func TestAddRefusesAKeyPackageOfAnotherCipherSuite(t *testing.T) {
	cs := ciphersuite.MLS128DHKEMX25519
	other := ciphersuite.MLS128DHKEMX25519ChaCha20
	g, _ := newGroupForSuite(t, cs)

	bobKP, _, bobSig := newKeyPackageForSuite(t, "bob", other)
	bobKP.LeafNode.Capabilities.CipherSuites = []ciphersuite.CipherSuite{other, cs}
	resignKeyPackage(t, bobKP, bobSig)
	if err := bobKP.Verify(other); err != nil {
		t.Fatalf("the re-signed KeyPackage does not verify: %v", err)
	}

	if err := ValidateAddKeyPackage(bobKP, cs); !errors.Is(err, ErrInvalidProposal) {
		t.Errorf("ValidateAddKeyPackage: got %v, want ErrInvalidProposal", err)
	}
	if _, err := g.AddMember(bobKP); !errors.Is(err, ErrInvalidProposal) {
		t.Errorf("AddMember: got %v, want ErrInvalidProposal", err)
	}
	list := []FilteredProposal{{Proposal: NewAddProposal(bobKP), Sender: 0}}
	if _, err := newGroupProposalFilter(g).FilterAndValidateProposals(list, nil); !errors.Is(err, ErrInvalidProposal) {
		t.Errorf("received Add proposal: got %v, want ErrInvalidProposal", err)
	}

	carolKP, _, _ := newKeyPackageForSuite(t, "carol", cs)
	if _, err := g.AddMember(carolKP); err != nil {
		t.Errorf("control: AddMember with a KeyPackage of the group suite: %v", err)
	}
}

// TestJoinFromWelcomeRefusesAGroupVersionOtherThanMLS10 checks that a joiner refuses a GroupInfo
// whose GroupContext version is not mls10, the only version this library implements (RFC 9420 §8.1,
// §11.1). The group was joined.
func TestJoinFromWelcomeRefusesAGroupVersionOtherThanMLS10(t *testing.T) {
	alice, bob := newTestUser(t, "alice"), newTestUser(t, "bob")
	gid, err := NewGroupIDRandom()
	if err != nil {
		t.Fatalf("NewGroupIDRandom: %v", err)
	}
	g, err := NewGroup(gid, ciphersuite.MLS128DHKEMP256, alice.kp, alice.priv)
	if err != nil {
		t.Fatalf("NewGroup: %v", err)
	}
	g.groupContext.Version = 0x0002
	if _, err := g.AddMember(bob.kp); err != nil {
		t.Fatalf("AddMember: %v", err)
	}
	sc, err := g.Commit(alice.sigPriv, alice.sigPub, nil)
	if err != nil {
		t.Fatalf("Commit: %v", err)
	}
	if err := g.MergeCommit(sc); err != nil {
		t.Fatalf("MergeCommit: %v", err)
	}
	w, err := g.CreateWelcomeWithOpts([]*keypackages.KeyPackage{bob.kp}, alice.sigPriv,
		WithJoinerSecret(sc.JoinerSecret()), WithStagedCommit(sc))
	if err != nil {
		t.Fatalf("CreateWelcome: %v", err)
	}
	if _, err := JoinFromWelcome(w, bob.kp, bob.priv, nil); !errors.Is(err, ErrUnsupportedProtocolVersion) {
		t.Errorf("JoinFromWelcome with GroupContext version 2: got %v, want ErrUnsupportedProtocolVersion", err)
	}
}

// TestExternalCommitUsesTheVersionAndCipherSuiteOfTheGroupInfo checks that ExternalCommit refuses a
// GroupInfo whose version is not mls10 and a cipher suite argument that differs from the GroupInfo
// one (RFC 9420 §11.1, §12.4.3.2). The argument was used, and produced a Commit that no member could
// process.
func TestExternalCommitUsesTheVersionAndCipherSuiteOfTheGroupInfo(t *testing.T) {
	cs := ciphersuite.MLS128DHKEMX25519
	g, aliceSig := newGroupForSuite(t, cs)
	gi, err := g.GetGroupInfo(aliceSig)
	if err != nil {
		t.Fatalf("GetGroupInfo: %v", err)
	}
	charlieKP, _, charlieSig := newKeyPackageForSuite(t, "charlie", cs)
	join := func(gi *Info, cs ciphersuite.CipherSuite) error {
		_, _, err := ExternalCommit(gi, cs, charlieSig, charlieSig.PublicKey(), nil, charlieKP.LeafNode.Credential)
		return err
	}

	other := ciphersuite.MLS128DHKEMX25519ChaCha20
	if err := join(gi, other); err == nil {
		t.Errorf("ExternalCommit with cipher suite %d for a group of suite %d: got nil, want an error", other, cs)
	}
	if err := join(gi, cs); err != nil {
		t.Errorf("control: ExternalCommit with the group cipher suite: %v", err)
	}

	g.groupContext.Version = 0x0002
	gi2, err := g.GetGroupInfo(aliceSig)
	if err != nil {
		t.Fatalf("GetGroupInfo with version 2: %v", err)
	}
	if err := join(gi2, cs); !errors.Is(err, ErrUnsupportedProtocolVersion) {
		t.Errorf("ExternalCommit with GroupContext version 2: got %v, want ErrUnsupportedProtocolVersion", err)
	}
}

// TestReInitToAnUnsupportedVersionIsInvalid checks that a ReInit proposal naming a protocol version
// other than mls10 is invalid, since this library cannot create that group (RFC 9420 §12.1.5).
func TestReInitToAnUnsupportedVersionIsInvalid(t *testing.T) {
	g, _ := createTestGroup(t)
	pf := newGroupProposalFilter(g)
	reinit := func(v keypackages.ProtocolVersion) []FilteredProposal {
		p := NewReInitProposal([]byte("new-group"), v, keypackages.MLS128DHKEMP256, nil)
		return []FilteredProposal{{Proposal: p, Sender: 0}}
	}
	if _, err := pf.FilterAndValidateProposals(reinit(keypackages.MLS10), nil); err != nil {
		t.Fatalf("control: ReInit to mls10: %v", err)
	}
	_, err := pf.FilterAndValidateProposals(reinit(0x0002), nil)
	if !errors.Is(err, ErrUnsupportedProtocolVersion) || !errors.Is(err, ErrInvalidProposal) {
		t.Errorf("ReInit to version 2: got %v, want ErrUnsupportedProtocolVersion and ErrInvalidProposal", err)
	}
}

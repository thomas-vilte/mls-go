package group

import (
	"crypto/ecdh"
	"crypto/rand"
	"errors"
	"slices"
	"testing"

	"github.com/thomas-vilte/mls-go/ciphersuite"
	"github.com/thomas-vilte/mls-go/extensions"
	"github.com/thomas-vilte/mls-go/internal/tls"
	"github.com/thomas-vilte/mls-go/keypackages"
	"github.com/thomas-vilte/mls-go/treesync"
)

// requiredTestExtension is an extension type outside the default capabilities.
const requiredTestExtension = 0xF001

// newTestUserWithExtension returns a user whose KeyPackage capabilities also list ext, signed again
// so the KeyPackage stays valid.
func newTestUserWithExtension(t *testing.T, name string, ext uint16) *testUser {
	t.Helper()
	u := newTestUser(t, name)
	ln := u.kp.LeafNode
	ln.Capabilities.Extensions = append(ln.Capabilities.Extensions, ext)
	w := tls.NewWriter()
	w.WriteVLBytes(ln.Signature)
	enc := ln.Marshal()
	sig, err := ciphersuite.SignWithLabel(u.sigPriv, "LeafNodeTBS", enc[:len(enc)-len(w.Bytes())])
	if err != nil {
		t.Fatalf("signing the LeafNode: %v", err)
	}
	ln.Signature = sig.AsSlice()
	sig, err = ciphersuite.SignWithLabel(u.sigPriv, "KeyPackageTBS", u.kp.MarshalTBS())
	if err != nil {
		t.Fatalf("signing the KeyPackage: %v", err)
	}
	u.kp.Signature = sig.AsSlice()
	if err := u.kp.Verify(keypackages.MLS128DHKEMP256); err != nil {
		t.Fatalf("the re-signed KeyPackage does not verify: %v", err)
	}
	return u
}

// newGroupWithMembers creates a group of creator, adds members in one Commit, and returns the groups
// of all of them, the creator's first.
func newGroupWithMembers(t *testing.T, creator *testUser, members ...*testUser) []*Group {
	t.Helper()
	gid, err := NewGroupIDRandom()
	if err != nil {
		t.Fatalf("NewGroupIDRandom: %v", err)
	}
	g, err := NewGroup(gid, ciphersuite.MLS128DHKEMP256, creator.kp, creator.priv)
	if err != nil {
		t.Fatalf("NewGroup: %v", err)
	}
	kps := make([]*keypackages.KeyPackage, len(members))
	for i, u := range members {
		kps[i] = u.kp
		if _, err := g.AddMember(u.kp); err != nil {
			t.Fatalf("AddMember: %v", err)
		}
	}
	sc, err := g.Commit(creator.sigPriv, creator.sigPub, nil)
	if err != nil {
		t.Fatalf("Commit: %v", err)
	}
	if err := g.MergeCommit(sc); err != nil {
		t.Fatalf("MergeCommit: %v", err)
	}
	welcome, err := g.CreateWelcomeWithOpts(kps, creator.sigPriv, WithJoinerSecret(sc.JoinerSecret()), WithStagedCommit(sc))
	if err != nil {
		t.Fatalf("CreateWelcome: %v", err)
	}
	groups := []*Group{g}
	for _, u := range members {
		groups = append(groups, joinUpdateProposalTestGroup(t, welcome, g, u))
	}
	return groups
}

// requireExtension returns a GroupContextExtensions proposal whose required_capabilities lists ext.
func requireExtension(ext uint16) *Proposal {
	rc := extensions.NewRequiredCapabilities()
	rc.AddExtension(extensions.ExtensionType(ext))
	return &Proposal{Type: ProposalTypeGroupContextExtensions, GroupContextExtensions: &ContextExtensionsProposal{
		Extensions: []Extension{{Type: extensions.ExtensionTypeRequiredCapabilities, Data: rc.Marshal()}},
	}}
}

// newSignedUpdate returns an Update proposal of the member of g, signed by user, with a new
// encryption_key and the current LeafNode capabilities plus the extensions in addExts.
func newSignedUpdate(t *testing.T, g *Group, user *testUser, addExts ...uint16) *Proposal {
	t.Helper()
	return newSignedUpdateWithLeaf(t, g, user, func(leaf *treesync.LeafNodeData) {
		leaf.Capabilities.Extensions = append(leaf.Capabilities.Extensions, addExts...)
	})
}

// newSignedUpdateWithLeaf returns an Update proposal of the member of g, signed by user, whose LeafNode
// has a new encryption_key, the current credential and a copy of the current capabilities, changed
// by edit.
func newSignedUpdateWithLeaf(t *testing.T, g *Group, user *testUser, edit func(*treesync.LeafNodeData)) *Proposal {
	t.Helper()
	current := g.ratchetTree.GetLeaf(treesync.LeafIndex(g.ownLeafIndex)).LeafData
	key, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	caps := *current.Capabilities
	caps.Extensions = slices.Clone(caps.Extensions)
	caps.Credentials = slices.Clone(caps.Credentials)
	leaf := &treesync.LeafNodeData{
		EncryptionKey:   key.PublicKey().Bytes(),
		SignatureKeyRaw: append([]byte(nil), current.SigKeyBytes()...),
		Credential:      current.Credential,
		Capabilities:    &caps,
		LeafNodeSource:  2,
	}
	edit(leaf)
	sig, err := ciphersuite.SignWithLabel(user.sigPriv, "LeafNodeTBS",
		leaf.MarshalTBSWithContext(g.groupContext.GroupID.AsSlice(), uint32(g.ownLeafIndex)))
	if err != nil {
		t.Fatalf("signing the LeafNode: %v", err)
	}
	return &Proposal{Type: ProposalTypeUpdate, Update: &UpdateProposal{LeafNode: &keypackages.LeafNode{
		EncryptionKey:     leaf.EncryptionKey,
		SignatureKeyBytes: leaf.SignatureKeyRaw,
		Credential:        leaf.Credential,
		Capabilities:      treeSyncToKeyPackageCapabilities(leaf.Capabilities),
		Signature:         sig.AsSlice(),
		LeafNodeSource:    2,
	}}}
}

func newGroupProposalFilter(g *Group) *ProposalFilter {
	return NewProposalFilter(g.groupContext, g.ownLeafIndex, g.members, g.cipherSuite, g.ratchetTree)
}

// TestGCERequiredCapabilitiesApplyToTheAddsOfTheSameList checks that the required_capabilities of a
// GroupContextExtensions proposal also apply to an Add of the same list, on receipt and when
// committing (RFC 9420 §12.1.7). The Adds were checked against the old required_capabilities, so a
// member that lacks the newly required extension was added.
func TestGCERequiredCapabilitiesApplyToTheAddsOfTheSameList(t *testing.T) {
	alice := newTestUserWithExtension(t, "alice", requiredTestExtension)
	bob := newTestUserWithExtension(t, "bob", requiredTestExtension)
	carol := newTestUser(t, "carol")
	groups := newGroupWithMembers(t, alice, bob)
	aliceGroup, bobGroup := groups[0], groups[1]

	pf := newGroupProposalFilter(bobGroup)
	if _, err := pf.FilterAndValidateProposals([]FilteredProposal{{Proposal: requireExtension(requiredTestExtension), Sender: 0}}, nil); err != nil {
		t.Fatalf("control: the GroupContextExtensions proposal alone: %v", err)
	}
	if _, err := pf.FilterAndValidateProposals([]FilteredProposal{{Proposal: NewAddProposal(carol.kp), Sender: 0}}, nil); err != nil {
		t.Fatalf("control: the Add of carol alone: %v", err)
	}
	list := []FilteredProposal{
		{Proposal: NewAddProposal(carol.kp), Sender: 0},
		{Proposal: requireExtension(requiredTestExtension), Sender: 0},
	}
	if _, err := pf.FilterAndValidateProposals(list, nil); !errors.Is(err, ErrInvalidProposal) {
		t.Errorf("receiver: Add of a member without the newly required extension: got %v, want ErrInvalidProposal", err)
	}

	aliceGroup.proposals.AddProposal(requireExtension(requiredTestExtension), 0)
	if _, err := aliceGroup.AddMember(carol.kp); err != nil {
		t.Fatalf("AddMember(carol): %v", err)
	}
	if _, err := aliceGroup.Commit(alice.sigPriv, alice.sigPub, nil); !errors.Is(err, ErrInvalidProposal) {
		t.Errorf("committer: Commit adding a member without the newly required extension: got %v, want ErrInvalidProposal", err)
	}
}

// TestGCEWithoutRequiredCapabilitiesLiftsThemForTheAddsOfTheSameList checks that a
// GroupContextExtensions proposal without required_capabilities removes the requirement for an Add
// of the same list, since the new extensions replace the old ones (RFC 9420 §12.1.7). The Add was
// checked against the old required_capabilities and refused.
func TestGCEWithoutRequiredCapabilitiesLiftsThemForTheAddsOfTheSameList(t *testing.T) {
	alice := newTestUserWithExtension(t, "alice", requiredTestExtension)
	bob := newTestUserWithExtension(t, "bob", requiredTestExtension)
	carol := newTestUser(t, "carol")
	aliceGroup := newGroupWithMembers(t, alice, bob)[0]

	aliceGroup.proposals.AddProposal(requireExtension(requiredTestExtension), 0)
	sc, err := aliceGroup.Commit(alice.sigPriv, alice.sigPub, nil)
	if err != nil {
		t.Fatalf("Commit requiring the extension: %v", err)
	}
	if err := aliceGroup.MergeCommit(sc); err != nil {
		t.Fatalf("MergeCommit: %v", err)
	}

	pf := newGroupProposalFilter(aliceGroup)
	if _, err := pf.FilterAndValidateProposals([]FilteredProposal{{Proposal: NewAddProposal(carol.kp), Sender: 0}}, nil); !errors.Is(err, ErrInvalidProposal) {
		t.Fatalf("control: Add of carol while the extension is required: got %v, want ErrInvalidProposal", err)
	}
	lift := &Proposal{Type: ProposalTypeGroupContextExtensions, GroupContextExtensions: &ContextExtensionsProposal{Extensions: []Extension{}}}
	list := []FilteredProposal{
		{Proposal: NewAddProposal(carol.kp), Sender: 0},
		{Proposal: lift, Sender: 0},
	}
	if _, err := pf.FilterAndValidateProposals(list, nil); err != nil {
		t.Errorf("Add of carol with a GroupContextExtensions proposal that drops the requirement: %v", err)
	}
}

// TestGCERequiredCapabilitiesApplyToTheUpdatesOfTheSameList checks that a member updated in the same
// list is checked through its Update against the new required_capabilities, and not through the leaf
// that the Update replaces (RFC 9420 §12.1.7).
func TestGCERequiredCapabilitiesApplyToTheUpdatesOfTheSameList(t *testing.T) {
	alice := newTestUserWithExtension(t, "alice", requiredTestExtension)
	bob := newTestUser(t, "bob")
	groups := newGroupWithMembers(t, alice, bob)
	aliceGroup, bobGroup := groups[0], groups[1]
	bobLeaf := bobGroup.ownLeafIndex
	pf := newGroupProposalFilter(aliceGroup)

	if _, err := pf.FilterAndValidateProposals([]FilteredProposal{{Proposal: requireExtension(requiredTestExtension), Sender: 0}}, nil); !errors.Is(err, ErrInvalidProposal) {
		t.Fatalf("control: GroupContextExtensions that bob's leaf does not support: got %v, want ErrInvalidProposal", err)
	}

	withExtension := []FilteredProposal{
		{Proposal: newSignedUpdate(t, bobGroup, bob, requiredTestExtension), Sender: bobLeaf},
		{Proposal: requireExtension(requiredTestExtension), Sender: 0},
	}
	if _, err := pf.FilterAndValidateProposals(withExtension, nil); err != nil {
		t.Errorf("bob's Update adds the newly required extension: %v", err)
	}

	withoutExtension := []FilteredProposal{
		{Proposal: newSignedUpdate(t, bobGroup, bob), Sender: bobLeaf},
		{Proposal: requireExtension(requiredTestExtension), Sender: 0},
	}
	if _, err := pf.FilterAndValidateProposals(withoutExtension, nil); !errors.Is(err, ErrInvalidProposal) {
		t.Errorf("bob's Update lacks the newly required extension: got %v, want ErrInvalidProposal", err)
	}
}

// TestGCERequiredCapabilitiesIgnoreTheMembersThatTheCommitRemoves checks that a member removed by the
// same Commit does not block a GroupContextExtensions proposal, and that a receiver accepts the Commit
// (RFC 9420 §12.1.7). The removed member used to be checked too.
func TestGCERequiredCapabilitiesIgnoreTheMembersThatTheCommitRemoves(t *testing.T) {
	alice := newTestUserWithExtension(t, "alice", requiredTestExtension)
	bob := newTestUser(t, "bob")
	carol := newTestUserWithExtension(t, "carol", requiredTestExtension)
	groups := newGroupWithMembers(t, alice, bob, carol)
	aliceGroup, bobGroup, carolGroup := groups[0], groups[1], groups[2]

	pf := newGroupProposalFilter(carolGroup)
	if _, err := pf.FilterAndValidateProposals([]FilteredProposal{{Proposal: requireExtension(requiredTestExtension), Sender: 0}}, nil); !errors.Is(err, ErrInvalidProposal) {
		t.Fatalf("control: GroupContextExtensions that bob does not support: got %v, want ErrInvalidProposal", err)
	}

	if _, err := aliceGroup.RemoveMember(bobGroup.ownLeafIndex); err != nil {
		t.Fatalf("RemoveMember(bob): %v", err)
	}
	aliceGroup.proposals.AddProposal(requireExtension(requiredTestExtension), 0)
	sc, err := aliceGroup.Commit(alice.sigPriv, alice.sigPub, nil)
	if err != nil {
		t.Fatalf("Commit(Remove bob, GroupContextExtensions): %v", err)
	}
	if err := receiveCommit(carolGroup, aliceGroup, sc); err != nil {
		t.Fatalf("carol receiving the Commit: %v", err)
	}
}

// TestGCEWithUnparseableRequiredCapabilitiesIsRefused checks that a list whose
// GroupContextExtensions proposal carries a required_capabilities that does not parse is refused
// before its other proposals are checked against it (RFC 9420 §12.1.7).
func TestGCEWithUnparseableRequiredCapabilitiesIsRefused(t *testing.T) {
	alice := newTestUser(t, "alice")
	aliceGroup := newGroupWithMembers(t, alice, newTestUser(t, "bob"))[0]
	broken := &Proposal{Type: ProposalTypeGroupContextExtensions, GroupContextExtensions: &ContextExtensionsProposal{
		Extensions: []Extension{{Type: extensions.ExtensionTypeRequiredCapabilities, Data: []byte{0xFF}}},
	}}
	list := []FilteredProposal{
		{Proposal: NewAddProposal(newTestUser(t, "carol").kp), Sender: 0},
		{Proposal: broken, Sender: 0},
	}
	if _, err := newGroupProposalFilter(aliceGroup).FilterAndValidateProposals(list, nil); !errors.Is(err, ErrInvalidProposal) {
		t.Fatalf("GroupContextExtensions with an unparseable required_capabilities: got %v, want ErrInvalidProposal", err)
	}
}

// TestGCEProposalListRejectsNilProposal checks that a nil entry in a proposal list returns ErrNilProposal.
func TestGCEProposalListRejectsNilProposal(t *testing.T) {
	g, _ := createTestGroup(t)
	list := []FilteredProposal{
		{Sender: g.ownLeafIndex},
		{
			Proposal: &Proposal{
				Type:                   ProposalTypeGroupContextExtensions,
				GroupContextExtensions: &ContextExtensionsProposal{},
			},
			Sender: g.ownLeafIndex,
		},
	}
	if _, err := newGroupProposalFilter(g).FilterAndValidateProposals(list, nil); !errors.Is(err, ErrNilProposal) {
		t.Fatalf("proposal list with a nil entry: got %v, want ErrNilProposal", err)
	}
}

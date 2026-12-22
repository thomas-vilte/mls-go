package group

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/thomas-vilte/mls-go/ciphersuite"
	"github.com/thomas-vilte/mls-go/credentials"
	"github.com/thomas-vilte/mls-go/extensions"
	"github.com/thomas-vilte/mls-go/framing"
	"github.com/thomas-vilte/mls-go/keypackages"
	"github.com/thomas-vilte/mls-go/treesync"
)

// externalCommitTestState is what a rejected external commit must leave unchanged on the receiving group.
type externalCommitTestState struct {
	epoch        uint64
	groupContext []byte
	members      int
}

func captureExternalCommitTestState(g *Group) externalCommitTestState {
	return externalCommitTestState{
		epoch:        g.epoch.AsUint64(),
		groupContext: g.groupContext.Marshal(),
		members:      g.MemberCount(),
	}
}

// assertExternalCommitStateUnchanged fails the test if g no longer matches the state captured before a rejected commit.
func assertExternalCommitStateUnchanged(t *testing.T, g *Group, before externalCommitTestState) {
	t.Helper()
	after := captureExternalCommitTestState(g)
	if after.epoch != before.epoch {
		t.Fatalf("epoch = %d after rejected commit, want %d", after.epoch, before.epoch)
	}
	if !bytes.Equal(after.groupContext, before.groupContext) {
		t.Fatal("GroupContext changed after rejected commit")
	}
	if after.members != before.members {
		t.Fatalf("member count = %d after rejected commit, want %d", after.members, before.members)
	}
}

// groupHasBasicIdentity reports whether g holds a present leaf whose credential identifies user.
func groupHasBasicIdentity(g *Group, user *testUser) bool {
	identity := user.kp.LeafNode.Credential.Identity
	for i := range g.ratchetTree.NumLeaves {
		leaf := g.ratchetTree.GetLeaf(treesync.LeafIndex(i))
		if leaf == nil || leaf.State != treesync.NodeStatePresent || leaf.LeafData == nil || leaf.LeafData.Credential == nil {
			continue
		}
		if bytes.Equal(leaf.LeafData.Credential.Identity, identity) {
			return true
		}
	}
	return false
}

// newExternalCommitTestCommit builds an external commit by joiner against alice's current GroupInfo. When
// removePrior is non-nil, the commit also carries a Remove for that leaf index.
func newExternalCommitTestCommit(t *testing.T, aliceGroup *Group, alice, joiner *testUser, removePrior *LeafNodeIndex) *StagedCommit {
	t.Helper()
	groupInfo, err := aliceGroup.GetGroupInfo(alice.sigPriv)
	if err != nil {
		t.Fatalf("GetGroupInfo: %v", err)
	}
	_, staged, err := ExternalCommit(
		groupInfo,
		aliceGroup.cipherSuite,
		joiner.sigPriv,
		joiner.sigPub,
		removePrior,
		joiner.kp.LeafNode.Credential,
	)
	if err != nil {
		t.Fatalf("ExternalCommit(%s): %v", joiner.kp.LeafNode.Credential.Identity, err)
	}
	return staged
}

func TestExternalCommitAtEpochZero(t *testing.T) {
	for _, tc := range []struct {
		name   string
		branch bool
	}{
		{name: "new group"},
		{name: "branch before initial commit", branch: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g, alice, _ := newEpochZeroGroup(t, "alice")
			if tc.branch {
				old, _, _ := newEpochZeroGroup(t, "old")
				if err := g.BeginBranch(old); err != nil {
					t.Fatal(err)
				}
			}
			before := captureExternalCommitTestState(g)
			joiner := newTestUser(t, "joiner")
			commit := newExternalCommitTestCommit(t, g, alice, joiner, nil)
			err := g.ProcessReceivedCommit(commit.authenticatedContent, 0, g.myLeafEncryptionKey)
			if tc.branch {
				if !errors.Is(err, ErrInvalidProposal) {
					t.Fatalf("external commit before the initial branch commit: got %v, want %v", err, ErrInvalidProposal)
				}
				assertExternalCommitStateUnchanged(t, g, before)
				return
			}
			if err != nil {
				t.Fatalf("processing external commit: %v", err)
			}
			if g.Epoch().AsUint64() != 1 || !groupHasBasicIdentity(g, joiner) {
				t.Fatal("external commit did not advance epoch or admit the joiner")
			}
		})
	}
}

// externalCommitTestProposals returns the proposal list carried by the commit in ac.
func externalCommitTestProposals(t *testing.T, ac *framing.AuthenticatedContent) []ProposalOrRef {
	t.Helper()
	body, ok := ac.Content.Body.(framing.CommitBody)
	if !ok {
		t.Fatal("content is not a commit")
	}
	commit, err := UnmarshalCommit(body.Data)
	if err != nil {
		t.Fatalf("UnmarshalCommit: %v", err)
	}
	return commit.Proposals
}

// externalCommitWithProposals replaces the proposal list of the commit in ac and re-signs it as joiner. The
// UpdatePath is kept so receiver tests can exercise proposal validation before path processing.
func externalCommitWithProposals(t *testing.T, ac *framing.AuthenticatedContent, proposals []ProposalOrRef, joiner *testUser) *framing.AuthenticatedContent {
	t.Helper()
	body, ok := ac.Content.Body.(framing.CommitBody)
	if !ok {
		t.Fatal("content is not a commit")
	}
	commit, err := UnmarshalCommit(body.Data)
	if err != nil {
		t.Fatalf("UnmarshalCommit: %v", err)
	}
	commit.Proposals = proposals
	forged := *ac
	forged.Content.Body = framing.CommitBody{Data: commit.Marshal()}
	sig, err := ciphersuite.SignWithLabel(joiner.sigPriv, "FramedContentTBS", forged.MarshalTBS())
	if err != nil {
		t.Fatalf("SignWithLabel(forged external commit): %v", err)
	}
	forged.Auth.Signature = sig
	return &forged
}

// TestExternalCommitValidation checks external proposal rules, rejected-state preservation, and valid joins and resynchronization.
func TestExternalCommitValidation(t *testing.T) {
	// Attack: mallory removes bob with an external commit. alice must reject it and stay at epoch 1.
	t.Run("attack/remove_other_member_rejected", func(t *testing.T) {
		aliceGroup, bobGroup, alice, bob := makeTwoMemberGroups(t)
		mallory := newTestUser(t, "mallory")
		bobLeaf := bobGroup.ownLeafIndex
		before := captureExternalCommitTestState(aliceGroup)

		staged := newExternalCommitTestCommit(t, aliceGroup, alice, mallory, &bobLeaf)
		err := aliceGroup.ProcessReceivedCommit(staged.authenticatedContent, treesync.LeafIndex(0), aliceGroup.myLeafEncryptionKey)
		if !errors.Is(err, ErrInvalidProposal) {
			t.Fatalf("ProcessReceivedCommit(external commit removing bob): err = %v, want ErrInvalidProposal", err)
		}
		assertExternalCommitStateUnchanged(t, aliceGroup, before)
		if !groupHasBasicIdentity(aliceGroup, bob) {
			t.Fatal("bob's leaf was removed by a rejected external commit")
		}

		// alice still accepts bob's commit at the same epoch, so the rejection left no partial state.
		sc, err := bobGroup.Commit(bob.sigPriv, bob.sigPub, nil)
		if err != nil {
			t.Fatalf("Commit(bob) after rejected commit: %v", err)
		}
		if err := bobGroup.MergeCommit(sc); err != nil {
			t.Fatalf("MergeCommit(bob) after rejected commit: %v", err)
		}
		if err := aliceGroup.ProcessReceivedCommit(sc.authenticatedContent, treesync.LeafIndex(bobLeaf), aliceGroup.myLeafEncryptionKey); err != nil {
			t.Fatalf("ProcessReceivedCommit(bob) after rejected commit: %v", err)
		}
		if got := aliceGroup.epoch.AsUint64(); got != 2 {
			t.Fatalf("alice epoch = %d after bob's commit, want 2", got)
		}
	})

	// Control: an external commit without a Remove is accepted and advances the epoch.
	t.Run("control/external_commit_without_remove_accepted", func(t *testing.T) {
		aliceGroup, _, alice, _ := makeTwoMemberGroups(t)
		mallory := newTestUser(t, "mallory")

		staged := newExternalCommitTestCommit(t, aliceGroup, alice, mallory, nil)
		if err := aliceGroup.ProcessReceivedCommit(staged.authenticatedContent, treesync.LeafIndex(0), aliceGroup.myLeafEncryptionKey); err != nil {
			t.Fatalf("ProcessReceivedCommit(external commit without Remove): %v", err)
		}
		if got := aliceGroup.epoch.AsUint64(); got != 2 {
			t.Fatalf("alice epoch = %d after external join, want 2", got)
		}
		if !groupHasBasicIdentity(aliceGroup, mallory) {
			t.Fatal("joiner is missing from alice's tree after external join")
		}
	})

	// Control: bob resynchronizes by removing his own prior leaf. The identity matches, so the
	// commit is accepted and bob keeps his place in the group.
	t.Run("control/resync_of_own_prior_leaf_accepted", func(t *testing.T) {
		aliceGroup, bobGroup, alice, bob := makeTwoMemberGroups(t)
		bobLeaf := bobGroup.ownLeafIndex

		staged := newExternalCommitTestCommit(t, aliceGroup, alice, bob, &bobLeaf)
		if err := aliceGroup.ProcessReceivedCommit(staged.authenticatedContent, treesync.LeafIndex(0), aliceGroup.myLeafEncryptionKey); err != nil {
			t.Fatalf("ProcessReceivedCommit(bob resync): %v", err)
		}
		if got := aliceGroup.epoch.AsUint64(); got != 2 {
			t.Fatalf("alice epoch = %d after resync, want 2", got)
		}
		if !groupHasBasicIdentity(aliceGroup, bob) {
			t.Fatal("bob is missing from alice's tree after resync")
		}
	})

	// Reject: an Add in an external commit. RFC 9420 §12.2 allows no other proposal type.
	t.Run("reject/add_rejected", func(t *testing.T) {
		aliceGroup, _, alice, _ := makeTwoMemberGroups(t)
		mallory := newTestUser(t, "mallory")
		dave := newTestUser(t, "dave")
		before := captureExternalCommitTestState(aliceGroup)

		staged := newExternalCommitTestCommit(t, aliceGroup, alice, mallory, nil)
		proposals := append(externalCommitTestProposals(t, staged.authenticatedContent),
			ProposalOrRef{Proposal: &Proposal{Type: ProposalTypeAdd, Add: &AddProposal{KeyPackage: dave.kp}}})
		forged := externalCommitWithProposals(t, staged.authenticatedContent, proposals, mallory)

		// The error must come from the external Commit list check. Without it, the added leaf
		// only fails later, as a path length mismatch, which is not the rule under test.
		err := aliceGroup.ProcessReceivedCommit(forged, treesync.LeafIndex(0), aliceGroup.myLeafEncryptionKey)
		if !errors.Is(err, ErrInvalidProposal) || !strings.Contains(err.Error(), "external commit contains invalid proposals") {
			t.Fatalf("ProcessReceivedCommit(external commit with Add): err = %v, want the external commit proposal check (ErrInvalidProposal)", err)
		}
		assertExternalCommitStateUnchanged(t, aliceGroup, before)
	})

	// Reject: a proposal by reference in an external commit (RFC 9420 §12.4.3.2).
	t.Run("reject/by_reference_rejected", func(t *testing.T) {
		aliceGroup, _, alice, _ := makeTwoMemberGroups(t)
		mallory := newTestUser(t, "mallory")
		before := captureExternalCommitTestState(aliceGroup)

		staged := newExternalCommitTestCommit(t, aliceGroup, alice, mallory, nil)
		externalInit := externalCommitTestProposals(t, staged.authenticatedContent)[0]
		ref := ProposalOrRef{ProposalRef: bytes.Repeat([]byte{0xA5}, 32)}
		forged := externalCommitWithProposals(t, staged.authenticatedContent, []ProposalOrRef{ref, externalInit}, mallory)

		err := aliceGroup.ProcessReceivedCommit(forged, treesync.LeafIndex(0), aliceGroup.myLeafEncryptionKey)
		if !errors.Is(err, ErrInvalidProposal) {
			t.Fatalf("ProcessReceivedCommit(external commit with proposal by reference): err = %v, want ErrInvalidProposal", err)
		}
		assertExternalCommitStateUnchanged(t, aliceGroup, before)
	})

	// Reject: an Update carried by value in an external commit (RFC 9420 §12.2).
	t.Run("reject/inline_update_rejected", func(t *testing.T) {
		aliceGroup, bobGroup, alice, bob := makeTwoMemberGroups(t)
		mallory := newTestUser(t, "mallory")
		update, err := bobGroup.SelfUpdate(bob.sigPriv)
		if err != nil {
			t.Fatalf("SelfUpdate(bob): %v", err)
		}
		before := captureExternalCommitTestState(aliceGroup)

		staged := newExternalCommitTestCommit(t, aliceGroup, alice, mallory, nil)
		proposals := append(externalCommitTestProposals(t, staged.authenticatedContent), ProposalOrRef{Proposal: update})
		forged := externalCommitWithProposals(t, staged.authenticatedContent, proposals, mallory)

		err = aliceGroup.ProcessReceivedCommit(forged, treesync.LeafIndex(0), aliceGroup.myLeafEncryptionKey)
		if !errors.Is(err, ErrInvalidProposal) {
			t.Fatalf("ProcessReceivedCommit(external commit with inline Update): err = %v, want ErrInvalidProposal", err)
		}
		assertExternalCommitStateUnchanged(t, aliceGroup, before)
	})
}

// joinByExternalCommit has charlie join a two-member group with an external
// commit. It returns alice's group, the joiner's group and the staged commit.
func joinByExternalCommit(t *testing.T) (aliceGroup, joiner *Group, charlie *testUser, sc *StagedCommit) {
	t.Helper()
	aliceGroup, _, alice, _ := makeTwoMemberGroups(t)
	charlie = newTestUser(t, "charlie")

	info, err := aliceGroup.GetGroupInfo(alice.sigPriv)
	if err != nil {
		t.Fatalf("GetGroupInfo: %v", err)
	}
	joiner, sc, err = ExternalCommit(info, aliceGroup.cipherSuite, charlie.sigPriv, charlie.sigPub, nil, charlie.kp.LeafNode.Credential)
	if err != nil {
		t.Fatalf("ExternalCommit: %v", err)
	}
	return aliceGroup, joiner, charlie, sc
}

// TestExternalCommitJoinerKeepsConfirmationTag checks that the group returned
// by ExternalCommit holds the confirmation tag of the epoch it creates, the
// same tag the commit carries and the existing members end up with.
func TestExternalCommitJoinerKeepsConfirmationTag(t *testing.T) {
	aliceGroup, joiner, _, sc := joinByExternalCommit(t)

	wire := sc.authenticatedContent.Auth.ConfirmationTag
	if len(wire) == 0 {
		t.Fatal("external commit carries an empty confirmation tag")
	}
	if got := joiner.ConfirmationTag(); !bytes.Equal(got, wire) {
		t.Fatalf("joiner.ConfirmationTag() = %x, want %x", got, wire)
	}

	if err := aliceGroup.ProcessReceivedCommit(sc.authenticatedContent, treesync.LeafIndex(0), aliceGroup.myLeafEncryptionKey); err != nil {
		t.Fatalf("alice ProcessReceivedCommit(external commit): %v", err)
	}
	if got := aliceGroup.ConfirmationTag(); !bytes.Equal(got, joiner.ConfirmationTag()) {
		t.Fatalf("alice.ConfirmationTag() = %x, joiner = %x", got, joiner.ConfirmationTag())
	}
}

// TestExternalJoinerGroupInfoAndRestoredStateCarryTag checks that the
// joiner's GroupInfo carries the confirmation tag, and that a restored joiner
// state is checked against it: an intact state is accepted and a state with a
// modified tag is refused.
func TestExternalJoinerGroupInfoAndRestoredStateCarryTag(t *testing.T) {
	_, joiner, charlie, sc := joinByExternalCommit(t)
	wire := sc.authenticatedContent.Auth.ConfirmationTag

	info, err := joiner.GetGroupInfo(charlie.sigPriv)
	if err != nil {
		t.Fatalf("joiner GetGroupInfo: %v", err)
	}
	if !bytes.Equal(info.ConfirmationTag, wire) {
		t.Fatalf("GroupInfo.ConfirmationTag = %x, want %x", info.ConfirmationTag, wire)
	}

	data, err := joiner.MarshalState()
	if err != nil {
		t.Fatalf("MarshalState: %v", err)
	}
	restored, err := UnmarshalGroupState(data)
	if err != nil {
		t.Fatalf("UnmarshalGroupState: %v", err)
	}
	if err := restored.ValidateRestoredState(); err != nil {
		t.Fatalf("ValidateRestoredState(intact joiner state): %v", err)
	}
	if len(restored.confirmationTag) == 0 {
		t.Fatal("restored joiner state has no confirmation tag")
	}

	restored.confirmationTag = append([]byte(nil), restored.confirmationTag...)
	restored.confirmationTag[0] ^= 0xFF
	if err := restored.ValidateRestoredState(); !errors.Is(err, ErrConfirmationTagMismatch) {
		t.Fatalf("ValidateRestoredState(modified tag in an external joiner state) = %v, want ErrConfirmationTagMismatch", err)
	}
}

// newExternalCommitTestCertificate returns a DER certificate for subject, for the public key of key, signed with
// issuerKey under the issuer name issuerName. Only the parsed identity matters to these tests.
func newExternalCommitTestCertificate(t *testing.T, subject string, key *ecdsa.PrivateKey, issuerName string, issuerKey *ecdsa.PrivateKey) []byte {
	t.Helper()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: subject},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	issuer := &x509.Certificate{Subject: pkix.Name{CommonName: issuerName}}
	der, err := x509.CreateCertificate(rand.Reader, template, issuer, &key.PublicKey, issuerKey)
	if err != nil {
		t.Fatalf("x509.CreateCertificate(%s): %v", subject, err)
	}
	return der
}

// TestX509CredentialIdentityUsesIssuerAndSubject checks which X.509 credentials identify the same
// participant. The issuer and the subject identify a member, so a renewed certificate from the same
// issuer keeps the identity and a certificate from another issuer does not.
func TestX509CredentialIdentityUsesIssuerAndSubject(t *testing.T) {
	caKey := newCredentialBindingTestKey(t)
	otherCAKey := newCredentialBindingTestKey(t)
	cred := func(der []byte) *credentials.Credential { return credentials.NewX509Credential([][]byte{der}) }

	original := cred(newExternalCommitTestCertificate(t, "bob", newCredentialBindingTestKey(t), "ca-one", caKey))
	renewed := cred(newExternalCommitTestCertificate(t, "bob", newCredentialBindingTestKey(t), "ca-one", caKey))
	otherIssuer := cred(newExternalCommitTestCertificate(t, "bob", newCredentialBindingTestKey(t), "ca-two", otherCAKey))
	selfSigned := cred(newExternalCommitTestCertificate(t, "bob", newCredentialBindingTestKey(t), "bob", newCredentialBindingTestKey(t)))
	otherSubject := cred(newExternalCommitTestCertificate(t, "carol", newCredentialBindingTestKey(t), "ca-one", caKey))

	cases := []struct {
		name string
		b    *credentials.Credential
		want bool
	}{
		{"renewed certificate, same issuer and subject", renewed, true},
		{"same subject from another issuer", otherIssuer, false},
		{"self-signed certificate with the same subject", selfSigned, false},
		{"same issuer, other subject", otherSubject, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := sameCredentialIdentity(original, tc.b); got != tc.want {
				t.Fatalf("sameCredentialIdentity = %v, want %v", got, tc.want)
			}
		})
	}
}

// TestExternalCommitBasicIdentityResync is the control for the BasicCredential rule. A member that
// resyncs as itself with a new signature key is the same participant by identity, so the external
// commit that removes its old leaf must be accepted (RFC 9420 §12.4.3.2; interop external_join).
func TestExternalCommitBasicIdentityResync(t *testing.T) {
	aliceGroup, bobGroup, alice, _ := makeTwoMemberGroups(t)
	resync := newTestUser(t, "bob")
	bobLeaf := bobGroup.ownLeafIndex

	staged := newExternalCommitTestCommit(t, aliceGroup, alice, resync, &bobLeaf)
	if err := aliceGroup.ProcessReceivedCommit(staged.authenticatedContent, treesync.LeafIndex(0), aliceGroup.myLeafEncryptionKey); err != nil {
		t.Fatalf("resync of bob as itself with a new key: %v", err)
	}
}

// TestExternalCommitRejectsDifferentBasicIdentityRemoval checks that an external joiner cannot remove a leaf with a different Basic identity.
func TestExternalCommitRejectsDifferentBasicIdentityRemoval(t *testing.T) {
	aliceGroup, bobGroup, alice, bob := makeTwoMemberGroups(t)
	mallory := newTestUser(t, "mallory")
	bobLeaf := bobGroup.ownLeafIndex
	before := captureExternalCommitTestState(aliceGroup)

	staged := newExternalCommitTestCommit(t, aliceGroup, alice, mallory, &bobLeaf)
	err := aliceGroup.ProcessReceivedCommit(staged.authenticatedContent, treesync.LeafIndex(0), aliceGroup.myLeafEncryptionKey)
	if !errors.Is(err, ErrInvalidProposal) {
		t.Fatalf("external commit by mallory removing bob: err = %v, want ErrInvalidProposal", err)
	}
	assertExternalCommitStateUnchanged(t, aliceGroup, before)
	if !groupHasBasicIdentity(aliceGroup, bob) {
		t.Fatal("bob's leaf was removed by an external commit under another identity")
	}
}

// TestExternalCommitRenewedCertificateResync is the control for the X.509 rule. bob resyncs with
// a renewed certificate for the same subject and a new key, which the identity rule keeps valid.
func TestExternalCommitRenewedCertificateResync(t *testing.T) {
	aliceGroup, bobGroup, alice, _ := newCredentialBindingTestGroups(t)
	renewedKey := newCredentialBindingTestKey(t)
	renewed := newCredentialBindingTestUser(t, renewedKey, renewedKey)
	bobLeaf := bobGroup.ownLeafIndex

	staged := newExternalCommitTestCommit(t, aliceGroup, alice, renewed, &bobLeaf)
	if err := aliceGroup.ProcessReceivedCommit(staged.authenticatedContent, treesync.LeafIndex(0), aliceGroup.myLeafEncryptionKey); err != nil {
		t.Fatalf("resync of bob with a renewed X.509 certificate: %v", err)
	}
	if got := aliceGroup.epoch.AsUint64(); got != 2 {
		t.Fatalf("alice epoch = %d after the resync, want 2", got)
	}
}

// requireCapabilities adds a required_capabilities extension (RFC 9420 §11.1) to the GroupContext of g.
func requireCapabilities(g *Group, req extensions.RequiredCapabilitiesExtension) {
	g.groupContext.Extensions = append(g.groupContext.Extensions, Extension{
		Type: extensions.ExtensionTypeRequiredCapabilities,
		Data: req.Marshal(),
	})
}

// TestExternalCommitLeafListsTheCredentialsOfTheGroup checks that the LeafNode of an external joiner
// with a Basic credential lists the X.509 type that the other members use, so that they accept the
// join (RFC 9420 §7.3). It listed Basic only, and a receiver that follows §7.3 refuses such a leaf.
func TestExternalCommitLeafListsTheCredentialsOfTheGroup(t *testing.T) {
	aliceGroup, _, alice, _ := newCredentialBindingTestGroups(t)
	carol := newTestUser(t, "carol")
	sc := newCredentialBindingTestExternalCommit(t, aliceGroup, alice, carol)

	got := commitPathLeaf(t, sc).Capabilities.Credentials
	if !slices.Contains(got, basicCredentialType) || !slices.Contains(got, x509CredentialType) {
		t.Fatalf("external commit leaf capabilities.credentials = %v, want Basic and X.509", got)
	}
	if err := aliceGroup.ProcessReceivedCommit(sc.authenticatedContent, treesync.LeafIndex(0), aliceGroup.myLeafEncryptionKey); err != nil {
		t.Fatalf("ProcessReceivedCommit(external commit of a Basic client into an X.509 group): %v", err)
	}
}

// TestExternalCommitLeafListsItsOwnCredentialInABasicGroup checks that the LeafNode of an X.509 joiner
// lists X.509 even when no member of the group uses it (RFC 9420 §7.2), and that a member accepts it.
func TestExternalCommitLeafListsItsOwnCredentialInABasicGroup(t *testing.T) {
	alice := newTestUserWithCredentialTypes(t, "alice", basicCredentialType, x509CredentialType)
	groupID, err := NewGroupIDRandom()
	if err != nil {
		t.Fatalf("NewGroupIDRandom: %v", err)
	}
	aliceGroup, err := NewGroup(groupID, ciphersuite.MLS128DHKEMP256, alice.kp, alice.priv)
	if err != nil {
		t.Fatalf("NewGroup: %v", err)
	}
	key := newCredentialBindingTestKey(t)
	dave := newCredentialBindingTestUser(t, key, key)
	sc := newCredentialBindingTestExternalCommit(t, aliceGroup, alice, dave)

	if got := commitPathLeaf(t, sc).Capabilities.Credentials; !slices.Contains(got, x509CredentialType) {
		t.Fatalf("external commit leaf capabilities.credentials = %v, want X.509 listed", got)
	}
	if err := aliceGroup.ProcessReceivedCommit(sc.authenticatedContent, treesync.LeafIndex(0), aliceGroup.myLeafEncryptionKey); err != nil {
		t.Fatalf("ProcessReceivedCommit(external commit of an X.509 client into a Basic group): %v", err)
	}
}

// TestExternalCommitLeafMeetsRequiredCapabilities checks that the LeafNode of an external joiner lists
// the extension, proposal and credential types that the group requires and that this library supports
// (RFC 9420 §11.1), and that a member accepts it. The leaf listed none of them, so a receiver refused it.
func TestExternalCommitLeafMeetsRequiredCapabilities(t *testing.T) {
	aliceGroup, _, alice, _ := newCredentialBindingTestGroups(t)
	requireCapabilities(aliceGroup, extensions.RequiredCapabilitiesExtension{
		Extensions:  []extensions.ExtensionType{extensions.ExtensionTypeApplicationID},
		Proposals:   []uint16{uint16(ProposalTypeAdd)},
		Credentials: []credentials.CredentialType{credentials.X509Credential},
	})
	carol := newTestUser(t, "carol")
	sc := newCredentialBindingTestExternalCommit(t, aliceGroup, alice, carol)

	caps := commitPathLeaf(t, sc).Capabilities
	if !slices.Contains(caps.Extensions, uint16(extensions.ExtensionTypeApplicationID)) {
		t.Errorf("leaf capabilities.extensions = %v, want application_id listed", caps.Extensions)
	}
	if !slices.Contains(caps.Proposals, uint16(ProposalTypeAdd)) {
		t.Errorf("leaf capabilities.proposals = %v, want add listed", caps.Proposals)
	}
	if !slices.Contains(caps.Credentials, x509CredentialType) {
		t.Errorf("leaf capabilities.credentials = %v, want X.509 listed", caps.Credentials)
	}
	if err := aliceGroup.ProcessReceivedCommit(sc.authenticatedContent, treesync.LeafIndex(0), aliceGroup.myLeafEncryptionKey); err != nil {
		t.Fatalf("ProcessReceivedCommit(external commit that meets required_capabilities): %v", err)
	}
}

// TestExternalCommitChecksGroupContextExtensions checks that invalid context extensions are rejected
// during the initial GroupInfo checks.
func TestExternalCommitChecksGroupContextExtensions(t *testing.T) {
	carol := newTestUser(t, "carol")
	cs := carol.kp.CipherSuite
	for _, tc := range []struct {
		name string
		ext  Extension
		want error
	}{
		{"unsupported extension", Extension{Type: 0xFF00}, ErrRequiredExtensionMissing},
		{"incomplete external_senders", Extension{Type: extensions.ExtensionTypeExternalSenders}, ErrGroupInfoUnmarshal},
		{"incomplete required_capabilities", Extension{Type: extensions.ExtensionTypeRequiredCapabilities}, ErrGroupInfoUnmarshal},
	} {
		t.Run(tc.name, func(t *testing.T) {
			info := &Info{GroupContext: &GroupContext{
				Version:     keypackages.MLS10,
				CipherSuite: cs,
				Extensions:  []Extension{tc.ext},
			}}
			g, sc, err := ExternalCommit(info, cs, carol.sigPriv, carol.sigPub, nil, carol.kp.LeafNode.Credential)
			if !errors.Is(err, tc.want) {
				t.Fatalf("ExternalCommit: got %v, want %v", err, tc.want)
			}
			if g != nil || sc != nil {
				t.Fatal("ExternalCommit returned a group or a Commit with the error")
			}
		})
	}
}

// TestExternalCommitRefusesAMemberThatDoesNotListTheJoinersCredential checks that ExternalCommit fails
// when a member of the group does not list the credential type of the joiner (RFC 9420 §7.3), since that
// member would refuse the Commit.
func TestExternalCommitRefusesAMemberThatDoesNotListTheJoinersCredential(t *testing.T) {
	key := newCredentialBindingTestKey(t)
	alice := newCredentialBindingTestUser(t, key, key)
	alice.kp.LeafNode.Capabilities.Credentials = []uint16{x509CredentialType}
	resignKeyPackage(t, alice.kp, alice.sigPriv)
	groupID, err := NewGroupIDRandom()
	if err != nil {
		t.Fatalf("NewGroupIDRandom: %v", err)
	}
	aliceGroup, err := NewGroup(groupID, ciphersuite.MLS128DHKEMP256, alice.kp, alice.priv)
	if err != nil {
		t.Fatalf("NewGroup: %v", err)
	}
	groupInfo, err := aliceGroup.GetGroupInfo(alice.sigPriv)
	if err != nil {
		t.Fatalf("GetGroupInfo: %v", err)
	}
	carol := newTestUser(t, "carol")
	if _, _, err := ExternalCommit(groupInfo, aliceGroup.cipherSuite, carol.sigPriv, carol.sigPub, nil, carol.kp.LeafNode.Credential); !errors.Is(err, ErrInvalidProposal) {
		t.Fatalf("ExternalCommit of a Basic client into a group of X.509-only members: err = %v, want ErrInvalidProposal", err)
	}
}

// TestExternalCommitLeafIsCheckedAgainstTheGroup checks the group compatibility rules on a joiner's
// leaf using a small tree containing one existing member and the new leaf.
func TestExternalCommitLeafIsCheckedAgainstTheGroup(t *testing.T) {
	cs := ciphersuite.MLS128DHKEMP256
	required := &extensions.RequiredCapabilitiesExtension{
		Extensions: []extensions.ExtensionType{extensions.ExtensionTypeApplicationID},
	}
	for _, tc := range []struct {
		name string
		edit func(leaf, member *treesync.LeafNodeData)
		want string
	}{
		{"compatible leaf", func(_, _ *treesync.LeafNodeData) {}, ""},
		{"missing MLS 1.0", func(leaf, _ *treesync.LeafNodeData) {
			leaf.Capabilities.ProtocolVersions = []uint16{2}
		}, "does not support MLS 1.0"},
		{"missing group suite", func(leaf, _ *treesync.LeafNodeData) {
			leaf.Capabilities.CipherSuites = []uint16{uint16(ciphersuite.MLS128DHKEMX25519)}
		}, "does not support group cipher suite"},
		{"missing required extension", func(leaf, _ *treesync.LeafNodeData) {
			leaf.Capabilities.Extensions = nil
		}, "required extension type"},
		{"member lacks the joiner's credential type", func(_, member *treesync.LeafNodeData) {
			member.Capabilities.Credentials = []uint16{x509CredentialType}
		}, "not supported by member"},
		{"joiner lacks the member's credential type", func(leaf, _ *treesync.LeafNodeData) {
			leaf.Capabilities.Credentials = []uint16{basicCredentialType}
		}, "does not support credential type"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tree := treesync.NewRatchetTree(2, cs)
			member := &treesync.LeafNodeData{
				Credential:   &credentials.Credential{CredentialType: credentials.X509Credential},
				Capabilities: &treesync.LeafNodeCapabilities{Credentials: []uint16{basicCredentialType, x509CredentialType}},
			}
			joiner := &treesync.LeafNodeData{
				Credential: credentials.NewBasicCredentialFromString("carol"),
				Capabilities: &treesync.LeafNodeCapabilities{
					ProtocolVersions: []uint16{uint16(keypackages.MLS10)},
					CipherSuites:     []uint16{uint16(cs)},
					Extensions:       []uint16{uint16(extensions.ExtensionTypeApplicationID)},
					Credentials:      []uint16{basicCredentialType, x509CredentialType},
				},
			}
			tc.edit(joiner, member)
			tree.Nodes[0] = treesync.Node{State: treesync.NodeStatePresent, LeafData: member}
			tree.Nodes[2] = treesync.Node{State: treesync.NodeStatePresent, LeafData: joiner}
			pf := &ProposalFilter{cipherSuite: cs, groupContext: &GroupContext{
				Extensions: []Extension{{Type: extensions.ExtensionTypeRequiredCapabilities, Data: required.Marshal()}},
			}}
			err := pf.validateExternalCommitLeafCapabilities(tree, joiner, 1, nil)
			if tc.want == "" {
				if err != nil {
					t.Fatalf("compatible joiner leaf: %v", err)
				}
				return
			}
			if !errors.Is(err, ErrInvalidProposal) || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("joiner leaf: got %v, want ErrInvalidProposal about %q", err, tc.want)
			}
		})
	}
}

// TestMemberRefusesAnExternalCommitThatDoesNotMeetTheGroup checks, through ProcessReceivedCommit, that a
// member refuses the Commit of an honest joiner when the member's view of the group requires more than the
// joiner's GroupInfo showed, as when the GroupInfo is stale or another implementation built the leaf
// (RFC 9420 §7.3, §12.4.3.2). The tests above call the checks directly and do not cover this call site.
func TestMemberRefusesAnExternalCommitThatDoesNotMeetTheGroup(t *testing.T) {
	for _, tc := range []struct {
		name string
		skew func(t *testing.T, alice *Group)
		want string
	}{
		{"required extension the leaf does not list", func(_ *testing.T, alice *Group) {
			requireCapabilities(alice, extensions.RequiredCapabilitiesExtension{
				Extensions: []extensions.ExtensionType{extensions.ExtensionTypeApplicationID},
			})
		}, "required extension type"},
		{"member that does not list the joiner's credential type", func(t *testing.T, alice *Group) {
			narrowLeafCredentials(t, 0, []uint16{x509CredentialType}, alice)
		}, "not supported by member"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			aliceGroup, _, alice, _ := newCredentialBindingTestGroups(t)
			carol := newTestUser(t, "carol")
			sc := newCredentialBindingTestExternalCommit(t, aliceGroup, alice, carol)
			tc.skew(t, aliceGroup)
			epoch := aliceGroup.epoch.AsUint64()
			err := aliceGroup.ProcessReceivedCommit(sc.authenticatedContent, treesync.LeafIndex(0), aliceGroup.myLeafEncryptionKey)
			if !errors.Is(err, ErrInvalidProposal) || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("ProcessReceivedCommit: err = %v, want ErrInvalidProposal about %q", err, tc.want)
			}
			if got := aliceGroup.epoch.AsUint64(); got != epoch {
				t.Fatalf("the refused external commit changed the epoch: %d -> %d", epoch, got)
			}
		})
	}
}

// TestJoinFromWelcomeRefusesAnUnsupportedGroupContextExtension checks that a Welcome whose GroupContext
// has an extension type that this library does not process is refused (RFC 9420 §13.4), the check that
// ExternalCommit shares.
func TestJoinFromWelcomeRefusesAnUnsupportedGroupContextExtension(t *testing.T) {
	alice, bob := newTestUser(t, "alice"), newTestUser(t, "bob")
	groupID, err := NewGroupIDRandom()
	if err != nil {
		t.Fatalf("NewGroupIDRandom: %v", err)
	}
	g, err := NewGroup(groupID, ciphersuite.MLS128DHKEMP256, alice.kp, alice.priv,
		WithExtensions([]Extension{{Type: 0xFF00, Data: []byte{1}}}))
	if err != nil {
		t.Fatalf("NewGroup: %v", err)
	}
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
	if _, err := JoinFromWelcome(w, bob.kp, bob.priv, nil); !errors.Is(err, ErrRequiredExtensionMissing) {
		t.Fatalf("JoinFromWelcome: err = %v, want ErrRequiredExtensionMissing", err)
	}
}

// TestExternalJoinerCapabilitiesRefusesWhatItCannotMeet checks that a joiner can advertise supported
// requirements and that it rejects unsupported types or incomplete requirements.
func TestExternalJoinerCapabilitiesRefusesWhatItCannotMeet(t *testing.T) {
	aliceGroup, _, _, _ := newCredentialBindingTestGroups(t)
	cs := aliceGroup.cipherSuite
	basic := credentials.NewBasicCredentialFromString("carol")

	caps, err := externalJoinerCapabilities(cs, basic, aliceGroup.ratchetTree, []Extension{
		{Type: extensions.ExtensionTypeApplicationID, Data: []byte{1}},
		{Type: extensions.ExtensionTypeRequiredCapabilities, Data: (&extensions.RequiredCapabilitiesExtension{
			Extensions: []extensions.ExtensionType{extensions.ExtensionTypeApplicationID},
		}).Marshal()},
	}, nil)
	if err != nil {
		t.Fatalf("control: externalJoinerCapabilities: %v", err)
	}
	if !slices.Contains(caps.Extensions, uint16(extensions.ExtensionTypeApplicationID)) {
		t.Errorf("capabilities.extensions = %v, want the required application_id", caps.Extensions)
	}

	if _, err := externalJoinerCapabilities(cs, basic, aliceGroup.ratchetTree, []Extension{
		{Type: extensions.ExtensionTypeRequiredCapabilities, Data: []byte{0x01}},
	}, nil); !errors.Is(err, ErrGroupInfoUnmarshal) {
		t.Errorf("required_capabilities that does not parse: err = %v, want ErrGroupInfoUnmarshal", err)
	}

	for _, required := range []extensions.RequiredCapabilitiesExtension{
		{Extensions: []extensions.ExtensionType{0xFF00}},
		{Proposals: []uint16{0xFF00}},
		{Credentials: []credentials.CredentialType{0xFF00}},
	} {
		exts := []Extension{{Type: extensions.ExtensionTypeRequiredCapabilities, Data: required.Marshal()}}
		if _, err := externalJoinerCapabilities(cs, basic, aliceGroup.ratchetTree, exts, nil); !errors.Is(err, ErrRequiredExtensionMissing) {
			t.Errorf("unsupported required capabilities %+v: got %v, want ErrRequiredExtensionMissing", required, err)
		}
	}
	unsupported := &credentials.Credential{CredentialType: 0xFF00}
	if _, err := externalJoinerCapabilities(cs, unsupported, aliceGroup.ratchetTree, nil, nil); !errors.Is(err, ErrRequiredExtensionMissing) {
		t.Errorf("unsupported joiner credential: got %v, want ErrRequiredExtensionMissing", err)
	}

	tree := aliceGroup.ratchetTree.Clone()
	member := *tree.GetLeaf(0).LeafData
	member.Credential = unsupported
	tree.GetLeaf(0).LeafData = &member
	if _, err := externalJoinerCapabilities(cs, basic, tree, nil, nil); !errors.Is(err, ErrRequiredExtensionMissing) {
		t.Errorf("member with an unsupported credential type: err = %v, want ErrRequiredExtensionMissing", err)
	}
}

// TestExternalCommitProposalValidation checks each external Commit list rule of RFC 9420
// §12.2 on the validator that ProcessReceivedCommit uses. The joiner's LeafNode is passed
// explicitly, as it is taken from the UpdatePath LeafNode.
func TestExternalCommitProposalValidation(t *testing.T) {
	aliceGroup, bobGroup, _, bob := makeTwoMemberGroups(t)
	mallory := newTestUser(t, "mallory")
	dave := newTestUser(t, "dave")
	bobLeaf := bobGroup.ownLeafIndex

	pf := NewProposalFilter(aliceGroup.groupContext, aliceGroup.ownLeafIndex, aliceGroup.members, aliceGroup.cipherSuite, aliceGroup.ratchetTree)

	extInit := &Proposal{Type: ProposalTypeExternalInit, ExternalInit: &ExternalInitProposal{KemOutput: []byte{1}}}
	removeBob := &Proposal{Type: ProposalTypeRemove, Remove: &RemoveProposal{Removed: bobLeaf}}
	removeOutside := &Proposal{Type: ProposalTypeRemove, Remove: &RemoveProposal{Removed: 7}}
	add := &Proposal{Type: ProposalTypeAdd, Add: &AddProposal{KeyPackage: dave.kp}}
	nonce := make([]byte, aliceGroup.cipherSuite.HashLength())
	psk := &Proposal{Type: ProposalTypePreSharedKey, PreSharedKey: &PreSharedKeyProposal{
		PskType: 1,
		PskID:   PskID{PskType: 1, ID: []byte("test-psk"), Nonce: nonce},
	}}
	pskShortNonce := &Proposal{Type: ProposalTypePreSharedKey, PreSharedKey: &PreSharedKeyProposal{
		PskType: 1,
		PskID:   PskID{PskType: 1, ID: []byte("test-psk"), Nonce: []byte{1}},
	}}

	malloryJoiner := keyPackageLeafToTreeSync(mallory.kp.LeafNode)
	bobJoiner := keyPackageLeafToTreeSync(bob.kp.LeafNode)

	cases := []struct {
		name      string
		proposals []*Proposal
		joiner    *treesync.LeafNodeData
		wantErr   bool
	}{
		{"one ExternalInit", []*Proposal{extInit}, malloryJoiner, false},
		{"Remove of the joiner's own prior leaf", []*Proposal{removeBob, extInit}, bobJoiner, false},
		{"Remove of another member's leaf", []*Proposal{removeBob, extInit}, malloryJoiner, true},
		{"Remove of a leaf outside the tree", []*Proposal{removeOutside, extInit}, bobJoiner, true},
		{"two Remove proposals", []*Proposal{removeBob, removeBob, extInit}, bobJoiner, true},
		{"PreSharedKey with a valid nonce", []*Proposal{psk, extInit}, malloryJoiner, false},
		{"PreSharedKey with a short nonce", []*Proposal{pskShortNonce, extInit}, malloryJoiner, true},
		{"duplicate PreSharedKey ID", []*Proposal{psk, psk, extInit}, malloryJoiner, true},
		{"no ExternalInit", []*Proposal{}, malloryJoiner, true},
		{"two ExternalInit", []*Proposal{extInit, extInit}, malloryJoiner, true},
		{"Add", []*Proposal{add, extInit}, malloryJoiner, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := pf.validateExternalCommitProposals(tc.proposals, tc.joiner)
			if !tc.wantErr {
				if err != nil {
					t.Fatalf("validateExternalCommitProposals: %v, want nil", err)
				}
				return
			}
			if !errors.Is(err, ErrInvalidProposal) {
				t.Fatalf("validateExternalCommitProposals: err = %v, want ErrInvalidProposal", err)
			}
		})
	}
}

// TestSameCredentialIdentity checks the rule that matches a Remove with the joiner.
// Only the credential identifies a participant. An empty identity never matches.
func TestSameCredentialIdentity(t *testing.T) {
	basic := credentials.NewBasicCredentialFromString
	x509Cred := func(certs ...[]byte) *credentials.Credential { return credentials.NewX509Credential(certs) }

	cases := []struct {
		name string
		a, b *credentials.Credential
		want bool
	}{
		{"same basic identity", basic("bob"), basic("bob"), true},
		{"different basic identity", basic("bob"), basic("mallory"), false},
		{"empty basic identity", basic(""), basic(""), false},
		{"nil credential", nil, basic("bob"), false},
		{"basic against X509", basic("bob"), x509Cred([]byte{1, 2, 3}), false},
		{"same X509 certificate chain", x509Cred([]byte{1, 2, 3}), x509Cred([]byte{1, 2, 3}), true},
		{"different X509 certificate chain", x509Cred([]byte{1, 2, 3}), x509Cred([]byte{4, 5, 6}), false},
		{"empty X509 certificate chain", x509Cred(), x509Cred(), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := sameCredentialIdentity(tc.a, tc.b); got != tc.want {
				t.Fatalf("sameCredentialIdentity = %v, want %v", got, tc.want)
			}
		})
	}
}

// TestExternalCommit_RejectsTamperedRatchetTree verifies that ExternalCommit
// validates the ratchet_tree extension (RFC 9420 §12.4.3.2, same integrity
// checklist as Welcome join per §12.4.3.1) instead of trusting it blindly.
//
// Before this check existed, ExternalCommit parsed the ratchet_tree extension
// and used it directly with no tree_hash verification at all — a forged tree
// in GroupInfo.extensions would have been silently accepted.
func TestExternalCommit_RejectsTamperedRatchetTree(t *testing.T) {
	aliceGroup, bobGroup, alice, bob := makeTwoMemberGroups(t)

	// Force a real UpdatePath (the first Add-only commit in makeTwoMemberGroups
	// has LeafCount()==1 beforehand, so it omits the path and leaves root
	// blank). With 2 members present, a commit with no proposals must include one,
	// populating the root's parent-hash chain — matching what a real,
	// multi-epoch group looks like when a new member arrives via ExternalCommit.
	// bob refreshes his own leaf through that path; an Update sent by value is invalid.
	sc, err := bobGroup.Commit(bob.sigPriv, bob.sigPub, nil)
	if err != nil {
		t.Fatalf("Commit(bob path-only): %v", err)
	}
	if err := bobGroup.MergeCommit(sc); err != nil {
		t.Fatalf("MergeCommit(bob): %v", err)
	}
	if err := aliceGroup.ProcessReceivedCommit(sc.authenticatedContent, treesync.LeafIndex(bobGroup.ownLeafIndex), aliceGroup.myLeafEncryptionKey); err != nil {
		t.Fatalf("alice ProcessReceivedCommit(bob self-update): %v", err)
	}

	groupInfo, err := aliceGroup.GetGroupInfo(alice.sigPriv)
	if err != nil {
		t.Fatalf("GetGroupInfo: %v", err)
	}

	charlie := newTestUser(t, "charlie-tamper")

	// Sanity check: an untampered GroupInfo must still work.
	if _, _, err := ExternalCommit(groupInfo, aliceGroup.cipherSuite, charlie.sigPriv, charlie.sigPub, nil, charlie.kp.LeafNode.Credential); err != nil {
		t.Fatalf("ExternalCommit with a genuine tree should succeed, got: %v", err)
	}

	// Tamper with the serialized ratchet_tree extension: flip a byte in a
	// leaf's encryption key. This changes the tree's computed tree_hash while
	// GroupContext.TreeHash (signed, untouched) still reflects the original.
	for i, ext := range groupInfo.Extensions {
		if ext.Type != extensions.ExtensionTypeRatchetTree {
			continue
		}
		tree, err := treesync.UnmarshalTreeFromExtension(ext.Data, groupInfo.GroupContext.CipherSuite)
		if err != nil {
			t.Fatalf("UnmarshalTreeFromExtension: %v", err)
		}
		leaf := tree.GetLeaf(0)
		if leaf == nil || leaf.LeafData == nil || len(leaf.LeafData.EncryptionKey) == 0 {
			t.Fatalf("leaf 0 has no encryption key to tamper with")
		}
		tampered := append([]byte(nil), leaf.LeafData.EncryptionKey...)
		tampered[0] ^= 0xFF
		leaf.LeafData.EncryptionKey = tampered
		if err := tree.SetLeaf(0, *leaf.LeafData); err != nil {
			t.Fatalf("SetLeaf(0) with tampered key: %v", err)
		}
		groupInfo.Extensions[i].Data = tree.MarshalTreeRFC()
	}

	if _, _, err := ExternalCommit(groupInfo, aliceGroup.cipherSuite, charlie.sigPriv, charlie.sigPub, nil, charlie.kp.LeafNode.Credential); err == nil {
		t.Fatal("ExternalCommit should reject a tampered ratchet_tree extension, but it succeeded")
	}
}

var errResyncRefused = errors.New("resync refused by application policy")

func refuseResync(_, _ *credentials.Credential) error {
	return errResyncRefused
}

// TestExternalResyncPolicyReceivesCredentialsAndCanRefuse checks that the policy receives the existing
// credential followed by the joiner's, that its refusal is an ErrInvalidProposal wrapping its error, and that a
// nil policy accepts the resync again.
func TestExternalResyncPolicyReceivesCredentialsAndCanRefuse(t *testing.T) {
	existing := credentials.NewBasicCredentialFromString("member")
	joiner := *existing
	g := &Group{}
	g.SetExternalResyncPolicy(func(gotExisting, gotJoiner *credentials.Credential) error {
		if gotExisting != existing || gotJoiner != &joiner {
			t.Error("policy did not receive the existing credential followed by the joining credential")
		}
		return errResyncRefused
	})

	filter := &ProposalFilter{resyncPolicy: g.externalResyncPolicy}
	err := filter.validateExternalResync(0, existing, &joiner)
	if !errors.Is(err, ErrInvalidProposal) || !errors.Is(err, errResyncRefused) {
		t.Fatalf("validation returned %v, want ErrInvalidProposal wrapping the policy error", err)
	}

	g.SetExternalResyncPolicy(nil)
	filter.resyncPolicy = g.externalResyncPolicy
	if err := filter.validateExternalResync(0, existing, &joiner); err != nil {
		t.Fatalf("validation with the policy cleared: %v", err)
	}
}

// TestExternalResyncChecksIdentityBeforeThePolicy checks that a joiner with another identity is refused before
// the policy runs.
func TestExternalResyncChecksIdentityBeforeThePolicy(t *testing.T) {
	filter := &ProposalFilter{resyncPolicy: func(_, _ *credentials.Credential) error {
		t.Error("policy ran for different participant identities")
		return nil
	}}
	existing := credentials.NewBasicCredentialFromString("alice")
	joiner := credentials.NewBasicCredentialFromString("carol")
	if err := filter.validateExternalResync(0, existing, joiner); !errors.Is(err, ErrInvalidProposal) {
		t.Fatalf("validation returned %v, want ErrInvalidProposal", err)
	}
}

// TestExternalCommitValidationConsultsTheResyncPolicy checks that the validation of an external commit's
// proposal list consults the policy for its Remove.
func TestExternalCommitValidationConsultsTheResyncPolicy(t *testing.T) {
	g, _ := newSingleMemberGroup(t, "alice")
	g.SetExternalResyncPolicy(refuseResync)
	idx := g.ownLeafIndex
	leaf := g.ratchetTree.GetLeaf(treesync.LeafIndex(idx))
	filter := NewProposalFilter(g.groupContext, idx, g.members, g.cipherSuite, g.ratchetTree)
	filter.resyncPolicy = g.externalResyncPolicy

	err := filter.validateExternalCommitProposals([]*Proposal{NewRemoveProposal(idx)}, leaf.LeafData)
	if !errors.Is(err, errResyncRefused) {
		t.Fatalf("proposal validation returned %v, want the configured policy error", err)
	}
}

// TestWithExternalResyncPolicySetsThePolicyOfNewGroups checks that the group option gives the policy to the
// groups NewGroup and NewGroupFromReInit create.
func TestWithExternalResyncPolicySetsThePolicyOfNewGroups(t *testing.T) {
	assertRefuses := func(t *testing.T, g *Group) {
		t.Helper()
		if g.externalResyncPolicy == nil {
			t.Fatal("the group has no external resync policy")
		}
		if err := g.externalResyncPolicy(nil, nil); !errors.Is(err, errResyncRefused) {
			t.Fatalf("policy returned %v, want the one given with WithExternalResyncPolicy", err)
		}
	}
	t.Run("NewGroup", func(t *testing.T) {
		groupID, kp, kpPriv := mustNewGroupInputs(t)
		g, err := NewGroup(groupID, ciphersuite.MLS128DHKEMP256, kp, kpPriv, WithExternalResyncPolicy(refuseResync))
		if err != nil {
			t.Fatalf("NewGroup: %v", err)
		}
		assertRefuses(t, g)
	})
	t.Run("NewGroupFromReInit", func(t *testing.T) {
		kp, priv := makeSingleKP(t)
		resumptionSecret := ciphersuite.NewSecret(bytes.Repeat([]byte{0xAB}, 32))
		g, err := NewGroupFromReInit(makeReInitProposal([]byte("reinit-group-id")), resumptionSecret, []byte("old-group-id"), 0, kp, priv,
			WithExternalResyncPolicy(refuseResync))
		if err != nil {
			t.Fatalf("NewGroupFromReInit: %v", err)
		}
		assertRefuses(t, g)
	})
}

// TestReceivedExternalCommitIsRefusedByTheGroupPolicy checks the whole path: a member that set a policy refuses
// a received external commit that replaces bob under his identity, which RFC 9420 §12.4.3.2 alone accepts. The
// commit fails with the policy's error and the group is left as it was.
func TestReceivedExternalCommitIsRefusedByTheGroupPolicy(t *testing.T) {
	aliceGroup, bobGroup, alice, bob := makeTwoMemberGroups(t)
	aliceGroup.SetExternalResyncPolicy(refuseResync)
	resync := newTestUser(t, "bob")
	bobLeaf := bobGroup.ownLeafIndex
	before := captureExternalCommitTestState(aliceGroup)

	staged := newExternalCommitTestCommit(t, aliceGroup, alice, resync, &bobLeaf)
	err := aliceGroup.ProcessReceivedCommit(staged.authenticatedContent, treesync.LeafIndex(0), aliceGroup.myLeafEncryptionKey)
	if !errors.Is(err, ErrInvalidProposal) || !errors.Is(err, errResyncRefused) {
		t.Fatalf("resync refused by the policy: err = %v, want ErrInvalidProposal wrapping the policy error", err)
	}
	assertExternalCommitStateUnchanged(t, aliceGroup, before)
	if !groupHasBasicIdentity(aliceGroup, bob) {
		t.Fatal("bob's leaf was removed although the policy refused the resync")
	}
}

// TestReceivedExternalCommitPassesTheRemovedAndJoinerCredentials checks that, for a received external commit,
// the policy gets the credential of the removed leaf and then the joiner's. bob resyncs with a renewed X.509
// certificate, so the two credentials differ.
func TestReceivedExternalCommitPassesTheRemovedAndJoinerCredentials(t *testing.T) {
	aliceGroup, bobGroup, alice, bob := newCredentialBindingTestGroups(t)
	var gotRemoved, gotJoiner *credentials.Credential
	aliceGroup.SetExternalResyncPolicy(func(removed, joiner *credentials.Credential) error {
		gotRemoved, gotJoiner = removed, joiner
		return nil
	})
	renewedKey := newCredentialBindingTestKey(t)
	renewed := newCredentialBindingTestUser(t, renewedKey, renewedKey)
	bobLeaf := bobGroup.ownLeafIndex

	staged := newExternalCommitTestCommit(t, aliceGroup, alice, renewed, &bobLeaf)
	if err := aliceGroup.ProcessReceivedCommit(staged.authenticatedContent, treesync.LeafIndex(0), aliceGroup.myLeafEncryptionKey); err != nil {
		t.Fatalf("resync accepted by the policy: %v", err)
	}
	if sameCredentialBytes(bob.kp.LeafNode.Credential, renewed.kp.LeafNode.Credential) {
		t.Fatal("test setup: the renewed certificate equals bob's")
	}
	if !sameCredentialBytes(gotRemoved, bob.kp.LeafNode.Credential) {
		t.Error("the first credential is not the one of bob's leaf")
	}
	if !sameCredentialBytes(gotJoiner, renewed.kp.LeafNode.Credential) {
		t.Error("the second credential is not the joiner's")
	}
}

// sameCredentialBytes reports whether a and b are both set and encode the same credential.
func sameCredentialBytes(a, b *credentials.Credential) bool {
	return a != nil && b != nil && bytes.Equal(a.Marshal(), b.Marshal())
}

package group

import (
	"bytes"
	"errors"
	"reflect"
	"testing"

	"github.com/thomas-vilte/mls-go/ciphersuite"
	"github.com/thomas-vilte/mls-go/credentials"
	"github.com/thomas-vilte/mls-go/treesync"
)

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
	if reflect.DeepEqual(bob.kp.LeafNode.Credential, renewed.kp.LeafNode.Credential) {
		t.Fatal("test setup: the renewed certificate equals bob's")
	}
	if !reflect.DeepEqual(gotRemoved, bob.kp.LeafNode.Credential) {
		t.Error("the first credential is not the one of bob's leaf")
	}
	if !reflect.DeepEqual(gotJoiner, renewed.kp.LeafNode.Credential) {
		t.Error("the second credential is not the joiner's")
	}
}

package group

import (
	"bytes"
	"errors"
	"testing"

	"github.com/thomas-vilte/mls-go/ciphersuite"
	"github.com/thomas-vilte/mls-go/keypackages"
	"github.com/thomas-vilte/mls-go/schedule"
)

// branchForWelcome branches a two-member group into a subgroup of alice and bob, and returns the old group as
// the receiver sees it, the subgroup, and the users.
func branchForWelcome(t *testing.T) (receiver, subgroup *Group, alice, bob *testUser) {
	t.Helper()
	old, receiver, _, _ := makeTwoMemberGroups(t)
	alice, bob = newTestUser(t, "alice"), newTestUser(t, "bob")
	subgroup, err := Branch(old, alice.kp, alice.priv, []*keypackages.KeyPackage{bob.kp})
	if err != nil {
		t.Fatalf("Branch: %v", err)
	}
	return receiver, subgroup, alice, bob
}

// TestBranchWelcomeRefusesMemberOutsideOldGroup checks that a branch Welcome is refused when a member of the
// subgroup is not a member of the old group (RFC 9420 §11.3).
func TestBranchWelcomeRefusesMemberOutsideOldGroup(t *testing.T) {
	receiver, subgroup, alice, bob := branchForWelcome(t)
	welcome := resumptionWelcome(t, subgroup, alice, bob, true)
	psks := resumptionPSKs(receiver)

	rc := NewResumptionContext(receiver)
	if _, err := JoinFromWelcomeWithOptions(t.Context(), welcome, bob.kp, bob.priv, psks, resumptionResolver(rc)); err != nil {
		t.Fatalf("join with the old group's members: %v", err)
	}

	withoutBob := *rc
	withoutBob.Members = nil
	for _, m := range rc.Members {
		if !sameCredentialIdentity(m, bob.kp.LeafNode.Credential) {
			withoutBob.Members = append(withoutBob.Members, m)
		}
	}
	if len(withoutBob.Members) == len(rc.Members) {
		t.Fatal("bob is not a member of the old group context")
	}
	if _, err := JoinFromWelcomeWithOptions(t.Context(), welcome, bob.kp, bob.priv, psks, resumptionResolver(&withoutBob)); !errors.Is(err, ErrWelcomeInvalidPSK) {
		t.Fatalf("join with a subgroup member outside the old group: got %v, want ErrWelcomeInvalidPSK", err)
	}
}

// TestBranchWelcomeRefusesDifferentParameters checks that a branch Welcome is refused when the subgroup's
// cipher suite or protocol version differs from the old group's (RFC 9420 §11.3).
func TestBranchWelcomeRefusesDifferentParameters(t *testing.T) {
	receiver, subgroup, alice, bob := branchForWelcome(t)
	welcome := resumptionWelcome(t, subgroup, alice, bob, true)
	psks := resumptionPSKs(receiver)
	rc := NewResumptionContext(receiver)

	otherSuite := *rc
	otherSuite.CipherSuite = ciphersuite.MLS128DHKEMX25519
	if otherSuite.CipherSuite == rc.CipherSuite {
		otherSuite.CipherSuite = ciphersuite.MLS128DHKEMP256
	}
	otherVersion := *rc
	otherVersion.Version = rc.Version + 1

	for name, c := range map[string]*ResumptionContext{"cipher suite": &otherSuite, "version": &otherVersion} {
		if _, err := JoinFromWelcomeWithOptions(t.Context(), welcome, bob.kp, bob.priv, psks, resumptionResolver(c)); !errors.Is(err, ErrWelcomeInvalidPSK) {
			t.Errorf("join with a different %s: got %v, want ErrWelcomeInvalidPSK", name, err)
		}
	}
}

// TestBranchWelcomeForLaterEpochIsRefused checks that a Welcome that carries a branch PSK is refused when its
// GroupInfo is not for epoch 1 (RFC 9420 §12.4.3.1).
func TestBranchWelcomeForLaterEpochIsRefused(t *testing.T) {
	receiver, subgroup, alice, bob := branchForWelcome(t)

	first, err := subgroup.Commit(alice.sigPriv, alice.sigPub, nil)
	if err != nil {
		t.Fatalf("first Commit: %v", err)
	}
	branchPSKs, branchSecret := first.PskIDs(), first.RawPskSecret()
	if err := subgroup.MergeCommit(first); err != nil {
		t.Fatalf("MergeCommit(first): %v", err)
	}
	second, err := subgroup.Commit(alice.sigPriv, alice.sigPub, nil)
	if err != nil {
		t.Fatalf("second Commit: %v", err)
	}
	joinerSecret := second.JoinerSecret()
	if err := subgroup.MergeCommit(second); err != nil {
		t.Fatalf("MergeCommit(second): %v", err)
	}
	if got := subgroup.Epoch().AsUint64(); got != 2 {
		t.Fatalf("subgroup epoch = %d, want 2", got)
	}
	// A Welcome for epoch 2 that still names the branch PSK of the first Commit.
	welcome, err := subgroup.CreateWelcomeWithOpts([]*keypackages.KeyPackage{bob.kp}, alice.sigPriv,
		WithJoinerSecret(joinerSecret),
		WithPSKIDs(branchPSKs),
		WithPSKSecret(branchSecret),
		WithStagedCommit(second),
		WithGroupInfoOptions(WithRatchetTree(true)))
	if err != nil {
		t.Fatalf("CreateWelcomeWithOpts: %v", err)
	}
	_, err = JoinFromWelcomeWithOptions(t.Context(), welcome, bob.kp, bob.priv, resumptionPSKs(receiver),
		resumptionResolver(NewResumptionContext(receiver)))
	if !errors.Is(err, ErrWelcomeInvalidPSK) {
		t.Fatalf("join an epoch 2 Welcome with a branch PSK: got %v, want ErrWelcomeInvalidPSK", err)
	}
}

// TestStandalonePSKProposalRefusesOperationUsage checks that a PreSharedKey proposal sent on its own is refused
// when it names a resumption PSK with usage reinit or branch, which belong to their operation's first Commit
// (RFC 9420 §11.2, §11.3), and accepted with usage application.
func TestStandalonePSKProposalRefusesOperationUsage(t *testing.T) {
	cs := ciphersuite.MLS128DHKEMP256
	nonce := bytes.Repeat([]byte{0x01}, cs.HashLength())
	for _, tc := range []struct {
		usage   schedule.ResumptionPSKUsage
		wantErr bool
	}{
		{schedule.ResumptionUsageApplication, false},
		{schedule.ResumptionUsageReinit, true},
		{schedule.ResumptionUsageBranch, true},
	} {
		p := NewResumptionPSKProposal([]byte("old-group"), 3, nonce)
		p.PreSharedKey.PskID.Usage = uint8(tc.usage)
		err := validateStandalonePSKProposal(p.PreSharedKey, cs)
		if tc.wantErr && !errors.Is(err, ErrInvalidProposal) {
			t.Errorf("usage %d: got %v, want ErrInvalidProposal", tc.usage, err)
		}
		if !tc.wantErr && err != nil {
			t.Errorf("usage %d: unexpected error %v", tc.usage, err)
		}
	}
}

// TestPSKProposalRefusesMismatchedPSKType checks that a PreSharedKey proposal whose outer psktype differs from
// its PreSharedKeyID's is refused, since the wire carries one and validation reads the other.
func TestPSKProposalRefusesMismatchedPSKType(t *testing.T) {
	p := NewResumptionPSKProposal([]byte("old-group"), 3, bytes.Repeat([]byte{0x01}, 32))
	if err := validatePreSharedKeyProposal(p.PreSharedKey); err != nil {
		t.Fatalf("matching psktype: %v", err)
	}
	p.PreSharedKey.PskType = 1
	if err := validatePreSharedKeyProposal(p.PreSharedKey); !errors.Is(err, ErrInvalidProposal) {
		t.Fatalf("mismatched psktype: got %v, want ErrInvalidProposal", err)
	}
}

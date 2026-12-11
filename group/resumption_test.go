package group

import (
	"bytes"
	"errors"
	"testing"

	"github.com/thomas-vilte/mls-go/ciphersuite"
	"github.com/thomas-vilte/mls-go/credentials"
	"github.com/thomas-vilte/mls-go/keypackages"
	"github.com/thomas-vilte/mls-go/schedule"
)

// TestBeginBranchQueuesInitialResumptionPSK checks that a new group with a chosen ID
// can branch and include exactly one branch PSK in its first Commit.
func TestBeginBranchQueuesInitialResumptionPSK(t *testing.T) {
	aliceGroup, _, alice, _ := makeTwoMemberGroups(t)
	charlie := newTestUser(t, "charlie-begin-branch")

	sub, err := NewGroup(NewGroupID([]byte("chosen-branch-id")), aliceGroup.cipherSuite, alice.kp, alice.priv)
	if err != nil {
		t.Fatalf("NewGroup: %v", err)
	}
	if err := sub.BeginBranch(aliceGroup); err != nil {
		t.Fatalf("BeginBranch: %v", err)
	}
	if err := sub.BeginBranch(aliceGroup); err == nil {
		t.Fatal("BeginBranch accepted a second call")
	}
	if _, err := sub.AddMember(charlie.kp); err != nil {
		t.Fatalf("AddMember: %v", err)
	}
	sc, err := sub.Commit(alice.sigPriv, alice.sigPub, nil)
	if err != nil {
		t.Fatalf("first Commit of the branch: %v", err)
	}
	ids := sc.PskIDs()
	if len(ids) != 1 || ids[0].Usage != uint8(schedule.ResumptionUsageBranch) ||
		!bytes.Equal(ids[0].PskGroupID, aliceGroup.ID().AsSlice()) || ids[0].PskEpoch != aliceGroup.Epoch().AsUint64() {
		t.Fatalf("first Commit PSK IDs = %+v, want one branch PSK for the old group", ids)
	}
}

// TestBeginBranchRejectsIncompatibleGroup checks that a branch starts at epoch 0 with the old suite.
func TestBeginBranchRejectsIncompatibleGroup(t *testing.T) {
	aliceGroup, _, _, _ := makeTwoMemberGroups(t)
	if err := aliceGroup.BeginBranch(aliceGroup); err == nil {
		t.Fatal("BeginBranch accepted a group past epoch 0")
	}
	cs := ciphersuite.MLS128DHKEMX25519
	cred, _, err := credentials.GenerateCredentialWithKeyForCS([]byte("other-suite"), cs)
	if err != nil {
		t.Fatal(err)
	}
	kp, priv, err := keypackages.Generate(cred, cs)
	if err != nil {
		t.Fatal(err)
	}
	sub, err := NewGroup(NewGroupID([]byte("other-suite-branch")), cs, kp, priv)
	if err != nil {
		t.Fatal(err)
	}
	if err := sub.BeginBranch(aliceGroup); err == nil {
		t.Fatal("BeginBranch accepted a different cipher suite")
	}
}

func TestBeginBranchRejectsPendingCommit(t *testing.T) {
	old, _, alice, _ := makeTwoMemberGroups(t)
	sub, err := NewGroup(NewGroupID([]byte("pending-commit-branch")), old.cipherSuite, alice.kp, alice.priv)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sub.Commit(alice.sigPriv, alice.sigPub, nil); err != nil {
		t.Fatal(err)
	}
	if err := sub.BeginBranch(old); !errors.Is(err, ErrGroupNotOperational) {
		t.Fatalf("BeginBranch with a pending commit: got %v, want %v", err, ErrGroupNotOperational)
	}
}

func TestBeginBranchRejectsOldGroupID(t *testing.T) {
	old, _, alice, _ := makeTwoMemberGroups(t)
	sub, err := NewGroup(NewGroupID(old.ID().AsSlice()), old.cipherSuite, alice.kp, alice.priv)
	if err != nil {
		t.Fatal(err)
	}
	if err := sub.BeginBranch(old); err == nil {
		t.Fatal("BeginBranch accepted the old group ID")
	}
}

// TestBranchDoesNotAliasResumptionSecret checks that Branch gives the branch group its own copy of the
// old group's resumption secret. LoadPsk keeps the slice it is given, so a branch that cached the live slice
// would share bytes with the epoch secrets of the old group. Erasing those secrets (EpochSecrets().Zero, or a
// caller that scrubs them) would then silently change the PSK used by the branch's first commit. Branch keeps
// its own copy, as the other resumption-secret caches do.
func TestBranchDoesNotAliasResumptionSecret(t *testing.T) {
	cred, _, err := credentials.GenerateCredentialWithKey([]byte("Alice"))
	if err != nil {
		t.Fatalf("GenerateCredentialWithKey: %v", err)
	}
	kp, kpPriv, err := keypackages.Generate(cred, keypackages.MLS128DHKEMP256)
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	groupID, _ := NewGroupIDRandom()
	oldGroup, err := NewGroup(groupID, ciphersuite.MLS128DHKEMP256, kp, kpPriv)
	if err != nil {
		t.Fatalf("NewGroup: %v", err)
	}

	branchCred, _, err := credentials.GenerateCredentialWithKey([]byte("Alice-branch"))
	if err != nil {
		t.Fatalf("GenerateCredentialWithKey(branch): %v", err)
	}
	branchKP, branchPriv, err := keypackages.Generate(branchCred, keypackages.MLS128DHKEMP256)
	if err != nil {
		t.Fatalf("Generate(branch): %v", err)
	}
	branch, err := Branch(oldGroup, branchKP, branchPriv, nil)
	if err != nil {
		t.Fatalf("Branch: %v", err)
	}

	key := ResumptionPskCacheKey(oldGroup.groupID.AsSlice(), oldGroup.epoch.AsUint64())
	want, ok := branch.resumptionPsk(key)
	if !ok || len(want) == 0 {
		t.Fatalf("branch has no cached resumption PSK under its branch key")
	}
	saved := append([]byte(nil), want...)

	// Erase the old epoch's resumption secret in place, as EpochSecrets().Zero does.
	oldGroup.epochSecrets.ResumptionSecret.SecureZero()

	got, _ := branch.resumptionPsk(key)
	if !bytes.Equal(got, saved) {
		t.Fatalf("branch PSK changed to %x after the old group's resumption secret was erased; the branch must keep its own copy", got)
	}
}

func resumptionWelcome(t *testing.T, creator *Group, signer, joiner *testUser, includeTree bool) *Welcome {
	t.Helper()
	staged, err := creator.Commit(signer.sigPriv, signer.sigPub, nil)
	if err != nil {
		t.Fatalf("Commit: %v", err)
	}
	joinerSecret := staged.JoinerSecret()
	if err := creator.MergeCommit(staged); err != nil {
		t.Fatalf("MergeCommit: %v", err)
	}
	welcome, err := creator.CreateWelcomeWithOpts([]*keypackages.KeyPackage{joiner.kp}, signer.sigPriv,
		WithJoinerSecret(joinerSecret),
		WithPSKIDs(staged.PskIDs()),
		WithPSKSecret(staged.RawPskSecret()),
		WithStagedCommit(staged),
		WithGroupInfoOptions(WithRatchetTree(includeTree)))
	if err != nil {
		t.Fatalf("CreateWelcomeWithOpts: %v", err)
	}
	return welcome
}

func resumptionPSKs(g *Group) map[string][]byte {
	return map[string][]byte{
		ResumptionPskCacheKey(g.ID().AsSlice(), g.Epoch().AsUint64()): g.EpochSecrets().ResumptionSecret.AsSlice(),
	}
}

func resumptionResolver(rc *ResumptionContext) JoinOption {
	return WithResumptionContext(func([]byte, uint64, schedule.ResumptionPSKUsage) (*ResumptionContext, error) {
		return rc, nil
	})
}

// TestBranchWelcomeRequiresResumptionContext checks that a branch Welcome is accepted
// with the matching old group context and refused when the context is missing.
func TestBranchWelcomeRequiresResumptionContext(t *testing.T) {
	old, receiver, _, _ := makeTwoMemberGroups(t)
	alice, bob := newTestUser(t, "alice"), newTestUser(t, "bob")
	subgroup, err := Branch(old, alice.kp, alice.priv, []*keypackages.KeyPackage{bob.kp})
	if err != nil {
		t.Fatalf("Branch: %v", err)
	}
	welcome := resumptionWelcome(t, subgroup, alice, bob, true)
	psks := resumptionPSKs(receiver)
	if _, err := JoinFromWelcome(welcome, bob.kp, bob.priv, psks); !errors.Is(err, ErrWelcomeInvalidPSK) {
		t.Fatalf("JoinFromWelcome without a resumption context: got %v, want ErrWelcomeInvalidPSK", err)
	}
	joined, err := JoinFromWelcomeWithOptions(t.Context(), welcome, bob.kp, bob.priv, psks,
		resumptionResolver(NewResumptionContext(receiver)))
	if err != nil {
		t.Fatalf("JoinFromWelcomeWithOptions: %v", err)
	}
	if got := joined.Epoch().AsUint64(); got != 1 {
		t.Errorf("subgroup epoch = %d, want 1", got)
	}
}

// TestBranchWelcomeWithExternalRatchetTree checks that validation needs the subgroup's
// authenticated tree and also accepts it when the caller supplies it out of band.
func TestBranchWelcomeWithExternalRatchetTree(t *testing.T) {
	old, receiver, _, _ := makeTwoMemberGroups(t)
	alice, bob := newTestUser(t, "alice"), newTestUser(t, "bob")
	subgroup, err := Branch(old, alice.kp, alice.priv, []*keypackages.KeyPackage{bob.kp})
	if err != nil {
		t.Fatalf("Branch: %v", err)
	}
	welcome := resumptionWelcome(t, subgroup, alice, bob, false)
	psks := resumptionPSKs(receiver)
	rc := NewResumptionContext(receiver)

	join := func(opts ...JoinOption) error {
		_, err := JoinFromWelcomeWithOptions(t.Context(), welcome, bob.kp, bob.priv, psks, opts...)
		return err
	}
	if err := join(resumptionResolver(rc)); !errors.Is(err, ErrWelcomeInvalidPSK) {
		t.Fatalf("join without a ratchet tree: got %v, want ErrWelcomeInvalidPSK", err)
	}
	if err := join(resumptionResolver(rc), WithExternalRatchetTree(old.MarshalRatchetTreeRFC())); err == nil {
		t.Fatal("joined with the old group's tree")
	}
	tree := WithExternalRatchetTree(subgroup.MarshalRatchetTreeRFC())
	if err := join(resumptionResolver(rc), tree); err != nil {
		t.Fatalf("join with the subgroup's ratchet tree: %v", err)
	}

	otherEpoch := *rc
	otherEpoch.Epoch++
	if err := join(resumptionResolver(&otherEpoch), tree); !errors.Is(err, ErrWelcomeInvalidPSK) {
		t.Fatalf("join with a different old epoch: got %v, want ErrWelcomeInvalidPSK", err)
	}
	unavailable := errors.New("resumption context unavailable")
	err = join(tree, WithResumptionContext(func([]byte, uint64, schedule.ResumptionPSKUsage) (*ResumptionContext, error) {
		return nil, unavailable
	}))
	if !errors.Is(err, ErrWelcomeInvalidPSK) || !errors.Is(err, unavailable) {
		t.Fatalf("join with failing resolver: got %v, want both ErrWelcomeInvalidPSK and the resolver error", err)
	}
}

// TestReInitWelcomeMatchesResumptionContext checks that the successor group's
// parameters and identities agree with the ReInit and members of the old group.
func TestReInitWelcomeMatchesResumptionContext(t *testing.T) {
	old, receiver, _, _ := makeTwoMemberGroups(t)
	alice, bob := newTestUser(t, "alice"), newTestUser(t, "bob")
	id, err := NewGroupIDRandom()
	if err != nil {
		t.Fatalf("NewGroupIDRandom: %v", err)
	}
	reinit := makeReInitProposal(id.AsSlice())
	successor, err := NewGroupFromReInit(reinit, old.EpochSecrets().ResumptionSecret.Clone(),
		old.ID().AsSlice(), old.Epoch().AsUint64(), alice.kp, alice.priv)
	if err != nil {
		t.Fatalf("NewGroupFromReInit: %v", err)
	}
	if _, err := successor.AddMember(bob.kp); err != nil {
		t.Fatalf("AddMember: %v", err)
	}
	welcome := resumptionWelcome(t, successor, alice, bob, true)
	psks := resumptionPSKs(receiver)
	rc := NewResumptionContext(receiver)
	rc.ReInit = reinit
	join := func(c *ResumptionContext, opts ...JoinOption) error {
		opts = append(opts, resumptionResolver(c))
		_, err := JoinFromWelcomeWithOptions(t.Context(), welcome, bob.kp, bob.priv, psks, opts...)
		return err
	}
	if err := join(rc); err != nil {
		t.Fatalf("join with matching resumption context: %v", err)
	}
	wrongParameters := *rc
	wrongParameters.ReInit = makeReInitProposal([]byte("different group"))
	if err := join(&wrongParameters); !errors.Is(err, ErrWelcomeInvalidPSK) {
		t.Fatalf("join with different ReInit parameters: got %v, want ErrWelcomeInvalidPSK", err)
	}
	differentIdentity := *rc
	carol := newTestUser(t, "carol")
	differentIdentity.Members = []*credentials.Credential{alice.kp.LeafNode.Credential, carol.kp.LeafNode.Credential}
	if err := join(&differentIdentity); !errors.Is(err, ErrWelcomeInvalidPSK) {
		t.Fatalf("join without a matching old member: got %v, want ErrWelcomeInvalidPSK", err)
	}
	equivalent := WithIdentityEquivalence(func(a, b *credentials.Credential) bool {
		return sameCredentialIdentity(a, b) ||
			(sameCredentialIdentity(a, carol.kp.LeafNode.Credential) && sameCredentialIdentity(b, bob.kp.LeafNode.Credential))
	})
	if err := join(&differentIdentity, equivalent); err != nil {
		t.Fatalf("join with an application-defined equivalent identity: %v", err)
	}
}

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

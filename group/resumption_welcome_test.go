package group

import (
	"errors"
	"testing"

	"github.com/thomas-vilte/mls-go/credentials"
	"github.com/thomas-vilte/mls-go/keypackages"
	"github.com/thomas-vilte/mls-go/schedule"
)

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

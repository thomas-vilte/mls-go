package group

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/thomas-vilte/mls-go/ciphersuite"
	"github.com/thomas-vilte/mls-go/credentials"
	"github.com/thomas-vilte/mls-go/keypackages"
	"github.com/thomas-vilte/mls-go/treesync"
)

// RFC 9420 §5.3.1 asks for a member's new credential to be validated, and checked as a successor of the
// old one, when an Update proposal or the UpdatePath of a commit replaces it. The group's validator only
// ran for Adds, external senders and the external joiner (issue #229).

var errNotSuccessor = errors.New("not a successor under the application policy")

// successorPolicy rejects the identity "mallory" like admissionPolicy, and decides successors with allow.
// It records every pair it is asked about.
type successorPolicy struct {
	allow *bool
	pairs *[][2]string
}

func (successorPolicy) ValidateCredential(ctx context.Context, cred *credentials.Credential) error {
	return admissionPolicy{}.ValidateCredential(ctx, cred)
}

func (p successorPolicy) ValidateCredentialUpdate(_ context.Context, oldCred, newCred *credentials.Credential) error {
	*p.pairs = append(*p.pairs, [2]string{string(oldCred.Identity), string(newCred.Identity)})
	if !*p.allow {
		return errNotSuccessor
	}
	return nil
}

func newSuccessorPolicy(allowed bool) (policy successorPolicy, allow *bool, pairs *[][2]string) {
	allow = &allowed
	pairs = &[][2]string{}
	return successorPolicy{allow: allow, pairs: pairs}, allow, pairs
}

// updateWithCredential builds the Update proposal that g's member would send to replace its leaf with one
// that carries cred, signed with sig, as SelfUpdate does for the current credential. The proposal is not
// stored in g.
func updateWithCredential(t *testing.T, g *Group, sig *ciphersuite.SignaturePrivateKey, cred *credentials.Credential, source uint8) *Proposal {
	t.Helper()
	ld := g.ratchetTree.GetLeaf(treesync.LeafIndex(g.ownLeafIndex)).LeafData
	encPriv, err := g.cipherSuite.Curve().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	newLN := &treesync.LeafNodeData{
		EncryptionKey:   encPriv.PublicKey().Bytes(),
		SignatureKeyRaw: append([]byte(nil), ld.SigKeyBytes()...),
		Credential:      cred,
		Capabilities:    ld.Capabilities,
		Lifetime:        ld.Lifetime,
		LeafNodeSource:  source,
	}
	tbs := newLN.MarshalTBSWithContext(g.groupContext.GroupID.AsSlice(), uint32(g.ownLeafIndex))
	s, err := ciphersuite.SignWithLabel(sig, "LeafNodeTBS", tbs)
	if err != nil {
		t.Fatalf("SignWithLabel: %v", err)
	}
	return &Proposal{Type: ProposalTypeUpdate, Update: &UpdateProposal{LeafNode: &keypackages.LeafNode{
		EncryptionKey:     newLN.EncryptionKey,
		SignatureKeyBytes: append([]byte(nil), ld.SigKeyBytes()...),
		Credential:        cred,
		Capabilities:      treeSyncToKeyPackageCapabilities(ld.Capabilities),
		Lifetime:          treeSyncToKeyPackageLifetime(ld.Lifetime),
		Signature:         s.AsSlice(),
		LeafNodeSource:    source,
	}}}
}

// policyMembers is a group of alice, bob and carol, each with its signature key.
type policyMembers struct {
	alice, bob, carol          *Group
	aliceSig, bobSig, carolSig *ciphersuite.SignaturePrivateKey
}

// threePolicyMembers creates a group of alice (with opts), bob and carol, all in the same epoch.
func threePolicyMembers(t *testing.T, opts ...GroupOption) policyMembers {
	t.Helper()
	alice, aliceSig := newPolicyCreator(t, opts...)
	bob, bobSig := addPolicyMemberAndJoin(t, alice, aliceSig, "bob")
	_, kp, priv := newPolicyMember(t, "carol")
	if _, err := alice.AddMember(kp); err != nil {
		t.Fatalf("AddMember(carol): %v", err)
	}
	sc, err := alice.Commit(aliceSig, aliceSig.PublicKey(), nil)
	if err != nil {
		t.Fatalf("Commit(add carol): %v", err)
	}
	joinerSecret := sc.JoinerSecret()
	if err := alice.MergeCommit(sc); err != nil {
		t.Fatalf("MergeCommit(add carol): %v", err)
	}
	if err := bob.ProcessReceivedCommit(sc.AuthenticatedContent(), treesync.LeafIndex(alice.ownLeafIndex), bob.MyLeafEncryptionKey()); err != nil {
		t.Fatalf("bob processing carol's add: %v", err)
	}
	welcome, err := alice.CreateWelcomeWithOpts([]*keypackages.KeyPackage{kp}, aliceSig, WithJoinerSecret(joinerSecret), WithStagedCommit(sc))
	if err != nil {
		t.Fatalf("CreateWelcomeWithOpts(carol): %v", err)
	}
	carol, err := JoinFromWelcome(welcome, kp, priv, nil)
	if err != nil {
		t.Fatalf("JoinFromWelcome(carol): %v", err)
	}
	return policyMembers{alice: alice, bob: bob, carol: carol, aliceSig: aliceSig, bobSig: bobSig, carolSig: priv.GetSignaturePrivateKey()}
}

func memberIdentity(g *Group, idx LeafNodeIndex) string {
	m, ok := g.GetMember(idx)
	if !ok || m == nil || m.Credential == nil {
		return ""
	}
	return string(m.Credential.Identity)
}

// TestReceivedUpdateCredentialChange checks an Update proposal received from another member: an unchanged
// credential is not checked, and a new one is validated and checked as a successor before it is stored.
func TestReceivedUpdateCredentialChange(t *testing.T) {
	successor, _, _ := newSuccessorPolicy(true)
	refusing, _, _ := newSuccessorPolicy(false)
	for _, tc := range []struct {
		name      string
		validator CredentialValidator
		newIdent  string
		wantErr   error
		wantPairs [][2]string
	}{
		{"unchanged credential is not checked", refusing, "bob", nil, nil},
		{"default rule refuses another participant", admissionPolicy{}, "bob2", ErrCredentialNotSuccessor, nil},
		{"new credential refused by the validator", successor, rejectedIdentity, errNotAdmitted, nil},
		{"successor accepted by the application", successor, "bob2", nil, [][2]string{{"bob", "bob2"}}},
		{"successor refused by the application", refusing, "bob2", errNotSuccessor, [][2]string{{"bob", "bob2"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if sp, ok := tc.validator.(successorPolicy); ok {
				*sp.pairs = nil
			}
			alice, aliceSig := newPolicyCreator(t, WithCredentialValidator(tc.validator))
			bob, bobSig := addPolicyMemberAndJoin(t, alice, aliceSig, "bob")
			update := updateWithCredential(t, bob, bobSig, credentials.NewBasicCredential([]byte(tc.newIdent)), 2)

			err := alice.ProcessPublicMessage(memberProposalMessage(t, bob, bobSig, update))
			if tc.wantErr == nil {
				if err != nil {
					t.Fatalf("ProcessPublicMessage: %v", err)
				}
				if n := len(alice.StoredProposals()); n != 1 {
					t.Fatalf("accepted Update was not stored: %d stored proposals", n)
				}
			} else {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("ProcessPublicMessage error = %v, want %v", err, tc.wantErr)
				}
				if n := len(alice.StoredProposals()); n != 0 {
					t.Fatalf("refused Update was stored: %d stored proposals", n)
				}
			}
			if sp, ok := tc.validator.(successorPolicy); ok {
				if got := *sp.pairs; len(got) != len(tc.wantPairs) || (len(got) > 0 && got[0] != tc.wantPairs[0]) {
					t.Fatalf("successor check got %v, want %v", got, tc.wantPairs)
				}
			}
		})
	}
}

// TestUpdateLeafNodeSourceCheckedBeforeValidator checks that an Update proposal whose LeafNode is not of
// source update is refused as invalid before the validator sees its credential.
func TestUpdateLeafNodeSourceCheckedBeforeValidator(t *testing.T) {
	alice, aliceSig := newPolicyCreator(t)
	bob, bobSig := addPolicyMemberAndJoin(t, alice, aliceSig, "bob")
	alice.SetCredentialValidator(refuseAll{})
	update := updateWithCredential(t, bob, bobSig, credentials.NewBasicCredential([]byte("bob2")), 3)
	err := alice.ProcessPublicMessage(memberProposalMessage(t, bob, bobSig, update))
	if !errors.Is(err, ErrInvalidProposal) || errors.Is(err, errNotAdmitted) {
		t.Fatalf("ProcessPublicMessage error = %v, want ErrInvalidProposal before the validator", err)
	}
}

// TestCommittedUpdateCredentialChange checks that an Update with a new credential is checked again when a
// commit applies it, by the committer and by a member that receives the commit, and that the member list
// follows the new credential once it is applied.
func TestCommittedUpdateCredentialChange(t *testing.T) {
	t.Run("committer", func(t *testing.T) {
		policy, allow, _ := newSuccessorPolicy(true)
		alice, aliceSig := newPolicyCreator(t, WithCredentialValidator(policy))
		bob, bobSig := addPolicyMemberAndJoin(t, alice, aliceSig, "bob")
		update := updateWithCredential(t, bob, bobSig, credentials.NewBasicCredential([]byte("bob2")), 2)
		if err := alice.ProcessPublicMessage(memberProposalMessage(t, bob, bobSig, update)); err != nil {
			t.Fatalf("storing the Update: %v", err)
		}

		*allow = false
		before := alice.Epoch().AsUint64()
		if _, err := alice.Commit(aliceSig, aliceSig.PublicKey(), nil); !errors.Is(err, errNotSuccessor) {
			t.Fatalf("Commit error = %v, want errNotSuccessor", err)
		}
		if got := alice.Epoch().AsUint64(); got != before {
			t.Fatalf("refused commit advanced the epoch: %d -> %d", before, got)
		}

		*allow = true
		sc, err := alice.Commit(aliceSig, aliceSig.PublicKey(), nil)
		if err != nil {
			t.Fatalf("Commit once the successor is accepted: %v", err)
		}
		if err := alice.MergeCommit(sc); err != nil {
			t.Fatalf("MergeCommit: %v", err)
		}
		if got := memberIdentity(alice, bob.ownLeafIndex); got != "bob2" {
			t.Fatalf("member list has %q for bob's leaf after the Update, want bob2", got)
		}
	})

	t.Run("receiver", func(t *testing.T) {
		policy, allow, pairs := newSuccessorPolicy(true)
		m := threePolicyMembers(t, WithCredentialValidator(policy))
		alice, bob, carol, bobSig, carolSig := m.alice, m.bob, m.carol, m.bobSig, m.carolSig
		update := updateWithCredential(t, bob, bobSig, credentials.NewBasicCredential([]byte("bob2")), 2)
		msg := memberProposalMessage(t, bob, bobSig, update)
		for _, g := range []*Group{alice, carol} {
			if err := g.ProcessPublicMessage(msg); err != nil {
				t.Fatalf("storing the Update: %v", err)
			}
		}
		sc, err := carol.Commit(carolSig, carolSig.PublicKey(), nil)
		if err != nil {
			t.Fatalf("carol committing the Update: %v", err)
		}

		*allow = false
		*pairs = nil
		before := alice.Epoch().AsUint64()
		err = alice.ProcessReceivedCommit(sc.AuthenticatedContent(), treesync.LeafIndex(carol.ownLeafIndex), alice.MyLeafEncryptionKey())
		if !errors.Is(err, errNotSuccessor) {
			t.Fatalf("ProcessReceivedCommit error = %v, want errNotSuccessor", err)
		}
		if got := alice.Epoch().AsUint64(); got != before {
			t.Fatalf("refused commit advanced the epoch: %d -> %d", before, got)
		}
		if len(*pairs) != 1 || (*pairs)[0] != [2]string{"bob", "bob2"} {
			t.Fatalf("successor check got %v, want the pair of the proposer bob", *pairs)
		}

		*allow = true
		if err := alice.ProcessReceivedCommit(sc.AuthenticatedContent(), treesync.LeafIndex(carol.ownLeafIndex), alice.MyLeafEncryptionKey()); err != nil {
			t.Fatalf("ProcessReceivedCommit once the successor is accepted: %v", err)
		}
		if got := memberIdentity(alice, bob.ownLeafIndex); got != "bob2" {
			t.Fatalf("member list has %q for bob's leaf after the Update, want bob2", got)
		}
	})
}

// TestUpdatePathCredentialChange checks the UpdatePath of a member's commit that carries a new credential
// for the committer.
func TestUpdatePathCredentialChange(t *testing.T) {
	successor, _, _ := newSuccessorPolicy(true)
	refusing, _, _ := newSuccessorPolicy(false)
	for _, tc := range []struct {
		name      string
		validator CredentialValidator
		newIdent  string
		wantErr   error
	}{
		{"unchanged credential is not checked", refusing, "bob", nil},
		{"default rule refuses another participant", admissionPolicy{}, "bob2", ErrCredentialNotSuccessor},
		{"new credential refused by the validator", successor, rejectedIdentity, errNotAdmitted},
		{"successor accepted by the application", successor, "bob2", nil},
		{"successor refused by the application", refusing, "bob2", errNotSuccessor},
	} {
		t.Run(tc.name, func(t *testing.T) {
			alice, aliceSig := newPolicyCreator(t, WithCredentialValidator(tc.validator))
			bob, bobSig := addPolicyMemberAndJoin(t, alice, aliceSig, "bob")
			setOwnLeafCredential(t, bob, credentials.NewBasicCredential([]byte(tc.newIdent)))
			sc, err := bob.Commit(bobSig, bobSig.PublicKey(), nil)
			if err != nil {
				t.Fatalf("bob committing: %v", err)
			}
			before := alice.Epoch().AsUint64()
			err = alice.ProcessReceivedCommit(sc.AuthenticatedContent(), treesync.LeafIndex(bob.ownLeafIndex), alice.MyLeafEncryptionKey())
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("ProcessReceivedCommit error = %v, want %v", err, tc.wantErr)
				}
				if got := alice.Epoch().AsUint64(); got != before {
					t.Fatalf("refused commit advanced the epoch: %d -> %d", before, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("ProcessReceivedCommit: %v", err)
			}
			if got := memberIdentity(alice, bob.ownLeafIndex); got != tc.newIdent {
				t.Fatalf("member list has %q for bob's leaf after the commit, want %q", got, tc.newIdent)
			}
		})
	}
}

// TestDivergentMemberEntryIsKept checks that a member entry that already differs from the tree, as in a
// state saved by an earlier version, is not replaced by the leaf's credential: neither when the state is
// loaded, nor by a later Update or UpdatePath, which only compare the tree's credentials. The leaf's
// credential was never checked by a validator.
func TestDivergentMemberEntryIsKept(t *testing.T) {
	stale := credentials.NewBasicCredential([]byte("stale"))

	t.Run("restored state", func(t *testing.T) {
		alice, aliceSig := newPolicyCreator(t)
		bob, _ := addPolicyMemberAndJoin(t, alice, aliceSig, "bob")
		alice.setMemberCredential(bob.ownLeafIndex, stale)
		state, err := alice.MarshalState()
		if err != nil {
			t.Fatalf("MarshalState: %v", err)
		}
		restored, err := UnmarshalGroupState(state)
		if err != nil {
			t.Fatalf("UnmarshalGroupState: %v", err)
		}
		if got := memberIdentity(restored, bob.ownLeafIndex); got != "stale" {
			t.Fatalf("restored member list has %q for bob's leaf, want the saved entry", got)
		}

		// The sender of a message is shown as in the member list, in the current epoch and in a past one.
		epoch := restored.Epoch()
		sc, err := restored.Commit(aliceSig, aliceSig.PublicKey(), nil)
		if err != nil {
			t.Fatalf("Commit: %v", err)
		}
		for _, when := range []string{"current", "past"} {
			cred, ok := restored.CredentialAtEpoch(epoch, bob.ownLeafIndex)
			if !ok || string(cred.Identity) != "stale" {
				t.Fatalf("CredentialAtEpoch(%s epoch) = %v, %v, want the saved entry", when, cred, ok)
			}
			if when == "current" {
				if err := restored.MergeCommit(sc); err != nil {
					t.Fatalf("MergeCommit: %v", err)
				}
			}
		}
	})

	for _, tc := range []struct {
		name     string
		newIdent string
	}{
		{"key-only Update", "bob"},
		{"credential replaced by an Update", "bob2"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			policy, _, _ := newSuccessorPolicy(true)
			alice, aliceSig := newPolicyCreator(t, WithCredentialValidator(policy))
			bob, bobSig := addPolicyMemberAndJoin(t, alice, aliceSig, "bob")
			alice.setMemberCredential(bob.ownLeafIndex, stale)
			update := updateWithCredential(t, bob, bobSig, credentials.NewBasicCredential([]byte(tc.newIdent)), 2)
			if err := alice.ProcessPublicMessage(memberProposalMessage(t, bob, bobSig, update)); err != nil {
				t.Fatalf("storing the Update: %v", err)
			}
			sc, err := alice.Commit(aliceSig, aliceSig.PublicKey(), nil)
			if err != nil {
				t.Fatalf("Commit: %v", err)
			}
			if err := alice.MergeCommit(sc); err != nil {
				t.Fatalf("MergeCommit: %v", err)
			}
			if got := memberIdentity(alice, bob.ownLeafIndex); got != "stale" {
				t.Fatalf("member list has %q for bob's leaf, want the divergent entry kept", got)
			}
		})
	}

	t.Run("key-only UpdatePath", func(t *testing.T) {
		alice, aliceSig := newPolicyCreator(t, WithCredentialValidator(admissionPolicy{}))
		bob, bobSig := addPolicyMemberAndJoin(t, alice, aliceSig, "bob")
		alice.setMemberCredential(bob.ownLeafIndex, stale)
		sc, err := bob.Commit(bobSig, bobSig.PublicKey(), nil)
		if err != nil {
			t.Fatalf("bob committing: %v", err)
		}
		if err := alice.ProcessReceivedCommit(sc.AuthenticatedContent(), treesync.LeafIndex(bob.ownLeafIndex), alice.MyLeafEncryptionKey()); err != nil {
			t.Fatalf("ProcessReceivedCommit: %v", err)
		}
		if got := memberIdentity(alice, bob.ownLeafIndex); got != "stale" {
			t.Fatalf("member list has %q for bob's leaf, want the divergent entry kept", got)
		}
	})
}

// sanOnlyCertificate returns a self-signed certificate with an empty subject, identifying its holder only
// in subjectAltName, as RFC 5280 §4.1.2.6 allows.
func sanOnlyCertificate(t *testing.T, dnsName string) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		DNSNames:     []string{dnsName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	return der
}

// TestEmptySubjectCertificatesAreNotTheSameParticipant checks that two certificates with an empty subject
// from the same issuer are not taken for the same participant: their empty subjects match, but they do
// not identify anyone.
func TestEmptySubjectCertificatesAreNotTheSameParticipant(t *testing.T) {
	a := credentials.NewX509Credential([][]byte{sanOnlyCertificate(t, "alice.example")})
	b := credentials.NewX509Credential([][]byte{sanOnlyCertificate(t, "mallory.example")})
	if sameCredentialIdentity(a, b) {
		t.Fatal("two certificates with an empty subject were taken for the same participant")
	}
	if !sameCredentialIdentity(a, a) {
		t.Fatal("a certificate with an empty subject is not the same participant as itself")
	}
}

// mutatingPolicy changes the credentials it is given and refuses the successor.
type mutatingPolicy struct{}

func (mutatingPolicy) ValidateCredential(context.Context, *credentials.Credential) error { return nil }

func (mutatingPolicy) ValidateCredentialUpdate(_ context.Context, oldCred, newCred *credentials.Credential) error {
	oldCred.Identity = []byte("changed")
	newCred.Identity = []byte("changed")
	return errNotSuccessor
}

// TestSuccessorCheckGetsCopies checks that a successor check that changes the credentials it gets does not
// change the group's tree.
func TestSuccessorCheckGetsCopies(t *testing.T) {
	alice, aliceSig := newPolicyCreator(t, WithCredentialValidator(mutatingPolicy{}))
	bob, bobSig := addPolicyMemberAndJoin(t, alice, aliceSig, "bob")
	update := updateWithCredential(t, bob, bobSig, credentials.NewBasicCredential([]byte("bob2")), 2)
	if err := alice.ProcessPublicMessage(memberProposalMessage(t, bob, bobSig, update)); !errors.Is(err, errNotSuccessor) {
		t.Fatalf("ProcessPublicMessage error = %v, want errNotSuccessor", err)
	}
	if got := string(alice.leafCredential(bob.ownLeafIndex).Identity); got != "bob" {
		t.Fatalf("bob's leaf credential in alice's tree is %q after the refused Update, want bob", got)
	}
	if got := string(update.Update.LeafNode.Credential.Identity); got != "bob2" {
		t.Fatalf("the proposal's credential is %q after the refused Update, want bob2", got)
	}
}

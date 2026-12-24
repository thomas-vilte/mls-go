package group

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/thomas-vilte/mls-go/ciphersuite"
	"github.com/thomas-vilte/mls-go/credentials"
	"github.com/thomas-vilte/mls-go/framing"
	"github.com/thomas-vilte/mls-go/internal/tls"
	"github.com/thomas-vilte/mls-go/keypackages"
	"github.com/thomas-vilte/mls-go/schedule"
	"github.com/thomas-vilte/mls-go/secrettree"
	"github.com/thomas-vilte/mls-go/treesync"
)

// credentialTestIdentity identifies the BasicCredential used in these tests.
var credentialTestIdentity = []byte("alice")

// recoverPanic runs fn and returns the value it panicked with, or nil if fn returned
// normally. Without it, a panic inside a subtest aborts the whole test binary.
func recoverPanic(fn func()) (panicked any) {
	defer func() {
		panicked = recover()
	}()
	fn()
	return nil
}

// newCredentialTestKeyPackage returns a valid CS1 KeyPackage with a BasicCredential.
func newCredentialTestKeyPackage(t *testing.T) *keypackages.KeyPackage {
	t.Helper()
	cred, _, err := credentials.GenerateCredentialWithKeyForCS(credentialTestIdentity, ciphersuite.MLS128DHKEMX25519)
	if err != nil {
		t.Fatalf("GenerateCredentialWithKeyForCS: %v", err)
	}
	kp, _, err := keypackages.Generate(cred, keypackages.MLS128DHKEMX25519)
	if err != nil {
		t.Fatalf("keypackages.Generate: %v", err)
	}
	return kp
}

// keyPackageBytesWithCredentialType returns a copy of kpBytes in which the BasicCredential
// (uint16 credential_type || VL(identity)) carries credential_type ct instead. The
// encoded credential must occur exactly once, so no other field is ever modified.
func keyPackageBytesWithCredentialType(t *testing.T, kpBytes []byte, ct uint16) []byte {
	t.Helper()
	w := tls.NewWriter()
	w.WriteUint16(uint16(credentials.BasicCredential))
	w.WriteVLBytes(credentialTestIdentity)
	pattern := w.Bytes()
	if n := bytes.Count(kpBytes, pattern); n != 1 {
		t.Fatalf("encoded BasicCredential found %d times, want 1", n)
	}
	out := bytes.Clone(kpBytes)
	idx := bytes.Index(out, pattern)
	out[idx] = byte(ct >> 8)
	out[idx+1] = byte(ct)
	return out
}

// TestCredentialParsingAndValidation checks that reserved credential types are
// rejected and nil credentials do not panic during validation or marshaling.
func TestCredentialParsingAndValidation(t *testing.T) {
	kp := newCredentialTestKeyPackage(t)
	kpBytes := kp.Marshal()

	t.Run("control_valid_basic_credential", func(t *testing.T) {
		got, err := keypackages.UnmarshalKeyPackage(kpBytes)
		if err != nil {
			t.Fatalf("UnmarshalKeyPackage(valid): %v", err)
		}
		cred := got.LeafNode.Credential
		if cred == nil || cred.Type() != credentials.BasicCredential {
			t.Fatalf("parsed credential = %v, want BasicCredential", cred)
		}
		if err := kp.Verify(ciphersuite.MLS128DHKEMX25519); err != nil {
			t.Fatalf("Verify(valid KeyPackage): %v", err)
		}
		add := &Proposal{Type: ProposalTypeAdd, Add: &AddProposal{KeyPackage: kp}}
		if len(ProposalMarshal(add)) == 0 {
			t.Fatal("ProposalMarshal(valid Add) returned no bytes")
		}
	})

	t.Run("type0_keypackage_rejected", func(t *testing.T) {
		bad := keyPackageBytesWithCredentialType(t, kpBytes, 0x0000)
		var err error
		if p := recoverPanic(func() { _, err = keypackages.UnmarshalKeyPackage(bad) }); p != nil {
			t.Fatalf("UnmarshalKeyPackage panicked: %v", p)
		}
		if err == nil {
			t.Fatal("UnmarshalKeyPackage accepted reserved credential_type 0x0000")
		}
	})

	t.Run("type0_credential_parsers_rejected", func(t *testing.T) {
		w := tls.NewWriter()
		w.WriteUint16(0x0000)
		w.WriteVLBytes(credentialTestIdentity)
		data := w.Bytes()

		var cred *credentials.Credential
		var err error
		if p := recoverPanic(func() { cred, err = credentials.UnmarshalCredential(data) }); p != nil {
			t.Fatalf("UnmarshalCredential panicked: %v", p)
		}
		if err == nil {
			t.Errorf("UnmarshalCredential accepted reserved credential_type 0x0000 (got %v)", cred)
		}

		if p := recoverPanic(func() { cred, err = credentials.UnmarshalCredentialFromReader(tls.NewReader(data)) }); p != nil {
			t.Fatalf("UnmarshalCredentialFromReader panicked: %v", p)
		}
		if err == nil {
			t.Errorf("UnmarshalCredentialFromReader accepted reserved credential_type 0x0000 (got %v)", cred)
		}
	})

	t.Run("type0_external_sender_rejected", func(t *testing.T) {
		// ExternalSenders<V> entry: VL(signature_key) || Credential (inline), wrapped in VL.
		entry := tls.NewWriter()
		entry.WriteVLBytes([]byte{0x01, 0x02, 0x03})
		entry.WriteUint16(0x0000)
		entry.WriteVLBytes(nil)
		outer := tls.NewWriter()
		outer.WriteVLBytes(entry.Bytes())

		var err error
		if p := recoverPanic(func() { _, err = parseExternalSenders(outer.Bytes()) }); p != nil {
			t.Fatalf("parseExternalSenders panicked: %v", p)
		}
		if err == nil {
			t.Fatal("parseExternalSenders accepted an external sender with credential_type 0x0000")
		}
	})

	t.Run("nil_credential_verify_returns_error", func(t *testing.T) {
		nilCred := newCredentialTestKeyPackage(t)
		nilCred.LeafNode.Credential = nil
		var err error
		if p := recoverPanic(func() { err = nilCred.Verify(ciphersuite.MLS128DHKEMX25519) }); p != nil {
			t.Fatalf("KeyPackage.Verify panicked with nil credential: %v", p)
		}
		if err == nil {
			t.Fatal("KeyPackage.Verify accepted a KeyPackage with nil credential")
		}
	})

	t.Run("nil_credential_validate_returns_error", func(t *testing.T) {
		nilCred := newCredentialTestKeyPackage(t)
		nilCred.LeafNode.Credential = nil
		leafData := &treesync.LeafNodeData{
			EncryptionKey:   []byte{0x01},
			SignatureKeyRaw: []byte{0x02},
		}
		checks := map[string]func() error{
			"KeyPackage.Validate": nilCred.Validate,
			"LeafNode.Validate":   nilCred.LeafNode.Validate,
			"treesync.ValidateLeafNode": func() error {
				return treesync.ValidateLeafNode(leafData, ciphersuite.MLS128DHKEMX25519)
			},
		}
		for name, check := range checks {
			var err error
			if p := recoverPanic(func() { err = check() }); p != nil {
				t.Fatalf("%s panicked with nil credential: %v", name, p)
			}
			if err == nil {
				t.Errorf("%s accepted a nil credential", name)
			}
		}
	})

	t.Run("nil_credential_ProposalMarshal_no_panic", func(t *testing.T) {
		nilCred := newCredentialTestKeyPackage(t)
		nilCred.LeafNode.Credential = nil
		proposals := []*Proposal{
			{Type: ProposalTypeAdd, Add: &AddProposal{KeyPackage: nilCred}},
			{Type: ProposalTypeUpdate, Update: &UpdateProposal{LeafNode: nilCred.LeafNode}},
		}
		for _, prop := range proposals {
			if p := recoverPanic(func() { _ = ProposalMarshal(prop) }); p != nil {
				t.Fatalf("ProposalMarshal(%v) panicked with nil credential: %v", prop.Type, p)
			}
		}
	})
}

// credentialBindingMismatchText identifies the certificate/signature-key mismatch
// reported by ValidateWithSignatureKey (RFC 9420 §5.3).
const credentialBindingMismatchText = "does not match leaf signature_key"

// newCredentialBindingTestKey returns a fresh P-256 signing key.
func newCredentialBindingTestKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey: %v", err)
	}
	return key
}

// newCredentialBindingTestCertificate returns a self-signed DER certificate whose subjectPublicKeyInfo is key's public key.
func newCredentialBindingTestCertificate(t *testing.T, key *ecdsa.PrivateKey) []byte {
	t.Helper()
	template := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "member"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, &template, &template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("x509.CreateCertificate: %v", err)
	}
	return der
}

// newCredentialBindingTestUser creates a user with a certificate for certKey
// and a KeyPackage signed with sigKey. Different public keys produce a
// certificate/signature-key mismatch.
func newCredentialBindingTestUser(t *testing.T, certKey, sigKey *ecdsa.PrivateKey) *testUser {
	t.Helper()
	sigECDH, err := sigKey.ECDH()
	if err != nil {
		t.Fatalf("sigKey.ECDH: %v", err)
	}
	cwk := &credentials.CredentialWithKey{
		Credential:        credentials.NewX509Credential([][]byte{newCredentialBindingTestCertificate(t, certKey)}),
		SignatureKey:      &sigKey.PublicKey,
		PrivateKey:        sigKey,
		SignatureKeyBytes: sigECDH.PublicKey().Bytes(),
	}
	kp, priv, err := keypackages.Generate(cwk, keypackages.MLS128DHKEMP256)
	if err != nil {
		t.Fatalf("keypackages.Generate(x509): %v", err)
	}
	sigPriv := ciphersuite.NewSignaturePrivateKey(priv.SignatureKey)
	return &testUser{kp: kp, priv: priv, sigPriv: sigPriv, sigPub: sigPriv.PublicKey()}
}

// newCredentialBindingTestGroups creates Alice's group and joins Bob through
// a Commit and Welcome. Both users have X.509 credentials, matching the type
// used by the Add proposals tested below.
func newCredentialBindingTestGroups(t *testing.T) (aliceGroup, bobGroup *Group, alice, bob *testUser) {
	t.Helper()
	aliceKey, bobKey := newCredentialBindingTestKey(t), newCredentialBindingTestKey(t)
	alice = newCredentialBindingTestUser(t, aliceKey, aliceKey)
	bob = newCredentialBindingTestUser(t, bobKey, bobKey)
	groupID, err := NewGroupIDRandom()
	if err != nil {
		t.Fatalf("NewGroupIDRandom: %v", err)
	}
	aliceGroup, err = NewGroup(groupID, ciphersuite.MLS128DHKEMP256, alice.kp, alice.priv)
	if err != nil {
		t.Fatalf("NewGroup(alice): %v", err)
	}
	if _, err = aliceGroup.AddMember(bob.kp); err != nil {
		t.Fatalf("AddMember(bob): %v", err)
	}
	sc, err := aliceGroup.Commit(alice.sigPriv, alice.sigPub, nil)
	if err != nil {
		t.Fatalf("Commit: %v", err)
	}
	joinerSecret := sc.JoinerSecret()
	if err = aliceGroup.MergeCommit(sc); err != nil {
		t.Fatalf("MergeCommit: %v", err)
	}
	welcome, err := aliceGroup.CreateWelcomeWithOpts(
		[]*keypackages.KeyPackage{bob.kp},
		alice.sigPriv,
		WithJoinerSecret(joinerSecret),
		WithStagedCommit(sc),
	)
	if err != nil {
		t.Fatalf("CreateWelcome: %v", err)
	}
	bobGroup, err = JoinFromWelcomeWithContext(t.Context(), welcome, bob.kp, bob.priv, nil)
	if err != nil {
		t.Fatalf("JoinFromWelcomeWithContext: %v", err)
	}
	// Align bob's epoch secrets with alice's, as makeTwoMemberGroups does.
	bobGroup.epochSecrets = &schedule.EpochSecrets{
		InitSecret:       aliceGroup.epochSecrets.InitSecret.Clone(),
		SenderDataSecret: aliceGroup.epochSecrets.SenderDataSecret.Clone(),
		EncryptionSecret: aliceGroup.epochSecrets.EncryptionSecret.Clone(),
		ExporterSecret:   aliceGroup.epochSecrets.ExporterSecret.Clone(),
		ExternalSecret:   aliceGroup.epochSecrets.ExternalSecret.Clone(),
		ConfirmationKey:  aliceGroup.epochSecrets.ConfirmationKey.Clone(),
		MembershipKey:    aliceGroup.epochSecrets.MembershipKey.Clone(),
		ResumptionSecret: aliceGroup.epochSecrets.ResumptionSecret.Clone(),
	}
	bobGroup.keySchedule = schedule.NewKeySchedule(bobGroup.cipherSuite, bobGroup.epochSecrets.InitSecret)
	bobGroup.secretTree, err = secrettree.NewTree(bobGroup.epochSecrets.EncryptionSecret, bobGroup.ratchetTree.NumLeaves, bobGroup.cipherSuite)
	if err != nil {
		t.Fatalf("secrettree.NewTree(bob): %v", err)
	}
	return aliceGroup, bobGroup, alice, bob
}

// newCredentialBindingTestExternalCommit builds an external commit by joiner against g's current GroupInfo.
func newCredentialBindingTestExternalCommit(t *testing.T, g *Group, signer, joiner *testUser) *StagedCommit {
	t.Helper()
	groupInfo, err := g.GetGroupInfo(signer.sigPriv)
	if err != nil {
		t.Fatalf("GetGroupInfo: %v", err)
	}
	_, staged, err := ExternalCommit(
		groupInfo,
		g.cipherSuite,
		joiner.sigPriv,
		joiner.sigPub,
		nil,
		joiner.kp.LeafNode.Credential,
	)
	if err != nil {
		t.Fatalf("ExternalCommit: %v", err)
	}
	return staged
}

// commitWithInlineAddKeyPackage copies ac, replaces its first inline Add with kp,
// and re-signs the changed content with signer. It constructs a commit for testing
// receiver validation without passing through the committer's Add checks.
func commitWithInlineAddKeyPackage(t *testing.T, ac *framing.AuthenticatedContent, kp *keypackages.KeyPackage, signer *testUser) *framing.AuthenticatedContent {
	t.Helper()
	body, ok := ac.Content.Body.(framing.CommitBody)
	if !ok {
		t.Fatal("content is not a commit")
	}
	commit, err := UnmarshalCommit(body.Data)
	if err != nil {
		t.Fatalf("UnmarshalCommit: %v", err)
	}
	replaced := false
	for i := range commit.Proposals {
		if commit.Proposals[i].Proposal != nil && commit.Proposals[i].Proposal.Type == ProposalTypeAdd {
			commit.Proposals[i].Proposal = &Proposal{Type: ProposalTypeAdd, Add: &AddProposal{KeyPackage: kp}}
			replaced = true
			break
		}
	}
	if !replaced {
		t.Fatal("commit carries no inline Add proposal")
	}
	forged := *ac
	forged.Content.Body = framing.CommitBody{Data: commit.Marshal()}
	sig, err := ciphersuite.SignWithLabel(signer.sigPriv, "FramedContentTBS", forged.MarshalTBS())
	if err != nil {
		t.Fatalf("SignWithLabel(forged commit): %v", err)
	}
	forged.Auth.Signature = sig
	return &forged
}

// newCredentialBindingTestAddMessage returns a standalone Add proposal for kp, sent as a PublicMessage by signer.
func newCredentialBindingTestAddMessage(t *testing.T, g *Group, signer *testUser, kp *keypackages.KeyPackage) *framing.PublicMessage {
	t.Helper()
	content := framing.FramedContent{
		GroupID: g.groupID.AsSlice(),
		Epoch:   g.epoch.AsUint64(),
		Sender:  framing.Sender{Type: framing.SenderTypeMember, LeafIndex: uint32(g.ownLeafIndex)},
		Body:    framing.ProposalBody{Data: ProposalMarshal(&Proposal{Type: ProposalTypeAdd, Add: &AddProposal{KeyPackage: kp}})},
	}
	pm, err := framing.NewPublicMessage(
		content,
		signer.sigPriv,
		g.groupContext.Marshal(),
		g.epochSecrets.MembershipKey,
		g.cipherSuite,
	)
	if err != nil {
		t.Fatalf("NewPublicMessage: %v", err)
	}
	return pm
}

// TestCredentialSignatureKeyBinding checks certificate/signature-key binding when
// adding members, processing inline or standalone Add proposals, accepting external
// commits, and branching a group. Each path includes a valid control case.
func TestCredentialSignatureKeyBinding(t *testing.T) {
	// Emitter: AddMember refuses the mismatched KeyPackage and stores no proposal.
	t.Run("reject/add_member_mismatched_certificate", func(t *testing.T) {
		_, bobGroup, _, _ := newCredentialBindingTestGroups(t)
		carolCert, carolSig := newCredentialBindingTestKey(t), newCredentialBindingTestKey(t)
		carol := newCredentialBindingTestUser(t, carolCert, carolSig)
		stored := len(bobGroup.proposals.Proposals)

		_, err := bobGroup.AddMember(carol.kp)
		if err == nil || !strings.Contains(err.Error(), credentialBindingMismatchText) {
			t.Fatalf("AddMember(mismatched certificate): err = %v, want %q", err, credentialBindingMismatchText)
		}
		if got := len(bobGroup.proposals.Proposals); got != stored {
			t.Fatalf("stored proposals = %d after rejected AddMember, want %d", got, stored)
		}
	})

	// Control: a certificate that matches signature_key is accepted by AddMember.
	t.Run("control/add_member_matching_certificate_accepted", func(t *testing.T) {
		_, bobGroup, _, _ := newCredentialBindingTestGroups(t)
		carolKey := newCredentialBindingTestKey(t)
		carol := newCredentialBindingTestUser(t, carolKey, carolKey)
		if _, err := bobGroup.AddMember(carol.kp); err != nil {
			t.Fatalf("AddMember(matching certificate): %v", err)
		}
	})

	// Receiver, inline Add: a malicious committer carries a mismatched KeyPackage by value. alice
	// must reject the commit before applying it, and remain at epoch 1.
	t.Run("attack/inline_add_mismatched_certificate_rejected", func(t *testing.T) {
		aliceGroup, bobGroup, _, bob := newCredentialBindingTestGroups(t)
		carolCert, carolSig := newCredentialBindingTestKey(t), newCredentialBindingTestKey(t)
		goodCarol := newCredentialBindingTestUser(t, carolSig, carolSig)
		badCarol := newCredentialBindingTestUser(t, carolCert, carolSig)
		bobLeaf := bobGroup.ownLeafIndex

		if _, err := bobGroup.AddMember(goodCarol.kp); err != nil {
			t.Fatalf("AddMember(good carol): %v", err)
		}
		sc, err := bobGroup.Commit(bob.sigPriv, bob.sigPub, nil)
		if err != nil {
			t.Fatalf("Commit(bob): %v", err)
		}
		forged := commitWithInlineAddKeyPackage(t, sc.authenticatedContent, badCarol.kp, bob)

		err = aliceGroup.ProcessReceivedCommit(forged, treesync.LeafIndex(bobLeaf), aliceGroup.myLeafEncryptionKey)
		if err == nil || !strings.Contains(err.Error(), credentialBindingMismatchText) {
			t.Fatalf("ProcessReceivedCommit(inline Add with mismatched certificate): err = %v, want %q", err, credentialBindingMismatchText)
		}
		if got := aliceGroup.epoch.AsUint64(); got != 1 {
			t.Fatalf("alice epoch = %d after rejected commit, want 1", got)
		}
	})

	// Control: the same inline Add with a matching certificate is accepted and advances the epoch.
	t.Run("control/inline_add_matching_certificate_accepted", func(t *testing.T) {
		aliceGroup, bobGroup, _, bob := newCredentialBindingTestGroups(t)
		carolKey := newCredentialBindingTestKey(t)
		carol := newCredentialBindingTestUser(t, carolKey, carolKey)
		bobLeaf := bobGroup.ownLeafIndex

		if _, err := bobGroup.AddMember(carol.kp); err != nil {
			t.Fatalf("AddMember(matching carol): %v", err)
		}
		sc, err := bobGroup.Commit(bob.sigPriv, bob.sigPub, nil)
		if err != nil {
			t.Fatalf("Commit(bob): %v", err)
		}
		if err := bobGroup.MergeCommit(sc); err != nil {
			t.Fatalf("MergeCommit(bob): %v", err)
		}
		if err := aliceGroup.ProcessReceivedCommit(sc.authenticatedContent, treesync.LeafIndex(bobLeaf), aliceGroup.myLeafEncryptionKey); err != nil {
			t.Fatalf("ProcessReceivedCommit(inline Add with matching certificate): %v", err)
		}
		if got := aliceGroup.epoch.AsUint64(); got != 2 {
			t.Fatalf("alice epoch = %d after inline Add, want 2", got)
		}
	})

	// Receiver, external commit: the joiner's UpdatePath LeafNode carries a mismatched certificate.
	t.Run("attack/external_commit_mismatched_certificate_rejected", func(t *testing.T) {
		aliceGroup, _, alice, _ := newCredentialBindingTestGroups(t)
		malloryCert, malloryKey := newCredentialBindingTestKey(t), newCredentialBindingTestKey(t)
		mallory := newCredentialBindingTestUser(t, malloryCert, malloryKey)
		staged := newCredentialBindingTestExternalCommit(t, aliceGroup, alice, mallory)

		err := aliceGroup.ProcessReceivedCommit(staged.authenticatedContent, treesync.LeafIndex(0), aliceGroup.myLeafEncryptionKey)
		if err == nil || !strings.Contains(err.Error(), credentialBindingMismatchText) {
			t.Fatalf("ProcessReceivedCommit(external commit with mismatched certificate): err = %v, want %q", err, credentialBindingMismatchText)
		}
		if got := aliceGroup.epoch.AsUint64(); got != 1 {
			t.Fatalf("alice epoch = %d after rejected external commit, want 1", got)
		}
	})

	// Control: an external commit whose certificate matches its leaf key is accepted.
	t.Run("control/external_commit_matching_certificate_accepted", func(t *testing.T) {
		aliceGroup, _, alice, _ := newCredentialBindingTestGroups(t)
		key := newCredentialBindingTestKey(t)
		mallory := newCredentialBindingTestUser(t, key, key)
		staged := newCredentialBindingTestExternalCommit(t, aliceGroup, alice, mallory)

		if err := aliceGroup.ProcessReceivedCommit(staged.authenticatedContent, treesync.LeafIndex(0), aliceGroup.myLeafEncryptionKey); err != nil {
			t.Fatalf("ProcessReceivedCommit(external commit with matching certificate): %v", err)
		}
		if got := aliceGroup.epoch.AsUint64(); got != 2 {
			t.Fatalf("alice epoch = %d after external commit, want 2", got)
		}
	})

	// Standalone Add proposals already passed through ValidateLeafNode, so this subtest guards
	// the shared validator: a standalone proposal must refuse the same KeyPackage as the others.
	t.Run("reject/standalone_add_mismatched_certificate", func(t *testing.T) {
		aliceGroup, _, alice, _ := newCredentialBindingTestGroups(t)
		carolCert, carolSig := newCredentialBindingTestKey(t), newCredentialBindingTestKey(t)
		carol := newCredentialBindingTestUser(t, carolCert, carolSig)
		stored := len(aliceGroup.proposals.Proposals)

		err := aliceGroup.ProcessPublicMessage(newCredentialBindingTestAddMessage(t, aliceGroup, alice, carol.kp))
		if err == nil || !strings.Contains(err.Error(), credentialBindingMismatchText) {
			t.Fatalf("ProcessPublicMessage(standalone Add, mismatched certificate): err = %v, want %q", err, credentialBindingMismatchText)
		}
		if got := len(aliceGroup.proposals.Proposals); got != stored {
			t.Fatalf("stored proposals = %d after rejected standalone Add, want %d", got, stored)
		}
	})

	t.Run("control/standalone_add_matching_certificate_accepted", func(t *testing.T) {
		aliceGroup, _, alice, _ := newCredentialBindingTestGroups(t)
		carolKey := newCredentialBindingTestKey(t)
		carol := newCredentialBindingTestUser(t, carolKey, carolKey)
		stored := len(aliceGroup.proposals.Proposals)

		if err := aliceGroup.ProcessPublicMessage(newCredentialBindingTestAddMessage(t, aliceGroup, alice, carol.kp)); err != nil {
			t.Fatalf("ProcessPublicMessage(standalone Add, matching certificate): %v", err)
		}
		if got := len(aliceGroup.proposals.Proposals); got != stored+1 {
			t.Fatalf("stored proposals = %d after standalone Add, want %d", got, stored+1)
		}
	})

	// Branch stages every other member as an Add in the new group, so a mismatched KeyPackage is
	// refused before the new group holds it.
	t.Run("reject/branch_member_mismatched_certificate", func(t *testing.T) {
		aliceGroup, _, _, _ := newCredentialBindingTestGroups(t)
		ownKey := newCredentialBindingTestKey(t)
		own := newCredentialBindingTestUser(t, ownKey, ownKey)
		carolCert, carolSig := newCredentialBindingTestKey(t), newCredentialBindingTestKey(t)
		carol := newCredentialBindingTestUser(t, carolCert, carolSig)

		_, err := Branch(aliceGroup, own.kp, own.priv, []*keypackages.KeyPackage{carol.kp})
		if err == nil || !strings.Contains(err.Error(), credentialBindingMismatchText) {
			t.Fatalf("Branch(mismatched certificate): err = %v, want %q", err, credentialBindingMismatchText)
		}
	})

	t.Run("control/branch_matching_certificate_accepted", func(t *testing.T) {
		aliceGroup, _, _, _ := newCredentialBindingTestGroups(t)
		ownKey := newCredentialBindingTestKey(t)
		own := newCredentialBindingTestUser(t, ownKey, ownKey)
		carolKey := newCredentialBindingTestKey(t)
		carol := newCredentialBindingTestUser(t, carolKey, carolKey)

		if _, err := Branch(aliceGroup, own.kp, own.priv, []*keypackages.KeyPackage{carol.kp}); err != nil {
			t.Fatalf("Branch(matching certificate): %v", err)
		}
	})
}

// WithCredentialValidator used to be stored in groupConfig and never read, so no path of the group
// package checked the credentials it admitted. The validator now runs on AddMember (the KeyPackage of
// the Add), on Commit (every Add it commits, including proposals stored by reference) and on
// processReceivedCommit (every Add the commit applies and the external joiner).

const rejectedIdentity = "mallory"

var errNotAdmitted = errors.New("identity not admitted by the application policy")

// admissionPolicy is an application admission policy. It rejects the identity "mallory".
type admissionPolicy struct{}

func (admissionPolicy) ValidateCredential(_ context.Context, cred *credentials.Credential) error {
	if cred != nil && string(cred.Identity) == rejectedIdentity {
		return errNotAdmitted
	}
	return nil
}

// newPolicyMember generates a credential and a KeyPackage for identity, with the private keys.
func newPolicyMember(t *testing.T, identity string) (*credentials.Credential, *keypackages.KeyPackage, *keypackages.KeyPackagePrivateKeys) {
	t.Helper()
	cwk, _, err := credentials.GenerateCredentialWithKey([]byte(identity))
	if err != nil {
		t.Fatalf("GenerateCredentialWithKey(%s): %v", identity, err)
	}
	kp, priv, err := keypackages.Generate(cwk, keypackages.MLS128DHKEMP256)
	if err != nil {
		t.Fatalf("keypackages.Generate(%s): %v", identity, err)
	}
	return cwk.Credential, kp, priv
}

// newPolicyCreator creates a one-member group for "alice" with the given options.
func newPolicyCreator(t *testing.T, opts ...GroupOption) (*Group, *ciphersuite.SignaturePrivateKey) {
	t.Helper()
	_, kp, priv := newPolicyMember(t, "alice")
	gid, err := NewGroupIDRandom()
	if err != nil {
		t.Fatalf("NewGroupIDRandom: %v", err)
	}
	g, err := NewGroup(gid, ciphersuite.MLS128DHKEMP256, kp, priv, opts...)
	if err != nil {
		t.Fatalf("NewGroup: %v", err)
	}
	return g, priv.GetSignaturePrivateKey()
}

// addPolicyMemberAndJoin adds identity to creator through a Commit and a Welcome and returns the joined
// group with its signature key. creator moves to the new epoch. The joined group has no validator.
func addPolicyMemberAndJoin(t *testing.T, creator *Group, creatorSig *ciphersuite.SignaturePrivateKey, identity string) (*Group, *ciphersuite.SignaturePrivateKey) {
	t.Helper()
	_, kp, priv := newPolicyMember(t, identity)
	if _, err := creator.AddMember(kp); err != nil {
		t.Fatalf("AddMember(%s): %v", identity, err)
	}
	sc, err := creator.Commit(creatorSig, creatorSig.PublicKey(), nil)
	if err != nil {
		t.Fatalf("Commit(add %s): %v", identity, err)
	}
	joinerSecret := sc.JoinerSecret()
	if err := creator.MergeCommit(sc); err != nil {
		t.Fatalf("MergeCommit(add %s): %v", identity, err)
	}
	welcome, err := creator.CreateWelcomeWithOpts(
		[]*keypackages.KeyPackage{kp},
		creatorSig,
		WithJoinerSecret(joinerSecret),
		WithStagedCommit(sc),
	)
	if err != nil {
		t.Fatalf("CreateWelcomeWithOpts(%s): %v", identity, err)
	}
	joined, err := JoinFromWelcome(welcome, kp, priv, nil)
	if err != nil {
		t.Fatalf("JoinFromWelcome(%s): %v", identity, err)
	}
	return joined, priv.GetSignaturePrivateKey()
}

// TestAddMemberRefusesRejectedCredential checks that AddMember refuses a KeyPackage whose credential the
// configured validator rejects, and stores no proposal.
func TestAddMemberRefusesRejectedCredential(t *testing.T) {
	t.Run("accepted credential is added", func(t *testing.T) {
		g, _ := newPolicyCreator(t, WithCredentialValidator(admissionPolicy{}))
		_, kp, _ := newPolicyMember(t, "bob")
		if _, err := g.AddMember(kp); err != nil {
			t.Fatalf("AddMember with an accepted credential: %v", err)
		}
	})

	t.Run("rejected credential fails before the proposal is stored", func(t *testing.T) {
		g, _ := newPolicyCreator(t, WithCredentialValidator(admissionPolicy{}))
		cred, kp, _ := newPolicyMember(t, rejectedIdentity)
		if err := (admissionPolicy{}).ValidateCredential(context.Background(), cred); !errors.Is(err, errNotAdmitted) {
			t.Fatalf("the policy does not reject %q (err=%v)", rejectedIdentity, err)
		}
		if _, err := g.AddMember(kp); !errors.Is(err, errNotAdmitted) {
			t.Fatalf("AddMember error = %v, want errNotAdmitted", err)
		}
		if n := len(g.Proposals().Proposals); n != 0 {
			t.Fatalf("rejected Add was stored: %d pending proposals", n)
		}
	})
}

// TestCommitRefusesRejectedStoredAdd checks that an Add received by reference is validated when a commit
// applies it: the committer does not commit it and the epoch does not advance.
func TestCommitRefusesRejectedStoredAdd(t *testing.T) {
	for _, tc := range []struct {
		name     string
		identity string
		wantErr  bool
	}{
		{"accepted stored Add is committed", "carol", false},
		{"rejected stored Add is refused", rejectedIdentity, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			alice, aliceSig := newPolicyCreator(t, WithCredentialValidator(admissionPolicy{}))
			// bob is leaf 1. He proposes the Add by reference, so the proposal sits in alice's store.
			addPolicyMemberAndJoin(t, alice, aliceSig, "bob")
			_, kp, _ := newPolicyMember(t, tc.identity)
			alice.StoreProposal(&Proposal{Type: ProposalTypeAdd, Add: &AddProposal{KeyPackage: kp}}, LeafNodeIndex(1), []byte("add-"+tc.identity))

			before := alice.Epoch().AsUint64()
			_, err := alice.Commit(aliceSig, aliceSig.PublicKey(), nil)
			if !tc.wantErr {
				if err != nil {
					t.Fatalf("Commit with an accepted stored Add: %v", err)
				}
				return
			}
			if !errors.Is(err, errNotAdmitted) {
				t.Fatalf("Commit error = %v, want errNotAdmitted", err)
			}
			if got := alice.Epoch().AsUint64(); got != before {
				t.Fatalf("refused commit advanced the epoch: %d -> %d", before, got)
			}
		})
	}
}

// TestProcessReceivedCommitRefusesRejectedAdd checks that a commit from another member that adds a
// credential the receiver's validator rejects is refused and leaves the receiver's state unchanged.
func TestProcessReceivedCommitRefusesRejectedAdd(t *testing.T) {
	for _, tc := range []struct {
		name     string
		identity string
		wantErr  bool
	}{
		{"accepted Add is processed", "carol", false},
		{"rejected Add is refused", rejectedIdentity, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			alice, aliceSig := newPolicyCreator(t, WithCredentialValidator(admissionPolicy{}))
			// bob has no validator. The check that matters here is the receiver's, which is alice's.
			bob, bobSig := addPolicyMemberAndJoin(t, alice, aliceSig, "bob")
			_, kp, _ := newPolicyMember(t, tc.identity)
			if _, err := bob.AddMember(kp); err != nil {
				t.Fatalf("bob.AddMember(%s): %v", tc.identity, err)
			}
			sc, err := bob.Commit(bobSig, bobSig.PublicKey(), nil)
			if err != nil {
				t.Fatalf("bob.Commit: %v", err)
			}

			before := alice.Epoch().AsUint64()
			err = alice.ProcessReceivedCommit(sc.AuthenticatedContent(), treesync.LeafIndex(1), alice.MyLeafEncryptionKey())
			if !tc.wantErr {
				if err != nil {
					t.Fatalf("alice refused an accepted Add: %v", err)
				}
				if got := alice.Epoch().AsUint64(); got != before+1 {
					t.Fatalf("epoch = %d after accepted commit, want %d", got, before+1)
				}
				return
			}
			if !errors.Is(err, errNotAdmitted) {
				t.Fatalf("ProcessReceivedCommit error = %v, want errNotAdmitted", err)
			}
			if got := alice.Epoch().AsUint64(); got != before {
				t.Fatalf("refused commit advanced alice's epoch: %d -> %d", before, got)
			}
		})
	}
}

// TestProcessReceivedCommitRefusesRejectedExternalJoiner checks that an external commit whose joiner
// credential the validator rejects is refused and the group does not advance.
func TestProcessReceivedCommitRefusesRejectedExternalJoiner(t *testing.T) {
	for _, tc := range []struct {
		name     string
		identity string
		wantErr  bool
	}{
		{"accepted joiner is processed", "carol", false},
		{"rejected joiner is refused", rejectedIdentity, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			alice, aliceSig := newPolicyCreator(t, WithCredentialValidator(admissionPolicy{}))
			groupInfo, err := alice.GetGroupInfo(aliceSig)
			if err != nil {
				t.Fatalf("GetGroupInfo: %v", err)
			}
			cred, _, priv := newPolicyMember(t, tc.identity)
			joinerSig := priv.GetSignaturePrivateKey()
			_, staged, err := ExternalCommit(groupInfo, ciphersuite.MLS128DHKEMP256, joinerSig, joinerSig.PublicKey(), nil, cred)
			if err != nil {
				t.Fatalf("ExternalCommit(%s): %v", tc.identity, err)
			}

			before := alice.Epoch().AsUint64()
			err = alice.ProcessReceivedCommit(staged.AuthenticatedContent(), treesync.LeafIndex(0), alice.MyLeafEncryptionKey())
			if !tc.wantErr {
				if err != nil {
					t.Fatalf("alice refused an accepted external joiner: %v", err)
				}
				if got := alice.Epoch().AsUint64(); got != before+1 {
					t.Fatalf("epoch = %d after accepted external commit, want %d", got, before+1)
				}
				return
			}
			if !errors.Is(err, errNotAdmitted) {
				t.Fatalf("ProcessReceivedCommit error = %v, want errNotAdmitted", err)
			}
			if got := alice.Epoch().AsUint64(); got != before {
				t.Fatalf("refused external commit advanced alice's epoch: %d -> %d", before, got)
			}
		})
	}
}

// TestAddMemberWithoutValidatorAppliesNoPolicy checks that without WithCredentialValidator the group
// applies no credential policy, so the option is the only switch and existing callers see no change.
func TestAddMemberWithoutValidatorAppliesNoPolicy(t *testing.T) {
	g, _ := newPolicyCreator(t)
	_, kp, _ := newPolicyMember(t, rejectedIdentity)
	if _, err := g.AddMember(kp); err != nil {
		t.Fatalf("AddMember without a validator: %v", err)
	}
}

// TestGroupFromReInitKeepsCredentialValidator checks that a group created by NewGroupFromReInit with
// WithCredentialValidator applies the policy to the Adds it makes.
func TestGroupFromReInitKeepsCredentialValidator(t *testing.T) {
	kp, priv := makeSingleKP(t)
	resumptionSecret := ciphersuite.NewSecret(bytes.Repeat([]byte{0xAB}, 32))
	g, err := NewGroupFromReInit(makeReInitProposal([]byte("reinit-group-id")), resumptionSecret, []byte("old-group-id"), 0, kp, priv,
		WithCredentialValidator(admissionPolicy{}))
	if err != nil {
		t.Fatalf("NewGroupFromReInit: %v", err)
	}

	_, accepted, _ := newPolicyMember(t, "bob")
	if _, err := g.AddMember(accepted); err != nil {
		t.Fatalf("AddMember with an accepted credential: %v", err)
	}
	_, rejected, _ := newPolicyMember(t, rejectedIdentity)
	if _, err := g.AddMember(rejected); !errors.Is(err, errNotAdmitted) {
		t.Fatalf("AddMember error = %v, want errNotAdmitted", err)
	}
}

// refusalError is a typed error that a validator returns.
type refusalError struct{ identity string }

func (e *refusalError) Error() string { return "refused " + e.identity }

// removedErrorPolicy refuses the rejected identity with an error that also wraps ErrRemovedFromGroup.
type removedErrorPolicy struct{}

func (removedErrorPolicy) ValidateCredential(_ context.Context, cred *credentials.Credential) error {
	if string(cred.Identity) == rejectedIdentity {
		return fmt.Errorf("%w: %w: %w", errNotAdmitted, &refusalError{rejectedIdentity}, ErrRemovedFromGroup)
	}
	return nil
}

// TestValidatorErrorDoesNotMatchRemoval checks that the error of a validator that wraps ErrRemovedFromGroup does not
// match it when a received commit is refused, but still matches the rest of what it wraps, and that a commit that
// removes the member does return ErrRemovedFromGroup.
func TestValidatorErrorDoesNotMatchRemoval(t *testing.T) {
	alice, aliceSig := newPolicyCreator(t)
	bob, _ := addPolicyMemberAndJoin(t, alice, aliceSig, "bob")
	bob.SetCredentialValidator(removedErrorPolicy{})

	_, kp, _ := newPolicyMember(t, rejectedIdentity)
	if _, err := alice.AddMember(kp); err != nil {
		t.Fatalf("AddMember: %v", err)
	}
	sc, err := alice.Commit(aliceSig, aliceSig.PublicKey(), nil)
	if err != nil {
		t.Fatalf("Commit(add): %v", err)
	}
	err = bob.ProcessReceivedCommit(sc.AuthenticatedContent(), 0, bob.MyLeafEncryptionKey())
	if !errors.Is(err, errNotAdmitted) || errors.Is(err, ErrRemovedFromGroup) {
		t.Fatalf("refused Add: err = %v, want errNotAdmitted and not ErrRemovedFromGroup", err)
	}
	if refusal, ok := errors.AsType[*refusalError](err); !ok || refusal.identity != rejectedIdentity {
		t.Fatalf("refused Add: err = %v, want it to wrap *refusalError", err)
	}
	if !strings.Contains(err.Error(), "refused "+rejectedIdentity) {
		t.Fatalf("refused Add: err = %q, want the text of the validator's error", err)
	}

	if err := alice.DiscardPendingCommit(); err != nil {
		t.Fatalf("DiscardPendingCommit: %v", err)
	}
	alice.Proposals().Clear()
	if _, err := alice.RemoveMember(bob.OwnLeafIndex()); err != nil {
		t.Fatalf("RemoveMember: %v", err)
	}
	if sc, err = alice.Commit(aliceSig, aliceSig.PublicKey(), nil); err != nil {
		t.Fatalf("Commit(remove): %v", err)
	}
	if err := bob.ProcessReceivedCommit(sc.AuthenticatedContent(), 0, bob.MyLeafEncryptionKey()); !errors.Is(err, ErrRemovedFromGroup) {
		t.Fatalf("removal of bob: err = %v, want ErrRemovedFromGroup", err)
	}
}

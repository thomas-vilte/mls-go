package mls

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
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/thomas-vilte/mls-go/ciphersuite"
	"github.com/thomas-vilte/mls-go/credentials"
	mlsext "github.com/thomas-vilte/mls-go/extensions"
	"github.com/thomas-vilte/mls-go/framing"
	"github.com/thomas-vilte/mls-go/group"
	"github.com/thomas-vilte/mls-go/internal/tls"
	"github.com/thomas-vilte/mls-go/keypackages"
	"github.com/thomas-vilte/mls-go/schedule"
	filestore "github.com/thomas-vilte/mls-go/storage/file"
	memorystore "github.com/thomas-vilte/mls-go/storage/memory"
)

func loadGroupForTest(t *testing.T, c *Client, groupIDBytes []byte) *group.Group {
	t.Helper()
	entry, g, err := c.lockGroup(t.Context(), groupIDBytes)
	if err != nil {
		t.Fatalf("loadGroupForTest: %v", err)
	}
	defer entry.mu.Unlock()
	return g
}

type rejectingValidator struct {
	rejectIdentity string
}

// errRevokedCredential is the error of testCredentialHandler for a body that starts with "revoked:".
var errRevokedCredential = errors.New("test: credential revoked")

// testCredentialHandler handles a type whose body is "status:identity".
type testCredentialHandler struct {
	called *bool
}

func (h testCredentialHandler) Type() credentials.CredentialType {
	return credentials.CredentialType(0xFF01)
}

func (h testCredentialHandler) Validate(_ context.Context, raw []byte) error {
	if h.called != nil {
		*h.called = true
	}
	if len(raw) == 0 {
		return fmt.Errorf("credential payload is empty")
	}
	if bytes.HasPrefix(raw, []byte("revoked:")) {
		return errRevokedCredential
	}
	return nil
}

func (h testCredentialHandler) Identity(raw []byte) ([]byte, error) {
	if len(raw) == 0 {
		return nil, fmt.Errorf("credential payload is empty")
	}
	_, identity, _ := bytes.Cut(raw, []byte(":"))
	return identity, nil
}

type rejectAddPolicy struct{}

func (rejectAddPolicy) ReviewProposal(_ context.Context, _ GroupSnapshot, proposal ReviewableProposal) error {
	if proposal.Type == group.ProposalTypeAdd {
		return fmt.Errorf("add proposals are blocked by policy")
	}
	return nil
}

type countingStore struct {
	*memorystore.Store
	loadCalls int
}

type closableCountingStore struct {
	*countingStore
	closed bool
}

func newCountingStore() *countingStore {
	return &countingStore{Store: memorystore.NewStore()}
}

func (s *closableCountingStore) Close() error {
	s.closed = true
	return nil
}

func (s *countingStore) LoadGroupState(ctx context.Context, groupID *group.ID) ([]byte, error) {
	s.loadCalls++
	return s.Store.LoadGroupState(ctx, groupID)
}

func generateTestCertificate(t *testing.T) ([]byte, *ecdsa.PrivateKey) {
	t.Helper()
	privKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey: %v", err)
	}
	template := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "mls-go-client-test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	certDER, err := x509.CreateCertificate(rand.Reader, &template, &template, &privKey.PublicKey, privKey)
	if err != nil {
		t.Fatalf("x509.CreateCertificate: %v", err)
	}
	return certDER, privKey
}

func (v rejectingValidator) ValidateCredential(_ context.Context, cred *credentials.Credential) error {
	if cred == nil {
		return nil
	}
	if string(cred.Identity) == v.rejectIdentity {
		return fmt.Errorf("identity %q rejected", v.rejectIdentity)
	}
	return nil
}

func awaitEventType(t *testing.T, ch <-chan GroupEvent, want EventType) GroupEvent {
	t.Helper()
	timeout := time.After(2 * time.Second)
	for {
		select {
		case event := <-ch:
			if event.Type == want {
				return event
			}
		case <-timeout:
			t.Fatalf("timed out waiting for event type %d", want)
		}
	}
}

func awaitEventTypes(t *testing.T, ch <-chan GroupEvent, wants ...EventType) map[EventType]GroupEvent {
	t.Helper()
	remaining := make(map[EventType]struct{}, len(wants))
	seen := make(map[EventType]GroupEvent, len(wants))
	for _, want := range wants {
		remaining[want] = struct{}{}
	}
	timeout := time.After(2 * time.Second)
	for len(remaining) > 0 {
		select {
		case event := <-ch:
			if _, ok := remaining[event.Type]; ok {
				seen[event.Type] = event
				delete(remaining, event.Type)
			}
		case <-timeout:
			t.Fatalf("timed out waiting for events: %+v", remaining)
		}
	}
	return seen
}

func TestClientBasicFlow(t *testing.T) {
	t.Parallel()
	cs := ciphersuite.MLS128DHKEMP256
	alice, err := NewClient([]byte("alice"), cs)
	if err != nil {
		t.Fatalf("creating alice client: %v", err)
	}
	bob, err := NewClient([]byte("bob"), cs)
	if err != nil {
		t.Fatalf("creating bob client: %v", err)
	}
	ctx := context.Background()
	bobKP, err := bob.FreshKeyPackageBytes(ctx)
	if err != nil {
		t.Fatalf("creating bob key package: %v", err)
	}
	groupID, err := alice.CreateGroup(ctx)
	if err != nil {
		t.Fatalf("creating group: %v", err)
	}
	_, welcome, err := alice.InviteMember(ctx, groupID, bobKP)
	if err != nil {
		t.Fatalf("inviting bob: %v", err)
	}
	bobGroupID, err := bob.JoinGroup(ctx, welcome)
	if err != nil {
		t.Fatalf("bob joining group: %v", err)
	}
	if !bytes.Equal(groupID, bobGroupID) {
		t.Fatalf("group IDs differ: alice=%x bob=%x", groupID, bobGroupID)
	}
	aliceMsg, err := alice.SendMessage(ctx, groupID, []byte("hello bob"))
	if err != nil {
		t.Fatalf("alice sending message: %v", err)
	}
	gotByBob, err := bob.ReceiveMessage(ctx, bobGroupID, aliceMsg)
	if err != nil {
		t.Fatalf("bob receiving message: %v", err)
	}
	if string(gotByBob.Plaintext) != "hello bob" {
		t.Fatalf("unexpected plaintext for bob: %q", gotByBob.Plaintext)
	}
	if string(gotByBob.SenderIdentity) != "alice" {
		t.Fatalf("unexpected sender identity for bob: %q", gotByBob.SenderIdentity)
	}
	bobMsg, err := bob.SendMessage(ctx, bobGroupID, []byte("hello alice"))
	if err != nil {
		t.Fatalf("bob sending message: %v", err)
	}
	gotByAlice, err := alice.ReceiveMessage(ctx, groupID, bobMsg)
	if err != nil {
		t.Fatalf("alice receiving message: %v", err)
	}
	if string(gotByAlice.Plaintext) != "hello alice" {
		t.Fatalf("unexpected plaintext for alice: %q", gotByAlice.Plaintext)
	}
	if string(gotByAlice.SenderIdentity) != "bob" {
		t.Fatalf("unexpected sender identity for alice: %q", gotByAlice.SenderIdentity)
	}
}
func TestClientProcessCommitForExistingMember(t *testing.T) {
	t.Parallel()
	cs := ciphersuite.MLS128DHKEMP256
	alice, err := NewClient([]byte("alice"), cs)
	if err != nil {
		t.Fatalf("creating alice client: %v", err)
	}
	bob, err := NewClient([]byte("bob"), cs)
	if err != nil {
		t.Fatalf("creating bob client: %v", err)
	}
	charlie, err := NewClient([]byte("charlie"), cs)
	if err != nil {
		t.Fatalf("creating charlie client: %v", err)
	}
	ctx := context.Background()
	bobKP, err := bob.FreshKeyPackageBytes(ctx)
	if err != nil {
		t.Fatalf("creating bob key package: %v", err)
	}
	groupID, err := alice.CreateGroup(ctx)
	if err != nil {
		t.Fatalf("creating group: %v", err)
	}
	_, bobWelcome, err := alice.InviteMember(ctx, groupID, bobKP)
	if err != nil {
		t.Fatalf("inviting bob: %v", err)
	}
	bobGroupID, err := bob.JoinGroup(ctx, bobWelcome)
	if err != nil {
		t.Fatalf("bob joining group: %v", err)
	}
	charlieKP, err := charlie.FreshKeyPackageBytes(ctx)
	if err != nil {
		t.Fatalf("creating charlie key package: %v", err)
	}
	commit, charlieWelcome, err := alice.InviteMember(ctx, groupID, charlieKP)
	if err != nil {
		t.Fatalf("inviting charlie: %v", err)
	}
	if err := bob.ProcessCommit(ctx, bobGroupID, commit); err != nil {
		t.Fatalf("bob processing commit: %v", err)
	}
	charlieGroupID, err := charlie.JoinGroup(ctx, charlieWelcome)
	if err != nil {
		t.Fatalf("charlie joining group: %v", err)
	}
	if !bytes.Equal(groupID, bobGroupID) {
		t.Fatalf("alice and bob group IDs differ: alice=%x bob=%x", groupID, bobGroupID)
	}
	if !bytes.Equal(groupID, charlieGroupID) {
		t.Fatalf("alice and charlie group IDs differ: alice=%x charlie=%x", groupID, charlieGroupID)
	}
	msg, err := alice.SendMessage(ctx, groupID, []byte("welcome charlie"))
	if err != nil {
		t.Fatalf("alice sending message: %v", err)
	}
	gotByBob, err := bob.ReceiveMessage(ctx, bobGroupID, msg)
	if err != nil {
		t.Fatalf("bob receiving post-commit message: %v", err)
	}
	if string(gotByBob.Plaintext) != "welcome charlie" {
		t.Fatalf("unexpected plaintext for bob: %q", gotByBob.Plaintext)
	}
	gotByCharlie, err := charlie.ReceiveMessage(ctx, charlieGroupID, msg)
	if err != nil {
		t.Fatalf("charlie receiving post-join message: %v", err)
	}
	if string(gotByCharlie.Plaintext) != "welcome charlie" {
		t.Fatalf("unexpected plaintext for charlie: %q", gotByCharlie.Plaintext)
	}
}
func TestClientJoinGroupWithoutPendingKeyPackage(t *testing.T) {
	t.Parallel()
	cs := ciphersuite.MLS128DHKEMP256
	alice, err := NewClient([]byte("alice"), cs)
	if err != nil {
		t.Fatalf("creating alice client: %v", err)
	}
	bob, err := NewClient([]byte("bob"), cs)
	if err != nil {
		t.Fatalf("creating bob client: %v", err)
	}
	charlie, err := NewClient([]byte("charlie"), cs)
	if err != nil {
		t.Fatalf("creating charlie client: %v", err)
	}
	ctx := context.Background()
	bobKP, err := bob.FreshKeyPackageBytes(ctx)
	if err != nil {
		t.Fatalf("creating bob key package: %v", err)
	}
	groupID, err := alice.CreateGroup(ctx)
	if err != nil {
		t.Fatalf("creating group: %v", err)
	}
	_, welcome, err := alice.InviteMember(ctx, groupID, bobKP)
	if err != nil {
		t.Fatalf("inviting bob: %v", err)
	}
	if _, err := charlie.JoinGroup(ctx, welcome); !errors.Is(err, ErrNoPendingKeyPackage) {
		t.Fatalf("expected ErrNoPendingKeyPackage, got %v", err)
	}
}

func TestClientJoinGroupMatchesEarlierPendingKeyPackage(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	cs := ciphersuite.MLS128DHKEMP256
	alice, err := NewClient([]byte("alice"), cs)
	if err != nil {
		t.Fatalf("creating alice client: %v", err)
	}
	bob, err := NewClient([]byte("bob"), cs)
	if err != nil {
		t.Fatalf("creating bob client: %v", err)
	}

	bobKP1, err := bob.FreshKeyPackageBytes(ctx)
	if err != nil {
		t.Fatalf("creating first bob key package: %v", err)
	}
	if _, err := bob.FreshKeyPackageBytes(ctx); err != nil {
		t.Fatalf("creating second bob key package: %v", err)
	}

	groupID, err := alice.CreateGroup(ctx)
	if err != nil {
		t.Fatalf("creating group: %v", err)
	}
	_, welcome, err := alice.InviteMember(ctx, groupID, bobKP1)
	if err != nil {
		t.Fatalf("inviting bob with first key package: %v", err)
	}

	joinedGroupID, err := bob.JoinGroup(ctx, welcome)
	if err != nil {
		t.Fatalf("joining with earlier pending key package: %v", err)
	}
	if !bytes.Equal(groupID, joinedGroupID) {
		t.Fatalf("group IDs differ: alice=%x bob=%x", groupID, joinedGroupID)
	}
	if len(bob.pendingKPs) != 1 {
		t.Fatalf("pending key package count = %d, want 1", len(bob.pendingKPs))
	}
}

func TestClientSendMessageWithAADAndReceiveMetadata(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	cs := ciphersuite.MLS128DHKEMP256
	alice, err := NewClient([]byte("alice"), cs)
	if err != nil {
		t.Fatalf("creating alice client: %v", err)
	}
	bob, err := NewClient([]byte("bob"), cs)
	if err != nil {
		t.Fatalf("creating bob client: %v", err)
	}
	bobKP, err := bob.FreshKeyPackageBytes(ctx)
	if err != nil {
		t.Fatalf("creating bob key package: %v", err)
	}
	groupID, err := alice.CreateGroup(ctx)
	if err != nil {
		t.Fatalf("creating group: %v", err)
	}
	_, welcome, err := alice.InviteMember(ctx, groupID, bobKP)
	if err != nil {
		t.Fatalf("inviting bob: %v", err)
	}
	bobGroupID, err := bob.JoinGroup(ctx, welcome)
	if err != nil {
		t.Fatalf("bob joining group: %v", err)
	}

	aad := []byte("visible-metadata")
	msg, err := alice.SendMessage(ctx, groupID, []byte("hello with aad"), WithAAD(aad))
	if err != nil {
		t.Fatalf("alice sending message with aad: %v", err)
	}
	received, err := bob.ReceiveMessage(ctx, bobGroupID, msg)
	if err != nil {
		t.Fatalf("bob receiving message with aad: %v", err)
	}
	if string(received.Plaintext) != "hello with aad" {
		t.Fatalf("unexpected plaintext: %q", received.Plaintext)
	}
	if !bytes.Equal(received.AuthenticatedData, aad) {
		t.Fatalf("unexpected authenticated data: %x", received.AuthenticatedData)
	}
	if string(received.SenderIdentity) != "alice" {
		t.Fatalf("unexpected sender identity: %q", received.SenderIdentity)
	}
}

func TestClientValidateCredential_CustomTypeRequiresHandler(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	cs := ciphersuite.MLS128DHKEMP256

	withoutHandler, err := NewClient([]byte("alice"), cs)
	if err != nil {
		t.Fatalf("creating client without handler: %v", err)
	}
	customCred, err := credentials.UnmarshalCredential((&credentials.Credential{
		CredentialType: credentials.CredentialType(0xFF01),
		OpaqueData:     []byte("custom:alice"),
	}).Marshal())
	if err != nil {
		t.Fatalf("UnmarshalCredential: %v", err)
	}
	if err := withoutHandler.validateCredential(ctx, customCred); !errors.Is(err, ErrUnknownCredentialType) {
		t.Fatalf("validateCredential without handler = %v, want ErrUnknownCredentialType", err)
	}

	called := false
	withHandler, err := NewClient(
		[]byte("alice2"),
		cs,
		WithCredentialHandler(credentials.CredentialType(0xFF01), testCredentialHandler{called: &called}),
	)
	if err != nil {
		t.Fatalf("creating client with handler: %v", err)
	}
	if err := withHandler.validateCredential(ctx, customCred); err != nil {
		t.Fatalf("validateCredential with handler: %v", err)
	}
	if !called {
		t.Fatal("custom credential handler was not called")
	}
	if got := withHandler.credentialIdentity(customCred); string(got) != "alice" {
		t.Fatalf("credentialIdentity = %q, want the one the handler returns", got)
	}
	if got := withoutHandler.credentialIdentity(customCred); got != nil {
		t.Fatalf("credentialIdentity without a handler = %q, want nil", got)
	}
}

// TestCredentialHandlerChecksExternalSender checks that the handler of a custom credential type gets the body of
// the credential of an external sender, and that a group with a sender the handler refuses is not created.
func TestCredentialHandlerChecksExternalSender(t *testing.T) {
	ctx := t.Context()
	cs := ciphersuite.MLS128DHKEMP256
	sender, _, err := credentials.GenerateCredentialWithKeyForCS([]byte("ds"), cs)
	if err != nil {
		t.Fatalf("GenerateCredentialWithKeyForCS: %v", err)
	}
	for _, tc := range []struct {
		body    string
		wantErr bool
	}{
		{"custom:ds", false},
		{"revoked:ds", true},
	} {
		t.Run(tc.body, func(t *testing.T) {
			alice, err := NewClient([]byte("alice"), cs, WithCredentialHandler(0xFF01, testCredentialHandler{}))
			if err != nil {
				t.Fatalf("NewClient: %v", err)
			}
			t.Cleanup(func() { _ = alice.Close() })
			kp, err := alice.FreshKeyPackageBytes(ctx)
			if err != nil {
				t.Fatalf("FreshKeyPackageBytes: %v", err)
			}
			cred := &credentials.Credential{CredentialType: 0xFF01, OpaqueData: []byte(tc.body)}
			entry := tls.NewWriter()
			entry.WriteVLBytes(sender.SignatureKeyBytes)
			entry.WriteRaw(cred.Marshal())
			list := tls.NewWriter()
			list.WriteVLBytes(entry.Bytes())

			_, err = alice.CreateGroupWithExtensions(ctx, []byte("group"), kp,
				[]group.Extension{{Type: mlsext.ExtensionTypeExternalSenders, Data: list.Bytes()}})
			if tc.wantErr != errors.Is(err, errRevokedCredential) || (!tc.wantErr && err != nil) {
				t.Fatalf("CreateGroupWithExtensions with sender %q: err = %v, want refused = %t", tc.body, err, tc.wantErr)
			}
			if _, err := alice.Epoch(ctx, []byte("group")); tc.wantErr != errors.Is(err, ErrGroupNotFound) {
				t.Fatalf("Epoch after sender %q: err = %v, want group missing = %t", tc.body, err, tc.wantErr)
			}
		})
	}
}

// TestRemoveMemberWithRepeatedIdentity checks that removing by identity is refused when two members have it, and
// that removing by leaf removes the chosen one, with a commit and with a proposal.
func TestRemoveMemberWithRepeatedIdentity(t *testing.T) {
	ctx := t.Context()
	for _, propose := range []bool{false, true} {
		t.Run(fmt.Sprintf("propose=%t", propose), func(t *testing.T) {
			alice := newCommitPolicyTestClient(t, "alice")
			groupID, err := alice.CreateGroup(ctx)
			if err != nil {
				t.Fatalf("CreateGroup: %v", err)
			}
			for range 2 {
				kp, err := newCommitPolicyTestClient(t, "bob").FreshKeyPackageBytes(ctx)
				if err != nil {
					t.Fatalf("FreshKeyPackageBytes: %v", err)
				}
				if _, _, err := alice.InviteMember(ctx, groupID, kp); err != nil {
					t.Fatalf("InviteMember: %v", err)
				}
			}
			byIdentity, byLeaf := alice.RemoveMember, alice.RemoveMemberByLeaf
			if propose {
				byIdentity, byLeaf = alice.ProposeRemoveMember, alice.ProposeRemoveMemberByLeaf
			}

			for identity, want := range map[string]error{"bob": ErrAmbiguousIdentity, "": ErrMemberNotFound, "carol": ErrMemberNotFound} {
				if _, err := byIdentity(ctx, groupID, []byte(identity)); !errors.Is(err, want) {
					t.Errorf("removing %q by identity: err = %v, want %v", identity, err, want)
				}
			}
			if _, err := byLeaf(ctx, groupID, 7); !errors.Is(err, ErrMemberNotFound) {
				t.Errorf("removing leaf 7: err = %v, want ErrMemberNotFound", err)
			}

			if _, err := byLeaf(ctx, groupID, 2); err != nil {
				t.Fatalf("removing leaf 2: %v", err)
			}
			if propose {
				if _, _, err := alice.CommitPendingProposals(ctx, groupID); err != nil {
					t.Fatalf("CommitPendingProposals: %v", err)
				}
			}
			members, err := alice.ListMembers(ctx, groupID)
			if err != nil {
				t.Fatalf("ListMembers: %v", err)
			}
			leaves := make([]uint32, 0, len(members))
			for _, m := range members {
				leaves = append(leaves, m.LeafIndex)
			}
			slices.Sort(leaves)
			if !slices.Equal(leaves, []uint32{0, 1}) {
				t.Fatalf("leaves after removing leaf 2 = %v, want [0 1]", leaves)
			}
			if !propose {
				// With only one bob left, his identity is enough again.
				if _, err := alice.RemoveMember(ctx, groupID, []byte("bob")); err != nil {
					t.Fatalf("RemoveMember(bob): %v", err)
				}
			}
		})
	}
}

func TestClientProposalPolicyRejectsAdd(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	cs := ciphersuite.MLS128DHKEMP256

	alice, err := NewClient([]byte("alice"), cs, WithProposalPolicy(rejectAddPolicy{}))
	if err != nil {
		t.Fatalf("creating alice client: %v", err)
	}
	bob, err := NewClient([]byte("bob"), cs)
	if err != nil {
		t.Fatalf("creating bob client: %v", err)
	}

	groupID, err := alice.CreateGroup(ctx)
	if err != nil {
		t.Fatalf("creating group: %v", err)
	}
	bobKP, err := bob.FreshKeyPackageBytes(ctx)
	if err != nil {
		t.Fatalf("creating bob key package: %v", err)
	}

	_, err = alice.ProposeAddMember(ctx, groupID, bobKP)
	if err == nil {
		t.Fatal("expected add proposal to be rejected by policy")
	}
	if !strings.Contains(err.Error(), "blocked by policy") {
		t.Fatalf("unexpected proposal policy error: %v", err)
	}
}

func TestClientListMembersAndGroupSecrets(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	cs := ciphersuite.MLS128DHKEMP256
	alice, err := NewClient([]byte("alice"), cs)
	if err != nil {
		t.Fatalf("creating alice client: %v", err)
	}
	bob, err := NewClient([]byte("bob"), cs)
	if err != nil {
		t.Fatalf("creating bob client: %v", err)
	}
	bobKP, err := bob.FreshKeyPackageBytes(ctx)
	if err != nil {
		t.Fatalf("creating bob key package: %v", err)
	}
	groupID, err := alice.CreateGroup(ctx)
	if err != nil {
		t.Fatalf("creating group: %v", err)
	}
	_, welcome, err := alice.InviteMember(ctx, groupID, bobKP)
	if err != nil {
		t.Fatalf("inviting bob: %v", err)
	}
	if _, err := bob.JoinGroup(ctx, welcome); err != nil {
		t.Fatalf("bob joining group: %v", err)
	}

	members, err := alice.ListMembers(ctx, groupID)
	if err != nil {
		t.Fatalf("listing members: %v", err)
	}
	if len(members) != 2 {
		t.Fatalf("member count = %d, want 2", len(members))
	}
	var sawAlice, sawBob bool
	for _, member := range members {
		switch string(member.Identity) {
		case "alice":
			sawAlice = true
		case "bob":
			sawBob = true
		}
		if len(member.SigningKey) == 0 {
			t.Fatalf("member %q has empty signing key", member.Identity)
		}
	}
	if !sawAlice || !sawBob {
		t.Fatalf("members missing alice or bob: %+v", members)
	}

	exported, err := alice.Export(ctx, groupID, "test", []byte("ctx"), 32)
	if err != nil {
		t.Fatalf("exporting secret: %v", err)
	}
	if len(exported) != 32 {
		t.Fatalf("export length = %d, want 32", len(exported))
	}
	epochAuth, err := alice.EpochAuthenticator(ctx, groupID)
	if err != nil {
		t.Fatalf("epoch authenticator: %v", err)
	}
	if len(epochAuth) == 0 {
		t.Fatal("epoch authenticator is empty")
	}
	groupInfo, err := alice.GroupInfo(ctx, groupID)
	if err != nil {
		t.Fatalf("group info: %v", err)
	}
	if len(groupInfo) == 0 {
		t.Fatal("group info is empty")
	}
}

func TestClientSelfUpdate(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	cs := ciphersuite.MLS128DHKEMP256
	alice, err := NewClient([]byte("alice"), cs)
	if err != nil {
		t.Fatalf("creating alice client: %v", err)
	}
	bob, err := NewClient([]byte("bob"), cs)
	if err != nil {
		t.Fatalf("creating bob client: %v", err)
	}
	bobKP, err := bob.FreshKeyPackageBytes(ctx)
	if err != nil {
		t.Fatalf("creating bob key package: %v", err)
	}
	groupID, err := alice.CreateGroup(ctx)
	if err != nil {
		t.Fatalf("creating group: %v", err)
	}
	_, bobWelcome, err := alice.InviteMember(ctx, groupID, bobKP)
	if err != nil {
		t.Fatalf("inviting bob: %v", err)
	}
	bobGroupID, err := bob.JoinGroup(ctx, bobWelcome)
	if err != nil {
		t.Fatalf("bob joining group: %v", err)
	}

	selfUpdateCommit, err := bob.SelfUpdate(ctx, bobGroupID)
	if err != nil {
		t.Fatalf("bob self update: %v", err)
	}
	if err := alice.ProcessCommit(ctx, groupID, selfUpdateCommit); err != nil {
		t.Fatalf("alice processing bob self update: %v", err)
	}
	msg, err := alice.SendMessage(ctx, groupID, []byte("post-update"))
	if err != nil {
		t.Fatalf("alice sending post-update message: %v", err)
	}
	received, err := bob.ReceiveMessage(ctx, bobGroupID, msg)
	if err != nil {
		t.Fatalf("bob receiving post-update message: %v", err)
	}
	if string(received.Plaintext) != "post-update" {
		t.Fatalf("unexpected plaintext after self update: %q", received.Plaintext)
	}
}

func TestClientRemoveMember(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	cs := ciphersuite.MLS128DHKEMP256
	alice, err := NewClient([]byte("alice"), cs)
	if err != nil {
		t.Fatalf("creating alice client: %v", err)
	}
	bob, err := NewClient([]byte("bob"), cs)
	if err != nil {
		t.Fatalf("creating bob client: %v", err)
	}
	charlie, err := NewClient([]byte("charlie"), cs)
	if err != nil {
		t.Fatalf("creating charlie client: %v", err)
	}
	bobKP, err := bob.FreshKeyPackageBytes(ctx)
	if err != nil {
		t.Fatalf("creating bob key package: %v", err)
	}
	groupID, err := alice.CreateGroup(ctx)
	if err != nil {
		t.Fatalf("creating group: %v", err)
	}
	_, bobWelcome, err := alice.InviteMember(ctx, groupID, bobKP)
	if err != nil {
		t.Fatalf("inviting bob: %v", err)
	}
	bobGroupID, err := bob.JoinGroup(ctx, bobWelcome)
	if err != nil {
		t.Fatalf("bob joining group: %v", err)
	}
	charlieKP, err := charlie.FreshKeyPackageBytes(ctx)
	if err != nil {
		t.Fatalf("creating charlie key package: %v", err)
	}
	commit, charlieWelcome, err := alice.InviteMember(ctx, groupID, charlieKP)
	if err != nil {
		t.Fatalf("inviting charlie: %v", err)
	}
	if err := bob.ProcessCommit(ctx, bobGroupID, commit); err != nil {
		t.Fatalf("bob processing charlie commit: %v", err)
	}
	if _, err := charlie.JoinGroup(ctx, charlieWelcome); err != nil {
		t.Fatalf("charlie joining group: %v", err)
	}

	removeCommit, err := alice.RemoveMember(ctx, groupID, []byte("charlie"))
	if err != nil {
		t.Fatalf("alice removing charlie: %v", err)
	}
	if err := bob.ProcessCommit(ctx, bobGroupID, removeCommit); err != nil {
		t.Fatalf("bob processing remove commit: %v", err)
	}
	bobMembers, err := bob.ListMembers(ctx, bobGroupID)
	if err != nil {
		t.Fatalf("bob listing members after removal: %v", err)
	}
	if len(bobMembers) != 2 {
		t.Fatalf("member count after removal = %d, want 2", len(bobMembers))
	}
	for _, member := range bobMembers {
		if string(member.Identity) == "charlie" {
			t.Fatal("charlie should not remain in member list after removal")
		}
	}
}

func TestClientLeaveGroup(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	cs := ciphersuite.MLS128DHKEMP256
	alice, err := NewClient([]byte("alice"), cs)
	if err != nil {
		t.Fatalf("creating alice client: %v", err)
	}
	bob, err := NewClient([]byte("bob"), cs)
	if err != nil {
		t.Fatalf("creating bob client: %v", err)
	}
	bobKP, err := bob.FreshKeyPackageBytes(ctx)
	if err != nil {
		t.Fatalf("creating bob key package: %v", err)
	}
	groupID, err := alice.CreateGroup(ctx)
	if err != nil {
		t.Fatalf("creating group: %v", err)
	}
	_, bobWelcome, err := alice.InviteMember(ctx, groupID, bobKP)
	if err != nil {
		t.Fatalf("inviting bob: %v", err)
	}
	bobGroupID, err := bob.JoinGroup(ctx, bobWelcome)
	if err != nil {
		t.Fatalf("bob joining group: %v", err)
	}

	// Bob leaves the group. LeaveGroup returns a signed Remove proposal for bob's own leaf: a member cannot
	// commit its own removal (RFC 9420 §12.2), so alice commits the proposal, and that Commit removes bob.
	leaveProposal, err := bob.LeaveGroup(ctx, bobGroupID)
	if err != nil {
		t.Fatalf("bob leaving group: %v", err)
	}
	if len(leaveProposal) == 0 {
		t.Fatal("LeaveGroup returned empty proposal")
	}

	// Bob can no longer operate on the group.
	if _, err := bob.SendMessage(ctx, bobGroupID, []byte("still here?")); !errors.Is(err, ErrGroupNotFound) {
		t.Fatalf("expected ErrGroupNotFound after leave, got %v", err)
	}

	// Alice processes Bob's leave proposal and commits it.
	if err := alice.ProcessPublicMessage(ctx, groupID, leaveProposal); err != nil {
		t.Fatalf("alice processing leave proposal: %v", err)
	}
	if _, _, err := alice.CommitPendingProposals(ctx, groupID); err != nil {
		t.Fatalf("alice committing leave proposal: %v", err)
	}

	// Alice should see only herself as a member.
	members, err := alice.ListMembers(ctx, groupID)
	if err != nil {
		t.Fatalf("listing members: %v", err)
	}
	if len(members) != 1 {
		t.Fatalf("expected 1 member after bob left, got %d", len(members))
	}
	if string(members[0].Identity) != "alice" {
		t.Fatalf("expected remaining member to be alice, got %s", members[0].Identity)
	}
}

func TestClientClose(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	client, err := NewClient([]byte("alice"), ciphersuite.MLS128DHKEMP256)
	if err != nil {
		t.Fatalf("creating client: %v", err)
	}
	if err := client.Close(); err != nil {
		t.Fatalf("closing client: %v", err)
	}
	if err := client.Close(); err != nil {
		t.Fatalf("closing client twice: %v", err)
	}
	if _, err := client.FreshKeyPackageBytes(ctx); !errors.Is(err, ErrClientClosed) {
		t.Fatalf("expected ErrClientClosed, got %v", err)
	}
	if _, err := client.CreateGroup(ctx); !errors.Is(err, ErrClientClosed) {
		t.Fatalf("expected ErrClientClosed from CreateGroup, got %v", err)
	}
}

func TestClientCloseClosesInjectedStore(t *testing.T) {
	t.Parallel()
	store := &closableCountingStore{countingStore: newCountingStore()}
	client, err := NewClient([]byte("alice"), ciphersuite.MLS128DHKEMP256, WithStorage(store, store))
	if err != nil {
		t.Fatalf("creating client: %v", err)
	}
	if err := client.Close(); err != nil {
		t.Fatalf("closing client: %v", err)
	}
	if !store.closed {
		t.Fatal("expected injected closable store to be closed")
	}
}

func TestClientErrorHelpers(t *testing.T) {
	t.Parallel()
	err := fmt.Errorf("wrapping: %w", &group.ErrEpochMismatch{Got: 2, Want: 1})
	if !IsEpochMismatch(err) {
		t.Fatalf("expected IsEpochMismatch=true, got err=%v", err)
	}
	if _, ok := errors.AsType[*ErrEpochMismatch](err); !ok {
		t.Fatalf("expected errors.As(..., *ErrEpochMismatch), got %v", err)
	}

	err = fmt.Errorf("wrapping: %w", &group.ErrGroupIDMismatch{Got: []byte{1}, Want: []byte{2}})
	if !IsGroupIDMismatch(err) {
		t.Fatalf("expected IsGroupIDMismatch=true, got err=%v", err)
	}

	err = fmt.Errorf("wrapping: %w", &group.ErrInvalidSignature{Context: "commit"})
	if !IsInvalidSignature(err) {
		t.Fatalf("expected IsInvalidSignature=true, got err=%v", err)
	}

	err = fmt.Errorf("wrapping: %w", &group.ErrUnknownMember{LeafIndex: 7})
	if !IsUnknownMember(err) {
		t.Fatalf("expected IsUnknownMember=true, got err=%v", err)
	}

	err = fmt.Errorf("wrapping: %w", &group.ErrDecryptionFailed{Reason: "message"})
	if !IsDecryptionFailed(err) {
		t.Fatalf("expected IsDecryptionFailed=true, got err=%v", err)
	}
}

func TestClientWithStorageOption(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store := memorystore.NewStore()
	client, err := NewClient([]byte("alice"), ciphersuite.MLS128DHKEMP256, WithStorage(store, store))
	if err != nil {
		t.Fatalf("creating client with custom storage: %v", err)
	}
	groupID, err := client.CreateGroup(ctx)
	if err != nil {
		t.Fatalf("creating group: %v", err)
	}
	state, err := store.LoadGroupState(ctx, group.NewGroupID(groupID))
	if err != nil {
		t.Fatalf("loading group state from injected store: %v", err)
	}
	if len(state) == 0 {
		t.Fatal("expected injected store to persist non-empty group state")
	}
}

func TestClientGroupNotFoundWithFileStore(t *testing.T) {
	t.Parallel()
	store, err := filestore.NewStore(t.TempDir())
	if err != nil {
		t.Fatalf("creating file store: %v", err)
	}
	client, err := NewClient([]byte("alice"), ciphersuite.MLS128DHKEMP256, WithStorage(store, store))
	if err != nil {
		t.Fatalf("creating client: %v", err)
	}
	_, err = client.ListMembers(context.Background(), []byte("missing-group"))
	if !errors.Is(err, ErrGroupNotFound) {
		t.Fatalf("expected ErrGroupNotFound, got %v", err)
	}
}

func TestClientWithCredentialValidatorRejectsInvite(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	alice, err := NewClient(
		[]byte("alice"),
		ciphersuite.MLS128DHKEMP256,
		WithCredentialValidator(rejectingValidator{rejectIdentity: "bob"}),
	)
	if err != nil {
		t.Fatalf("creating alice client: %v", err)
	}
	bob, err := NewClient([]byte("bob"), ciphersuite.MLS128DHKEMP256)
	if err != nil {
		t.Fatalf("creating bob client: %v", err)
	}
	bobKP, err := bob.FreshKeyPackageBytes(ctx)
	if err != nil {
		t.Fatalf("creating bob key package: %v", err)
	}
	groupID, err := alice.CreateGroup(ctx)
	if err != nil {
		t.Fatalf("creating group: %v", err)
	}
	if _, _, err := alice.InviteMember(ctx, groupID, bobKP); err == nil {
		t.Fatal("expected InviteMember to fail credential validation")
	}
}

func TestClientWithCredentialValidatorRejectsJoin(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	alice, err := NewClient([]byte("alice"), ciphersuite.MLS128DHKEMP256)
	if err != nil {
		t.Fatalf("creating alice client: %v", err)
	}
	bob, err := NewClient(
		[]byte("bob"),
		ciphersuite.MLS128DHKEMP256,
		WithCredentialValidator(rejectingValidator{rejectIdentity: "alice"}),
	)
	if err != nil {
		t.Fatalf("creating bob client: %v", err)
	}
	bobKP, err := bob.FreshKeyPackageBytes(ctx)
	if err != nil {
		t.Fatalf("creating bob key package: %v", err)
	}
	groupID, err := alice.CreateGroup(ctx)
	if err != nil {
		t.Fatalf("creating group: %v", err)
	}
	_, welcome, err := alice.InviteMember(ctx, groupID, bobKP)
	if err != nil {
		t.Fatalf("inviting bob: %v", err)
	}
	if _, err := bob.JoinGroup(ctx, welcome); err == nil {
		t.Fatal("expected JoinGroup to fail credential validation")
	}
}

func TestClientWithPaddingSizeOption(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	alice, err := NewClient([]byte("alice"), ciphersuite.MLS128DHKEMP256, WithPaddingSize(64))
	if err != nil {
		t.Fatalf("creating alice client: %v", err)
	}
	bob, err := NewClient([]byte("bob"), ciphersuite.MLS128DHKEMP256, WithPaddingSize(64))
	if err != nil {
		t.Fatalf("creating bob client: %v", err)
	}
	bobKP, err := bob.FreshKeyPackageBytes(ctx)
	if err != nil {
		t.Fatalf("creating bob key package: %v", err)
	}
	groupID, err := alice.CreateGroup(ctx)
	if err != nil {
		t.Fatalf("creating group: %v", err)
	}
	_, welcome, err := alice.InviteMember(ctx, groupID, bobKP)
	if err != nil {
		t.Fatalf("inviting bob: %v", err)
	}
	bobGroupID, err := bob.JoinGroup(ctx, welcome)
	if err != nil {
		t.Fatalf("bob joining group: %v", err)
	}
	aliceGroup := loadGroupForTest(t, alice, groupID)
	bobGroup := loadGroupForTest(t, bob, bobGroupID)
	if aliceGroup.PaddingSize() != 64 {
		t.Fatalf("alice padding size = %d, want 64", aliceGroup.PaddingSize())
	}
	if bobGroup.PaddingSize() != 64 {
		t.Fatalf("bob padding size = %d, want 64", bobGroup.PaddingSize())
	}
}

func TestClientWithX509Credential(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	cs := ciphersuite.MLS128DHKEMP256
	aliceCert, alicePriv := generateTestCertificate(t)
	bobCert, bobPriv := generateTestCertificate(t)
	alice, err := NewClient([]byte(""), cs, WithX509Credential(aliceCert, alicePriv))
	if err != nil {
		t.Fatalf("creating alice x509 client: %v", err)
	}
	bob, err := NewClient([]byte(""), cs, WithX509Credential(bobCert, bobPriv))
	if err != nil {
		t.Fatalf("creating bob x509 client: %v", err)
	}
	bobKP, err := bob.FreshKeyPackageBytes(ctx)
	if err != nil {
		t.Fatalf("creating bob key package: %v", err)
	}
	groupID, err := alice.CreateGroup(ctx)
	if err != nil {
		t.Fatalf("creating group: %v", err)
	}
	_, welcome, err := alice.InviteMember(ctx, groupID, bobKP)
	if err != nil {
		t.Fatalf("inviting bob: %v", err)
	}
	bobGroupID, err := bob.JoinGroup(ctx, welcome)
	if err != nil {
		t.Fatalf("bob joining group: %v", err)
	}
	if !bytes.Equal(groupID, bobGroupID) {
		t.Fatalf("group IDs differ: alice=%x bob=%x", groupID, bobGroupID)
	}
	msg, err := alice.SendMessage(ctx, groupID, []byte("hello x509"))
	if err != nil {
		t.Fatalf("alice sending message: %v", err)
	}
	received, err := bob.ReceiveMessage(ctx, bobGroupID, msg)
	if err != nil {
		t.Fatalf("bob receiving message: %v", err)
	}
	if string(received.Plaintext) != "hello x509" {
		t.Fatalf("unexpected plaintext: %q", received.Plaintext)
	}
	if !bytes.Equal(received.SenderIdentity, aliceCert) {
		t.Fatal("sender identity should carry the sender certificate bytes")
	}
}

func TestClientWithX509CredentialRejectsEd25519Suite(t *testing.T) {
	t.Parallel()
	certDER, privKey := generateTestCertificate(t)
	if _, err := NewClient([]byte(""), ciphersuite.MLS128DHKEMX25519, WithX509Credential(certDER, privKey)); err == nil {
		t.Fatal("expected X.509 client creation to fail for Ed25519 suite")
	}
}

func TestClientWithCacheNoneLoadsEveryRead(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store := newCountingStore()
	writer, err := NewClient([]byte("writer"), ciphersuite.MLS128DHKEMP256, WithStorage(store, store))
	if err != nil {
		t.Fatalf("creating writer client: %v", err)
	}
	groupID, err := writer.CreateGroup(ctx)
	if err != nil {
		t.Fatalf("creating group: %v", err)
	}
	store.loadCalls = 0
	reader, err := NewClient([]byte("reader"), ciphersuite.MLS128DHKEMP256, WithStorage(store, store), WithCacheStrategy(CacheNone))
	if err != nil {
		t.Fatalf("creating reader client: %v", err)
	}
	if _, err := reader.ListMembers(ctx, groupID); err != nil {
		t.Fatalf("first ListMembers: %v", err)
	}
	if _, err := reader.ListMembers(ctx, groupID); err != nil {
		t.Fatalf("second ListMembers: %v", err)
	}
	if store.loadCalls != 2 {
		t.Fatalf("load calls = %d, want 2 for CacheNone", store.loadCalls)
	}
}

func TestClientWithCacheAlwaysCachesLoadedGroup(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store := newCountingStore()
	writer, err := NewClient([]byte("writer"), ciphersuite.MLS128DHKEMP256, WithStorage(store, store))
	if err != nil {
		t.Fatalf("creating writer client: %v", err)
	}
	groupID, err := writer.CreateGroup(ctx)
	if err != nil {
		t.Fatalf("creating group: %v", err)
	}
	store.loadCalls = 0
	reader, err := NewClient([]byte("reader"), ciphersuite.MLS128DHKEMP256, WithStorage(store, store), WithCacheStrategy(CacheAlways))
	if err != nil {
		t.Fatalf("creating reader client: %v", err)
	}
	if _, err := reader.ListMembers(ctx, groupID); err != nil {
		t.Fatalf("first ListMembers: %v", err)
	}
	if _, err := reader.ListMembers(ctx, groupID); err != nil {
		t.Fatalf("second ListMembers: %v", err)
	}
	if store.loadCalls != 1 {
		t.Fatalf("load calls = %d, want 1 for CacheAlways", store.loadCalls)
	}
	if _, ok := reader.groupEntries[groupCacheKeyBytes(groupID)]; !ok {
		t.Fatal("expected group to be present in cache")
	}
}

func TestClientCommitPendingProposalsWithTwoAdds(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	cs := ciphersuite.MLS128DHKEMP256
	alice, err := NewClient([]byte("alice"), cs)
	if err != nil {
		t.Fatalf("creating alice client: %v", err)
	}
	bob, err := NewClient([]byte("bob"), cs)
	if err != nil {
		t.Fatalf("creating bob client: %v", err)
	}
	charlie, err := NewClient([]byte("charlie"), cs)
	if err != nil {
		t.Fatalf("creating charlie client: %v", err)
	}
	dave, err := NewClient([]byte("dave"), cs)
	if err != nil {
		t.Fatalf("creating dave client: %v", err)
	}

	bobKP, err := bob.FreshKeyPackageBytes(ctx)
	if err != nil {
		t.Fatalf("creating bob key package: %v", err)
	}
	groupID, err := alice.CreateGroup(ctx)
	if err != nil {
		t.Fatalf("creating group: %v", err)
	}
	_, bobWelcome, err := alice.InviteMember(ctx, groupID, bobKP)
	if err != nil {
		t.Fatalf("inviting bob: %v", err)
	}
	bobGroupID, err := bob.JoinGroup(ctx, bobWelcome)
	if err != nil {
		t.Fatalf("bob joining group: %v", err)
	}

	charlieKP, err := charlie.FreshKeyPackageBytes(ctx)
	if err != nil {
		t.Fatalf("creating charlie key package: %v", err)
	}
	daveKP, err := dave.FreshKeyPackageBytes(ctx)
	if err != nil {
		t.Fatalf("creating dave key package: %v", err)
	}
	if _, err := alice.ProposeAddMember(ctx, groupID, charlieKP); err != nil {
		t.Fatalf("proposing charlie add: %v", err)
	}
	if _, err := alice.ProposeAddMember(ctx, groupID, daveKP); err != nil {
		t.Fatalf("proposing dave add: %v", err)
	}

	commit, welcome, err := alice.CommitPendingProposals(ctx, groupID)
	if err != nil {
		t.Fatalf("committing pending proposals: %v", err)
	}
	if len(welcome) == 0 {
		t.Fatal("expected welcome bytes for add proposals")
	}
	if err := bob.ProcessCommit(ctx, bobGroupID, commit); err != nil {
		t.Fatalf("bob processing batched commit: %v", err)
	}
	charlieGroupID, err := charlie.JoinGroup(ctx, welcome)
	if err != nil {
		t.Fatalf("charlie joining from batched welcome: %v", err)
	}
	daveGroupID, err := dave.JoinGroup(ctx, welcome)
	if err != nil {
		t.Fatalf("dave joining from batched welcome: %v", err)
	}
	if !bytes.Equal(groupID, charlieGroupID) || !bytes.Equal(groupID, daveGroupID) {
		t.Fatal("joined group IDs do not match creator group")
	}
	members, err := alice.ListMembers(ctx, groupID)
	if err != nil {
		t.Fatalf("listing members after batched add: %v", err)
	}
	if len(members) != 4 {
		t.Fatalf("member count = %d, want 4", len(members))
	}
}

func TestClientCommitPendingProposalsRemove(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	cs := ciphersuite.MLS128DHKEMP256
	alice, err := NewClient([]byte("alice"), cs)
	if err != nil {
		t.Fatalf("creating alice client: %v", err)
	}
	bob, err := NewClient([]byte("bob"), cs)
	if err != nil {
		t.Fatalf("creating bob client: %v", err)
	}
	charlie, err := NewClient([]byte("charlie"), cs)
	if err != nil {
		t.Fatalf("creating charlie client: %v", err)
	}
	bobKP, err := bob.FreshKeyPackageBytes(ctx)
	if err != nil {
		t.Fatalf("creating bob key package: %v", err)
	}
	groupID, err := alice.CreateGroup(ctx)
	if err != nil {
		t.Fatalf("creating group: %v", err)
	}
	_, bobWelcome, err := alice.InviteMember(ctx, groupID, bobKP)
	if err != nil {
		t.Fatalf("inviting bob: %v", err)
	}
	bobGroupID, err := bob.JoinGroup(ctx, bobWelcome)
	if err != nil {
		t.Fatalf("bob joining group: %v", err)
	}
	charlieKP, err := charlie.FreshKeyPackageBytes(ctx)
	if err != nil {
		t.Fatalf("creating charlie key package: %v", err)
	}
	commit, charlieWelcome, err := alice.InviteMember(ctx, groupID, charlieKP)
	if err != nil {
		t.Fatalf("inviting charlie: %v", err)
	}
	if err := bob.ProcessCommit(ctx, bobGroupID, commit); err != nil {
		t.Fatalf("bob processing charlie commit: %v", err)
	}
	if _, err := charlie.JoinGroup(ctx, charlieWelcome); err != nil {
		t.Fatalf("charlie joining group: %v", err)
	}

	proposalBytes, err := alice.ProposeRemoveMember(ctx, groupID, []byte("charlie"))
	if err != nil {
		t.Fatalf("proposing remove member: %v", err)
	}
	if len(proposalBytes) == 0 {
		t.Fatal("expected signed proposal bytes")
	}
	commit, welcome, err := alice.CommitPendingProposals(ctx, groupID)
	if err != nil {
		t.Fatalf("committing remove proposal: %v", err)
	}
	if len(welcome) != 0 {
		t.Fatalf("unexpected welcome bytes for remove-only commit: %x", welcome)
	}
	if err := bob.ProcessCommit(ctx, bobGroupID, commit); err != nil {
		t.Fatalf("bob processing remove commit: %v", err)
	}
	members, err := bob.ListMembers(ctx, bobGroupID)
	if err != nil {
		t.Fatalf("listing members after remove commit: %v", err)
	}
	if len(members) != 2 {
		t.Fatalf("member count = %d, want 2", len(members))
	}
	for _, member := range members {
		if string(member.Identity) == "charlie" {
			t.Fatal("charlie should not remain after remove commit")
		}
	}
}

func TestClientExternalJoin(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	cs := ciphersuite.MLS128DHKEMP256
	alice, err := NewClient([]byte("alice"), cs)
	if err != nil {
		t.Fatalf("creating alice client: %v", err)
	}
	charlie, err := NewClient([]byte("charlie"), cs)
	if err != nil {
		t.Fatalf("creating charlie client: %v", err)
	}
	groupID, err := alice.CreateGroup(ctx)
	if err != nil {
		t.Fatalf("creating group: %v", err)
	}
	groupInfo, err := alice.GroupInfo(ctx, groupID)
	if err != nil {
		t.Fatalf("getting group info: %v", err)
	}
	charlieGroupID, commit, err := charlie.ExternalJoin(ctx, groupInfo)
	if err != nil {
		t.Fatalf("external join: %v", err)
	}
	if !bytes.Equal(groupID, charlieGroupID) {
		t.Fatalf("group IDs differ: alice=%x charlie=%x", groupID, charlieGroupID)
	}
	if err := alice.ProcessCommit(ctx, groupID, commit); err != nil {
		t.Fatalf("alice processing external commit: %v", err)
	}
	msg, err := alice.SendMessage(ctx, groupID, []byte("hello external"))
	if err != nil {
		t.Fatalf("alice sending message: %v", err)
	}
	received, err := charlie.ReceiveMessage(ctx, charlieGroupID, msg)
	if err != nil {
		t.Fatalf("charlie receiving external-join message: %v", err)
	}
	if string(received.Plaintext) != "hello external" {
		t.Fatalf("unexpected plaintext: %q", received.Plaintext)
	}
	if string(received.SenderIdentity) != "alice" {
		t.Fatalf("unexpected sender identity: %q", received.SenderIdentity)
	}
	members, err := alice.ListMembers(ctx, groupID)
	if err != nil {
		t.Fatalf("listing members after external join: %v", err)
	}
	if len(members) != 2 {
		t.Fatalf("member count = %d, want 2", len(members))
	}
}

func TestClientEventHandlerInviteAndReceive(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	events := make(chan GroupEvent, 8)
	cs := ciphersuite.MLS128DHKEMP256
	alice, err := NewClient([]byte("alice"), cs, WithEventHandler(func(event GroupEvent) {
		events <- event
	}))
	if err != nil {
		t.Fatalf("creating alice client: %v", err)
	}
	bob, err := NewClient([]byte("bob"), cs, WithEventHandler(func(event GroupEvent) {
		events <- event
	}))
	if err != nil {
		t.Fatalf("creating bob client: %v", err)
	}
	bobKP, err := bob.FreshKeyPackageBytes(ctx)
	if err != nil {
		t.Fatalf("creating bob key package: %v", err)
	}
	groupID, err := alice.CreateGroup(ctx)
	if err != nil {
		t.Fatalf("creating group: %v", err)
	}
	_, welcome, err := alice.InviteMember(ctx, groupID, bobKP)
	if err != nil {
		t.Fatalf("inviting bob: %v", err)
	}
	seen := awaitEventTypes(t, events, EventMemberJoined, EventEpochAdvanced)
	joinEvent := seen[EventMemberJoined]
	if string(joinEvent.MemberIdentity) != "bob" {
		t.Fatalf("member joined identity = %q, want bob", joinEvent.MemberIdentity)
	}
	if !bytes.Equal(joinEvent.GroupID, groupID) {
		t.Fatalf("member joined group id mismatch")
	}
	bobGroupID, err := bob.JoinGroup(ctx, welcome)
	if err != nil {
		t.Fatalf("bob joining group: %v", err)
	}
	msg, err := alice.SendMessage(ctx, groupID, []byte("hello events"))
	if err != nil {
		t.Fatalf("alice sending message: %v", err)
	}
	received, err := bob.ReceiveMessage(ctx, bobGroupID, msg)
	if err != nil {
		t.Fatalf("bob receiving message: %v", err)
	}
	if string(received.Plaintext) != "hello events" {
		t.Fatalf("unexpected plaintext: %q", received.Plaintext)
	}
	messageEvent := awaitEventType(t, events, EventMessageReceived)
	if string(messageEvent.MemberIdentity) != "alice" {
		t.Fatalf("message event identity = %q, want alice", messageEvent.MemberIdentity)
	}
	if !bytes.Equal(messageEvent.GroupID, bobGroupID) {
		t.Fatalf("message event group id mismatch")
	}
}

func TestClientEventHandlerSelfUpdateAndRemove(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	events := make(chan GroupEvent, 16)
	cs := ciphersuite.MLS128DHKEMP256
	alice, err := NewClient([]byte("alice"), cs, WithEventHandler(func(event GroupEvent) {
		events <- event
	}))
	if err != nil {
		t.Fatalf("creating alice client: %v", err)
	}
	bob, err := NewClient([]byte("bob"), cs)
	if err != nil {
		t.Fatalf("creating bob client: %v", err)
	}
	bobKP, err := bob.FreshKeyPackageBytes(ctx)
	if err != nil {
		t.Fatalf("creating bob key package: %v", err)
	}
	groupID, err := alice.CreateGroup(ctx)
	if err != nil {
		t.Fatalf("creating group: %v", err)
	}
	_, bobWelcome, err := alice.InviteMember(ctx, groupID, bobKP)
	if err != nil {
		t.Fatalf("inviting bob: %v", err)
	}
	_, err = bob.JoinGroup(ctx, bobWelcome)
	if err != nil {
		t.Fatalf("bob joining group: %v", err)
	}
	_ = awaitEventTypes(t, events, EventMemberJoined, EventEpochAdvanced)

	if _, err := alice.SelfUpdate(ctx, groupID); err != nil {
		t.Fatalf("alice self update: %v", err)
	}
	seen := awaitEventTypes(t, events, EventSelfUpdated, EventEpochAdvanced)
	selfUpdateEvent := seen[EventSelfUpdated]
	if string(selfUpdateEvent.MemberIdentity) != "alice" {
		t.Fatalf("self update identity = %q, want alice", selfUpdateEvent.MemberIdentity)
	}

	if _, err := alice.RemoveMember(ctx, groupID, []byte("bob")); err != nil {
		t.Fatalf("alice removing bob: %v", err)
	}
	seen = awaitEventTypes(t, events, EventMemberRemoved, EventEpochAdvanced)
	removeEvent := seen[EventMemberRemoved]
	if string(removeEvent.MemberIdentity) != "bob" {
		t.Fatalf("remove identity = %q, want bob", removeEvent.MemberIdentity)
	}
}

// TestClientStagedCommit_Confirm verifies the happy path of the staged commit API:
// CommitPendingProposalsStaged → ConfirmPendingCommit → new member can join.
func TestClientStagedCommit_Confirm(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	cs := ciphersuite.MLS128DHKEMP256

	alice, err := NewClient([]byte("alice"), cs)
	if err != nil {
		t.Fatalf("NewClient(alice): %v", err)
	}
	bob, err := NewClient([]byte("bob"), cs)
	if err != nil {
		t.Fatalf("NewClient(bob): %v", err)
	}
	carol, err := NewClient([]byte("carol"), cs)
	if err != nil {
		t.Fatalf("NewClient(carol): %v", err)
	}

	// Alice creates group and invites Bob → epoch 1.
	bobKP, err := bob.FreshKeyPackageBytes(ctx)
	if err != nil {
		t.Fatalf("FreshKeyPackageBytes(bob): %v", err)
	}
	groupID, err := alice.CreateGroup(ctx)
	if err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}
	_, bobWelcome, err := alice.InviteMember(ctx, groupID, bobKP)
	if err != nil {
		t.Fatalf("InviteMember(bob): %v", err)
	}
	bobGroupID, err := bob.JoinGroup(ctx, bobWelcome)
	if err != nil {
		t.Fatalf("JoinGroup(bob): %v", err)
	}

	// Propose adding Carol; Bob receives the proposal (simulating DS fan-out).
	carolKP, err := carol.FreshKeyPackageBytes(ctx)
	if err != nil {
		t.Fatalf("FreshKeyPackageBytes(carol): %v", err)
	}
	aliceProposalBytes, err := alice.ProposeAddMember(ctx, groupID, carolKP)
	if err != nil {
		t.Fatalf("ProposeAddMember(carol): %v", err)
	}
	if err := bob.ProcessPublicMessage(ctx, bobGroupID, aliceProposalBytes); err != nil {
		t.Fatalf("bob ProcessPublicMessage(proposal): %v", err)
	}

	// Stage the commit — epoch must NOT advance yet.
	handle, err := alice.CommitPendingProposalsStaged(ctx, groupID)
	if err != nil {
		t.Fatalf("CommitPendingProposalsStaged: %v", err)
	}
	epochAfterStage, err := alice.Epoch(ctx, groupID)
	if err != nil {
		t.Fatalf("Epoch after stage: %v", err)
	}
	if epochAfterStage != 1 {
		t.Fatalf("epoch after stage = %d, want 1 (staged commit must not advance epoch)", epochAfterStage)
	}

	// Confirm — epoch advances to 2 and welcome for Carol is produced.
	welcomeBytes, err := alice.ConfirmPendingCommit(ctx, handle)
	if err != nil {
		t.Fatalf("ConfirmPendingCommit: %v", err)
	}
	if len(welcomeBytes) == 0 {
		t.Fatal("ConfirmPendingCommit returned empty welcome for Add proposal")
	}

	// Bob processes the commit.
	if err := bob.ProcessCommit(ctx, bobGroupID, handle.CommitBytes()); err != nil {
		t.Fatalf("bob ProcessCommit: %v", err)
	}

	// Carol joins.
	carolGroupID, err := carol.JoinGroup(ctx, welcomeBytes)
	if err != nil {
		t.Fatalf("carol JoinGroup: %v", err)
	}
	if !bytes.Equal(carolGroupID, groupID) {
		t.Fatalf("carol group ID mismatch")
	}

	// All three members must be present.
	members, err := alice.ListMembers(ctx, groupID)
	if err != nil {
		t.Fatalf("ListMembers: %v", err)
	}
	if len(members) != 3 {
		t.Fatalf("member count = %d, want 3 (alice, bob, carol)", len(members))
	}

	// Alice and Carol must share the same epoch.
	aliceEpoch, _ := alice.Epoch(ctx, groupID)
	carolEpoch, _ := carol.Epoch(ctx, carolGroupID)
	if aliceEpoch != carolEpoch {
		t.Fatalf("epoch mismatch: alice=%d carol=%d", aliceEpoch, carolEpoch)
	}
}

// TestClientStagedCommit_Discard verifies that DiscardPendingCommit rolls back
// the group to StateOperational with proposals preserved, and the group can then
// commit normally.
func TestClientStagedCommit_Discard(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	cs := ciphersuite.MLS128DHKEMP256

	alice, err := NewClient([]byte("alice"), cs)
	if err != nil {
		t.Fatalf("NewClient(alice): %v", err)
	}
	bob, err := NewClient([]byte("bob"), cs)
	if err != nil {
		t.Fatalf("NewClient(bob): %v", err)
	}
	carol, err := NewClient([]byte("carol"), cs)
	if err != nil {
		t.Fatalf("NewClient(carol): %v", err)
	}

	// Alice creates group and invites Bob.
	bobKP, err := bob.FreshKeyPackageBytes(ctx)
	if err != nil {
		t.Fatalf("FreshKeyPackageBytes(bob): %v", err)
	}
	groupID, err := alice.CreateGroup(ctx)
	if err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}
	_, bobWelcome, err := alice.InviteMember(ctx, groupID, bobKP)
	if err != nil {
		t.Fatalf("InviteMember(bob): %v", err)
	}
	if _, err := bob.JoinGroup(ctx, bobWelcome); err != nil {
		t.Fatalf("JoinGroup(bob): %v", err)
	}

	// Propose adding Carol.
	carolKP, err := carol.FreshKeyPackageBytes(ctx)
	if err != nil {
		t.Fatalf("FreshKeyPackageBytes(carol): %v", err)
	}
	if _, err := alice.ProposeAddMember(ctx, groupID, carolKP); err != nil {
		t.Fatalf("ProposeAddMember(carol): %v", err)
	}

	// Stage a commit.
	handle, err := alice.CommitPendingProposalsStaged(ctx, groupID)
	if err != nil {
		t.Fatalf("CommitPendingProposalsStaged: %v", err)
	}

	// Discard it (simulating DS rejecting our commit).
	if err := alice.DiscardPendingCommit(ctx, handle); err != nil {
		t.Fatalf("DiscardPendingCommit: %v", err)
	}

	// Epoch must still be 1.
	epoch, err := alice.Epoch(ctx, groupID)
	if err != nil {
		t.Fatalf("Epoch after discard: %v", err)
	}
	if epoch != 1 {
		t.Fatalf("epoch after discard = %d, want 1", epoch)
	}

	// Proposals must still be stored so Alice can re-commit.
	aliceGroup := loadGroupForTest(t, alice, groupID)
	if len(aliceGroup.StoredProposals()) == 0 {
		t.Fatal("proposals were lost after DiscardPendingCommit")
	}

	// Alice can commit normally after discarding.
	commit, welcome, err := alice.CommitPendingProposals(ctx, groupID)
	if err != nil {
		t.Fatalf("CommitPendingProposals after discard: %v", err)
	}
	if len(welcome) == 0 {
		t.Fatal("expected welcome after re-commit")
	}
	_ = commit

	// Epoch must now be 2.
	epoch, err = alice.Epoch(ctx, groupID)
	if err != nil {
		t.Fatalf("Epoch after commit: %v", err)
	}
	if epoch != 2 {
		t.Fatalf("epoch after commit = %d, want 2", epoch)
	}

	// Carol can join with the welcome from the re-commit.
	if _, err := carol.JoinGroup(ctx, welcome); err != nil {
		t.Fatalf("carol JoinGroup after re-commit: %v", err)
	}
}

// TestClientStagedCommit_ConcurrentCommitConflict is a regression test for the
// two bugs found in the DAVE Discord bot:
//  1. CacheAlways poisoned rollback: loadGroupEntry returned the in-memory
//     post-commit group instead of the store-restored pre-commit state.
//  2. proposalByRef not rebuilt after UnmarshalGroupState: any commit by-reference
//     after state restore failed with "unknown proposal reference in commit".
//
// The test simulates the DS picking Bob's commit over Alice's while both have the
// same pending Add proposal for Carol, using CacheAlways (the mode that triggers #1).
func TestClientStagedCommit_ConcurrentCommitConflict(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	cs := ciphersuite.MLS128DHKEMP256

	// Use CacheAlways to trigger the cache-poisoning bug (#1).
	alice, err := NewClient([]byte("alice"), cs, WithCacheStrategy(CacheAlways))
	if err != nil {
		t.Fatalf("NewClient(alice): %v", err)
	}
	bob, err := NewClient([]byte("bob"), cs, WithCacheStrategy(CacheAlways))
	if err != nil {
		t.Fatalf("NewClient(bob): %v", err)
	}
	carol, err := NewClient([]byte("carol"), cs)
	if err != nil {
		t.Fatalf("NewClient(carol): %v", err)
	}

	// Alice creates group and invites Bob → epoch 1.
	bobKP, err := bob.FreshKeyPackageBytes(ctx)
	if err != nil {
		t.Fatalf("FreshKeyPackageBytes(bob): %v", err)
	}
	groupID, err := alice.CreateGroup(ctx)
	if err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}
	_, bobWelcome, err := alice.InviteMember(ctx, groupID, bobKP)
	if err != nil {
		t.Fatalf("InviteMember(bob): %v", err)
	}
	bobGroupID, err := bob.JoinGroup(ctx, bobWelcome)
	if err != nil {
		t.Fatalf("JoinGroup(bob): %v", err)
	}

	// Alice proposes adding Carol; Bob receives the proposal.
	carolKP, err := carol.FreshKeyPackageBytes(ctx)
	if err != nil {
		t.Fatalf("FreshKeyPackageBytes(carol): %v", err)
	}
	aliceProposalBytes, err := alice.ProposeAddMember(ctx, groupID, carolKP)
	if err != nil {
		t.Fatalf("ProposeAddMember(carol): %v", err)
	}
	if err := bob.ProcessPublicMessage(ctx, bobGroupID, aliceProposalBytes); err != nil {
		t.Fatalf("bob ProcessPublicMessage(proposal): %v", err)
	}

	// Both stage a commit for the same Add proposal (concurrent commit scenario).
	handleAlice, err := alice.CommitPendingProposalsStaged(ctx, groupID)
	if err != nil {
		t.Fatalf("alice CommitPendingProposalsStaged: %v", err)
	}
	handleBob, err := bob.CommitPendingProposalsStaged(ctx, bobGroupID)
	if err != nil {
		t.Fatalf("bob CommitPendingProposalsStaged: %v", err)
	}

	// DS picks Bob's commit. Alice discards hers and processes Bob's.
	if err := alice.DiscardPendingCommit(ctx, handleAlice); err != nil {
		t.Fatalf("alice DiscardPendingCommit: %v", err)
	}
	// Bug #1: with CacheAlways, alice's in-memory group was still at epoch N+1
	// (post-commit) after DiscardPendingCommit. ProcessCommit would then fail with
	// "invalid membership tag" because it tried to apply Bob's commit on top of
	// a group that was already at epoch N+1.
	if err := alice.ProcessCommit(ctx, groupID, handleBob.CommitBytes()); err != nil {
		t.Fatalf("alice ProcessCommit(bob's commit): %v — CacheAlways rollback bug may be present", err)
	}

	// Bob confirms his commit and produces the Welcome for Carol.
	welcomeBytes, err := bob.ConfirmPendingCommit(ctx, handleBob)
	if err != nil {
		t.Fatalf("bob ConfirmPendingCommit: %v", err)
	}
	if len(welcomeBytes) == 0 {
		t.Fatal("expected welcome bytes for Carol")
	}

	// Carol joins.
	carolGroupID, err := carol.JoinGroup(ctx, welcomeBytes)
	if err != nil {
		t.Fatalf("carol JoinGroup: %v", err)
	}
	if !bytes.Equal(carolGroupID, groupID) {
		t.Fatalf("carol group ID mismatch")
	}

	// Critical assertions: all three members must converge on epoch 2 with
	// identical export secrets (proving they share the same epoch key material).
	aliceEpoch, err := alice.Epoch(ctx, groupID)
	if err != nil {
		t.Fatalf("alice Epoch: %v", err)
	}
	bobEpoch, err := bob.Epoch(ctx, bobGroupID)
	if err != nil {
		t.Fatalf("bob Epoch: %v", err)
	}
	carolEpoch, err := carol.Epoch(ctx, carolGroupID)
	if err != nil {
		t.Fatalf("carol Epoch: %v", err)
	}
	if aliceEpoch != 2 || bobEpoch != 2 || carolEpoch != 2 {
		t.Fatalf("epoch mismatch: alice=%d bob=%d carol=%d, want all 2", aliceEpoch, bobEpoch, carolEpoch)
	}

	aliceExport, err := alice.Export(ctx, groupID, "test", []byte("ctx"), 32)
	if err != nil {
		t.Fatalf("alice Export: %v", err)
	}
	bobExport, err := bob.Export(ctx, bobGroupID, "test", []byte("ctx"), 32)
	if err != nil {
		t.Fatalf("bob Export: %v", err)
	}
	carolExport, err := carol.Export(ctx, carolGroupID, "test", []byte("ctx"), 32)
	if err != nil {
		t.Fatalf("carol Export: %v", err)
	}
	if !bytes.Equal(aliceExport, bobExport) {
		t.Error("alice and bob export secrets differ — epoch key material diverged")
	}
	if !bytes.Equal(aliceExport, carolExport) {
		t.Error("alice and carol export secrets differ — epoch key material diverged")
	}

	// All three must be listed as members.
	members, err := alice.ListMembers(ctx, groupID)
	if err != nil {
		t.Fatalf("alice ListMembers: %v", err)
	}
	if len(members) != 3 {
		t.Fatalf("alice sees %d members, want 3", len(members))
	}
}

func TestClientProposeGroupContextExtensions(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	cs := ciphersuite.MLS128DHKEMP256
	alice, err := NewClient([]byte("alice"), cs)
	if err != nil {
		t.Fatalf("creating alice client: %v", err)
	}
	groupID, err := alice.CreateGroup(ctx)
	if err != nil {
		t.Fatalf("creating group: %v", err)
	}

	// Build TLS-encoded extensions: extension_type(uint16) + extension_data(VLBytes)
	w := tls.NewWriter()
	w.WriteUint16(uint16(mlsext.ExtensionTypeApplicationID))
	extData := []byte("test-app-id")
	w.WriteVLBytes(extData)
	extensionsBytes := w.Bytes()

	msg, err := alice.ProposeGroupContextExtensions(ctx, groupID, extensionsBytes)
	if err != nil {
		t.Fatalf("ProposeGroupContextExtensions: %v", err)
	}
	if len(msg) == 0 {
		t.Fatal("expected non-empty proposal message")
	}
}

func TestClientProposeGroupContextExtensions_Empty(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	cs := ciphersuite.MLS128DHKEMP256
	alice, err := NewClient([]byte("alice"), cs)
	if err != nil {
		t.Fatalf("creating alice client: %v", err)
	}
	groupID, err := alice.CreateGroup(ctx)
	if err != nil {
		t.Fatalf("creating group: %v", err)
	}

	msg, err := alice.ProposeGroupContextExtensions(ctx, groupID, nil)
	if err != nil {
		t.Fatalf("ProposeGroupContextExtensions: %v", err)
	}
	if len(msg) == 0 {
		t.Fatal("expected non-empty proposal message")
	}
}

func TestClientProposeResumptionPSK(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	cs := ciphersuite.MLS128DHKEMP256
	alice, err := NewClient([]byte("alice"), cs)
	if err != nil {
		t.Fatalf("creating alice client: %v", err)
	}
	bob, err := NewClient([]byte("bob"), cs)
	if err != nil {
		t.Fatalf("creating bob client: %v", err)
	}
	bobKP, err := bob.FreshKeyPackageBytes(ctx)
	if err != nil {
		t.Fatalf("creating bob key package: %v", err)
	}
	groupID, err := alice.CreateGroup(ctx)
	if err != nil {
		t.Fatalf("creating group: %v", err)
	}
	_, welcome, err := alice.InviteMember(ctx, groupID, bobKP)
	if err != nil {
		t.Fatalf("inviting bob: %v", err)
	}
	if _, err := bob.JoinGroup(ctx, welcome); err != nil {
		t.Fatalf("bob joining group: %v", err)
	}

	// Propose resumption PSK from epoch 0
	msg, err := alice.ProposeResumptionPSK(ctx, groupID, 0)
	if err != nil {
		t.Fatalf("ProposeResumptionPSK: %v", err)
	}
	if len(msg) == 0 {
		t.Fatal("expected non-empty proposal message")
	}
}

func TestClientProposeReInit(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	cs := ciphersuite.MLS128DHKEMP256
	alice, err := NewClient([]byte("alice"), cs)
	if err != nil {
		t.Fatalf("creating alice client: %v", err)
	}
	groupID, err := alice.CreateGroup(ctx)
	if err != nil {
		t.Fatalf("creating group: %v", err)
	}

	newGroupID := []byte("new-group-id-proposal")
	msg, err := alice.ProposeReInit(ctx, groupID, newGroupID)
	if err != nil {
		t.Fatalf("ProposeReInit: %v", err)
	}
	if len(msg) == 0 {
		t.Fatal("expected non-empty proposal message")
	}
}

// TestClientJoinUnsupportedCipherSuite verifies that join operations reject
// unsupported cipher suites without panicking.
func TestClientJoinUnsupportedCipherSuite(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	cs := ciphersuite.MLS128DHKEMP256

	alice, err := NewClient([]byte("alice"), cs)
	if err != nil {
		t.Fatalf("NewClient(alice): %v", err)
	}
	t.Cleanup(func() { _ = alice.Close() })
	bob, err := NewClient([]byte("bob"), cs)
	if err != nil {
		t.Fatalf("NewClient(bob): %v", err)
	}
	t.Cleanup(func() { _ = bob.Close() })
	charlie, err := NewClient([]byte("charlie"), cs)
	if err != nil {
		t.Fatalf("NewClient(charlie): %v", err)
	}
	t.Cleanup(func() { _ = charlie.Close() })
	groupID, err := alice.CreateGroup(ctx)
	if err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}
	groupInfo, err := alice.GroupInfo(ctx, groupID)
	if err != nil {
		t.Fatalf("GroupInfo: %v", err)
	}

	for _, suite := range []uint16{0x0080, 0x0000, 0xFFFF} {
		t.Run(fmt.Sprintf("JoinGroup/cs=0x%04x", suite), func(t *testing.T) {
			if _, err := bob.FreshKeyPackageBytes(t.Context()); err != nil {
				t.Fatalf("FreshKeyPackageBytes: %v", err)
			}
			// 4 bytes: cipher_suite, empty secrets<V>, empty encrypted_group_info<V>.
			welcome := []byte{byte(suite >> 8), byte(suite), 0x00, 0x00}
			func() {
				defer func() {
					if r := recover(); r != nil {
						t.Fatalf("JoinGroup panicked: %v", r)
					}
				}()
				if _, err := bob.JoinGroup(t.Context(), welcome); !errors.Is(err, group.ErrUnsupportedCipherSuite) {
					t.Fatalf("JoinGroup err = %v, want group.ErrUnsupportedCipherSuite", err)
				}
			}()
		})
	}

	// Control: the genuine GroupInfo, with its own cipher suite, must still be accepted.
	t.Run("ExternalJoin/control", func(t *testing.T) {
		if _, _, err := charlie.ExternalJoin(t.Context(), groupInfo); err != nil {
			t.Fatalf("ExternalJoin(genuine GroupInfo): %v", err)
		}
	})

	for _, suite := range []uint16{0x0080, 0x0000, 0xFFFF} {
		t.Run(fmt.Sprintf("ExternalJoin/cs=0x%04x", suite), func(t *testing.T) {
			// GroupInfo starts with version (2 bytes) followed by cipher_suite (2 bytes).
			patched := bytes.Clone(groupInfo)
			patched[2], patched[3] = byte(suite>>8), byte(suite)
			if _, _, err := charlie.ExternalJoin(t.Context(), patched); !errors.Is(err, group.ErrUnsupportedCipherSuite) {
				t.Fatalf("ExternalJoin err = %v, want group.ErrUnsupportedCipherSuite", err)
			}
		})
	}
}

func TestClientClosePreservesIdentity(t *testing.T) {
	t.Parallel()

	c, err := NewClient([]byte("alice"), ciphersuite.MLS128DHKEMP256)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	before := bytes.Clone(c.identity)
	if len(before) == 0 {
		t.Fatal("client identity is empty")
	}

	if err := c.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if !bytes.Equal(c.identity, before) {
		t.Fatalf("identity after Close = %q, want %q", c.identity, before)
	}
}

func TestClientSelfUpdateConcurrentClose(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	for round := 0; round < 20; round++ {
		c, err := NewClient([]byte("alice"), ciphersuite.MLS128DHKEMP256)
		if err != nil {
			t.Fatalf("round %d: NewClient: %v", round, err)
		}
		groupID, err := c.CreateGroup(ctx)
		if err != nil {
			t.Fatalf("round %d: CreateGroup: %v", round, err)
		}

		start := make(chan struct{})
		errs := make(chan error, 2)

		var wg sync.WaitGroup
		wg.Go(func() {
			<-start
			if _, err := c.SelfUpdate(ctx, groupID); err != nil && !errors.Is(err, ErrClientClosed) {
				errs <- err
			}
		})
		wg.Go(func() {
			<-start
			if err := c.Close(); err != nil {
				errs <- err
			}
		})

		close(start)
		wg.Wait()
		close(errs)

		for err := range errs {
			t.Fatalf("round %d: %v", round, err)
		}
	}
}

// TestClientProcessCommitRefusesAMemberCommitWithoutMembershipKey checks that a PublicMessage commit from a
// member is refused when the receiver has no membership_key to verify its membership_tag against, and that the
// refusal leaves the epoch unchanged (RFC 9420 §6.2). ProcessCommit used to skip the check in that case and go
// on to process the commit.
func TestClientProcessCommitRefusesAMemberCommitWithoutMembershipKey(t *testing.T) {
	ctx := t.Context()
	alice, bob, groupID := newCommitPolicyTestPair(t, WithCacheStrategy(CacheAlways))
	commit := newInlineAddCommit(t, bob, groupID, newCommitPolicyTestClient(t, "carol"))
	msg, err := framing.UnmarshalMLSMessage(commit)
	if err != nil {
		t.Fatalf("UnmarshalMLSMessage: %v", err)
	}
	if _, ok := msg.AsPublic(); !ok {
		t.Fatal("precondition: the commit must be a PublicMessage")
	}

	entry, g, err := alice.lockGroup(ctx, groupID)
	if err != nil {
		t.Fatalf("lockGroup: %v", err)
	}
	key := g.EpochSecrets().MembershipKey
	g.EpochSecrets().MembershipKey = nil
	entry.mu.Unlock()

	epochBefore, _ := commitPolicyTestState(t, alice, groupID)
	err = alice.ProcessCommit(ctx, groupID, commit)
	if err == nil || !errors.Is(err, framing.ErrInvalidMembershipTag) {
		t.Fatalf("commit without membership_key: err = %v, want ErrInvalidMembershipTag", err)
	}
	if epochAfter, _ := commitPolicyTestState(t, alice, groupID); epochAfter != epochBefore {
		t.Fatalf("epoch moved from %d to %d after a refused commit", epochBefore, epochAfter)
	}

	// Control: with its key back, the same commit is accepted.
	entry, g, err = alice.lockGroup(ctx, groupID)
	if err != nil {
		t.Fatalf("lockGroup: %v", err)
	}
	g.EpochSecrets().MembershipKey = key
	entry.mu.Unlock()
	if err := alice.ProcessCommit(ctx, groupID, commit); err != nil {
		t.Fatalf("control ProcessCommit: %v", err)
	}
}

// credentialBindingMismatchText is the rejection that ValidateWithSignatureKey returns when the end-entity
// certificate key differs from signature_key (RFC 9420 §5.3).
const credentialBindingMismatchText = "does not match leaf signature_key"

// newCredentialBindingTestKey returns a fresh P-256 key, the signature scheme of MLS128DHKEMP256.
func newCredentialBindingTestKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey: %v", err)
	}
	return key
}

// newCredentialBindingTestKeyPackage returns an encoded KeyPackage with a certificate
// for certKey and signatures made with sigKey. Passing the same key makes them match.
func newCredentialBindingTestKeyPackage(t *testing.T, certKey, sigKey *ecdsa.PrivateKey) []byte {
	t.Helper()
	template := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "member"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, &template, &template, &certKey.PublicKey, certKey)
	if err != nil {
		t.Fatalf("x509.CreateCertificate: %v", err)
	}
	sigECDH, err := sigKey.ECDH()
	if err != nil {
		t.Fatalf("sigKey.ECDH: %v", err)
	}
	cwk := &credentials.CredentialWithKey{
		Credential:        credentials.NewX509Credential([][]byte{der}),
		SignatureKey:      &sigKey.PublicKey,
		PrivateKey:        sigKey,
		SignatureKeyBytes: sigECDH.PublicKey().Bytes(),
	}
	kp, _, err := keypackages.Generate(cwk, keypackages.MLS128DHKEMP256)
	if err != nil {
		t.Fatalf("keypackages.Generate(x509): %v", err)
	}
	return kp.Marshal()
}

// TestClientCredentialSignatureKeyBinding checks that Add operations reject a
// KeyPackage whose X.509 certificate key differs from its signature_key.
func TestClientCredentialSignatureKeyBinding(t *testing.T) {
	ctx := t.Context()
	cs := ciphersuite.MLS128DHKEMP256
	aliceCert, alicePriv := generateTestCertificate(t)
	alice, err := NewClient([]byte(""), cs, WithX509Credential(aliceCert, alicePriv))
	if err != nil {
		t.Fatalf("creating alice x509 client: %v", err)
	}
	t.Cleanup(func() {
		if err := alice.Close(); err != nil {
			t.Errorf("closing alice client: %v", err)
		}
	})
	groupID, err := alice.CreateGroup(ctx)
	if err != nil {
		t.Fatalf("creating group: %v", err)
	}

	t.Run("reject/mismatched_certificate", func(t *testing.T) {
		certKey, sigKey := newCredentialBindingTestKey(t), newCredentialBindingTestKey(t)
		_, _, err := alice.InviteMember(ctx, groupID, newCredentialBindingTestKeyPackage(t, certKey, sigKey))
		if err == nil || !strings.Contains(err.Error(), credentialBindingMismatchText) {
			t.Fatalf("InviteMember(mismatched certificate): err = %v, want %q", err, credentialBindingMismatchText)
		}
	})

	t.Run("control/matching_certificate_accepted", func(t *testing.T) {
		key := newCredentialBindingTestKey(t)
		commit, welcome, err := alice.InviteMember(ctx, groupID, newCredentialBindingTestKeyPackage(t, key, key))
		if err != nil {
			t.Fatalf("InviteMember(matching certificate): %v", err)
		}
		if len(commit) == 0 || len(welcome) == 0 {
			t.Fatal("InviteMember(matching certificate) returned no commit or welcome")
		}
	})

	// ProposeAddMember stores a standalone Add, so it refuses the mismatched KeyPackage as well.
	t.Run("reject/propose_add_mismatched_certificate", func(t *testing.T) {
		certKey, sigKey := newCredentialBindingTestKey(t), newCredentialBindingTestKey(t)
		_, err := alice.ProposeAddMember(ctx, groupID, newCredentialBindingTestKeyPackage(t, certKey, sigKey))
		if err == nil || !strings.Contains(err.Error(), credentialBindingMismatchText) {
			t.Fatalf("ProposeAddMember(mismatched certificate): err = %v, want %q", err, credentialBindingMismatchText)
		}
	})

	t.Run("control/propose_add_matching_certificate_accepted", func(t *testing.T) {
		key := newCredentialBindingTestKey(t)
		msg, err := alice.ProposeAddMember(ctx, groupID, newCredentialBindingTestKeyPackage(t, key, key))
		if err != nil {
			t.Fatalf("ProposeAddMember(matching certificate): %v", err)
		}
		if len(msg) == 0 {
			t.Fatal("ProposeAddMember(matching certificate) returned no message")
		}
	})
}

// TestClientRefusesItsOwnMessages checks that a client refuses the copy of its own PrivateMessage that a
// delivery service sends back, an application message or a commit, with framing.ErrOwnMessage. The other member
// receives the application message. The sender reloads its state from storage before each operation.
func TestClientRefusesItsOwnMessages(t *testing.T) {
	ctx := context.Background()
	store := memorystore.NewStore()
	alice, bob, gid := newTwoMemberClientGroup(t, store, CacheNone)

	msg, err := bob.SendMessage(ctx, gid, []byte("hello"))
	if err != nil {
		t.Fatalf("bob SendMessage: %v", err)
	}
	if got, err := alice.ReceiveMessage(ctx, gid, msg); err != nil || string(got.Plaintext) != "hello" {
		t.Fatalf("alice ReceiveMessage = %v, %v", got, err)
	}
	if _, err := bob.ReceiveMessage(ctx, gid, msg); !errors.Is(err, framing.ErrOwnMessage) {
		t.Fatalf("bob ReceiveMessage(own message): err = %v, want framing.ErrOwnMessage", err)
	}

	g := loadGroupForTest(t, alice, gid)
	staged, err := g.CommitWithFormat(alice.sigKey, alice.sigKey.PublicKey(), nil, framing.WireFormatPrivateMessage)
	if err != nil {
		t.Fatalf("CommitWithFormat: %v", err)
	}
	pm, err := framing.Encrypt(framing.EncryptParams{
		AuthContent:      staged.AuthenticatedContent(),
		SenderLeafIndex:  uint32(g.OwnLeafIndex()),
		CipherSuite:      g.CipherSuite(),
		SenderDataSecret: g.EpochSecrets().SenderDataSecret,
		SecretTree:       g.SecretTree(),
	})
	if err != nil {
		t.Fatalf("framing.Encrypt: %v", err)
	}
	commit := framing.NewMLSMessagePrivate(pm).Marshal()
	if err := alice.ProcessCommit(ctx, gid, commit); !errors.Is(err, framing.ErrOwnMessage) {
		t.Fatalf("alice ProcessCommit(own private commit): err = %v, want framing.ErrOwnMessage", err)
	}
}

func clientWelcomeWithSeparateTree(t *testing.T, joiner *Client) (welcomeBytes []byte, creator *group.Group, oldTree []byte) {
	t.Helper()
	cs := ciphersuite.MLS128DHKEMP256
	cred, _, err := credentials.GenerateCredentialWithKey([]byte("alice"))
	if err != nil {
		t.Fatalf("GenerateCredentialWithKey: %v", err)
	}
	aliceKP, alicePriv, err := keypackages.Generate(cred, cs)
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	groupID, err := group.NewGroupIDRandom()
	if err != nil {
		t.Fatalf("NewGroupIDRandom: %v", err)
	}
	creator, err = group.NewGroup(groupID, cs, aliceKP, alicePriv)
	if err != nil {
		t.Fatalf("NewGroup: %v", err)
	}
	oldTree = creator.MarshalRatchetTreeRFC()

	bobKPBytes, err := joiner.FreshKeyPackageBytes(t.Context())
	if err != nil {
		t.Fatalf("FreshKeyPackageBytes: %v", err)
	}
	bobKP, err := keypackages.UnmarshalKeyPackage(bobKPBytes)
	if err != nil {
		t.Fatalf("UnmarshalKeyPackage: %v", err)
	}
	if _, err := creator.AddMember(bobKP); err != nil {
		t.Fatalf("AddMember: %v", err)
	}
	sig := ciphersuite.NewSignaturePrivateKey(alicePriv.SignatureKey)
	staged, err := creator.Commit(sig, sig.PublicKey(), nil)
	if err != nil {
		t.Fatalf("Commit: %v", err)
	}
	joinerSecret := staged.JoinerSecret()
	if err := creator.MergeCommit(staged); err != nil {
		t.Fatalf("MergeCommit: %v", err)
	}
	welcome, err := creator.CreateWelcomeWithOpts([]*keypackages.KeyPackage{bobKP}, sig,
		group.WithJoinerSecret(joinerSecret),
		group.WithStagedCommit(staged),
		group.WithGroupInfoOptions(group.WithRatchetTree(false)),
	)
	if err != nil {
		t.Fatalf("CreateWelcomeWithOpts: %v", err)
	}
	return welcome.Marshal(), creator, oldTree
}

func TestJoinGroupReportsMissingRatchetTree(t *testing.T) {
	bob := newGroupIDTestClient(t, "bob")
	welcome, _, _ := clientWelcomeWithSeparateTree(t, bob)

	if _, err := bob.JoinGroup(t.Context(), welcome); !errors.Is(err, group.ErrRatchetTreeMissing) {
		t.Fatalf("JoinGroup: got %v, want ErrRatchetTreeMissing", err)
	}
	if _, err := bob.JoinGroupWithPSKs(t.Context(), welcome, nil); !errors.Is(err, group.ErrRatchetTreeMissing) {
		t.Fatalf("JoinGroupWithPSKs: got %v, want ErrRatchetTreeMissing", err)
	}
}

func TestJoinGroupWithRatchetTreeKeepsPendingKeyPackageAfterFailure(t *testing.T) {
	bob := newGroupIDTestClient(t, "bob")
	welcome, creator, oldTree := clientWelcomeWithSeparateTree(t, bob)

	if _, err := bob.JoinGroupWithRatchetTree(t.Context(), welcome, []byte{0xff}, nil); !errors.Is(err, group.ErrRatchetTreeUnmarshal) {
		t.Fatalf("join with malformed tree: got %v, want ErrRatchetTreeUnmarshal", err)
	}
	if _, err := bob.JoinGroupWithRatchetTree(t.Context(), welcome, oldTree, nil); !errors.Is(err, group.ErrTreeHashMismatch) {
		t.Fatalf("join with previous epoch tree: got %v, want ErrTreeHashMismatch", err)
	}
	groupID, err := bob.JoinGroupWithRatchetTree(t.Context(), welcome, creator.MarshalRatchetTreeRFC(), nil)
	if err != nil {
		t.Fatalf("join with matching tree: %v", err)
	}
	if !bytes.Equal(groupID, creator.ID().AsSlice()) {
		t.Fatal("joined group ID differs from the creator's group ID")
	}
	if !bytes.Equal(mustEpochAuthenticator(t, bob, groupID), creator.EpochAuthenticator()) {
		t.Fatal("epoch authenticators differ after join")
	}
}

// TestClientReInitJoinUnsupported checks that the resolver reports unsupported
// reinitialization when the Client does not have the old group's ReInit.
func TestClientReInitJoinUnsupported(t *testing.T) {
	ctx := t.Context()
	c, err := NewClient([]byte("alice-reinit"), ciphersuite.MLS128DHKEMP256)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	gid, err := c.CreateGroup(ctx)
	if err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}
	_, err = c.resumptionContextResolver(ctx)(gid, 0, schedule.ResumptionUsageReinit)
	if !errors.Is(err, ErrReInitJoinUnsupported) {
		t.Fatalf("resolver(reinit): err = %v, want ErrReInitJoinUnsupported", err)
	}
}

// TestClientBranchWelcomeRejectsStaleEpoch checks that JoinGroupWithPSKs reports
// ErrWelcomeInvalidPSK when the old group has advanced past the named epoch.
func TestClientBranchWelcomeRejectsStaleEpoch(t *testing.T) {
	ctx := t.Context()
	cs := ciphersuite.MLS128DHKEMP256
	alice, err := NewClient([]byte("alice-branch"), cs)
	if err != nil {
		t.Fatalf("NewClient(alice): %v", err)
	}
	charlie, err := NewClient([]byte("charlie-branch"), cs)
	if err != nil {
		t.Fatalf("NewClient(charlie): %v", err)
	}
	kp, err := charlie.FreshKeyPackageBytes(ctx)
	if err != nil {
		t.Fatalf("FreshKeyPackageBytes: %v", err)
	}
	oldGID, err := alice.CreateGroup(ctx)
	if err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}
	_, w, err := alice.InviteMember(ctx, oldGID, kp)
	if err != nil {
		t.Fatalf("InviteMember: %v", err)
	}
	if _, err := charlie.JoinGroup(ctx, w); err != nil {
		t.Fatalf("JoinGroup(old): %v", err)
	}
	pskKey, pskSecret, err := charlie.ResumptionPSK(ctx, oldGID)
	if err != nil {
		t.Fatalf("ResumptionPSK: %v", err)
	}
	branchKP, err := charlie.FreshKeyPackageBytes(ctx)
	if err != nil {
		t.Fatalf("FreshKeyPackageBytes(branch): %v", err)
	}
	_, _, branchWelcome, err := alice.Branch(ctx, oldGID, [][]byte{branchKP})
	if err != nil {
		t.Fatalf("Branch: %v", err)
	}
	// The old group moves on before Charlie joins the subgroup.
	commit, err := alice.SelfUpdate(ctx, oldGID)
	if err != nil {
		t.Fatalf("SelfUpdate: %v", err)
	}
	if err := charlie.ProcessCommit(ctx, oldGID, commit); err != nil {
		t.Fatalf("ProcessCommit: %v", err)
	}
	_, err = charlie.JoinGroupWithPSKs(ctx, branchWelcome, map[string][]byte{pskKey: pskSecret})
	if !errors.Is(err, group.ErrWelcomeInvalidPSK) {
		t.Fatalf("JoinGroupWithPSKs(branch PSK of a past epoch): err = %v, want ErrWelcomeInvalidPSK", err)
	}
}

// TestSelfUpdateCommitsWithPathAndNoProposals checks that Client.SelfUpdate does not send an Update proposal
// of its own, because the committer may not include its own Update (RFC 9420 §12.2, §12.4). It commits with no
// proposals and an UpdatePath, which rotates the sender's leaf. The other member processes that commit and reaches
// the same epoch, so the group keeps working afterwards.
func TestSelfUpdateCommitsWithPathAndNoProposals(t *testing.T) {
	ctx := context.Background()
	cs := ciphersuite.MLS128DHKEMP256
	alice, err := NewClient([]byte("alice"), cs)
	if err != nil {
		t.Fatalf("creating alice client: %v", err)
	}
	bob, err := NewClient([]byte("bob"), cs)
	if err != nil {
		t.Fatalf("creating bob client: %v", err)
	}
	bobKP, err := bob.FreshKeyPackageBytes(ctx)
	if err != nil {
		t.Fatalf("creating bob key package: %v", err)
	}
	groupID, err := alice.CreateGroup(ctx)
	if err != nil {
		t.Fatalf("creating group: %v", err)
	}
	_, bobWelcome, err := alice.InviteMember(ctx, groupID, bobKP)
	if err != nil {
		t.Fatalf("inviting bob: %v", err)
	}
	bobGroupID, err := bob.JoinGroup(ctx, bobWelcome)
	if err != nil {
		t.Fatalf("bob joining group: %v", err)
	}

	// The default cache strategy reloads the group from storage on every operation, so each state is
	// read again after the operation that changes it.
	before := loadGroupForTest(t, alice, groupID)
	oldLeafKey := append([]byte(nil), before.MyLeafEncryptionKey()...)
	oldEpoch := before.Epoch().AsUint64()

	commit, err := alice.SelfUpdate(ctx, groupID)
	if err != nil {
		t.Fatalf("alice SelfUpdate: %v", err)
	}

	// The commit covers no proposals and carries an UpdatePath (RFC 9420 §12.4.1).
	mlsMsg, err := framing.UnmarshalMLSMessage(commit)
	if err != nil {
		t.Fatalf("UnmarshalMLSMessage(SelfUpdate commit): %v", err)
	}
	pm, ok := mlsMsg.AsPublic()
	if !ok {
		t.Fatal("SelfUpdate commit is not a PublicMessage")
	}
	body, ok := pm.Content.Body.(framing.CommitBody)
	if !ok {
		t.Fatal("SelfUpdate commit has no commit body")
	}
	parsed, err := group.UnmarshalCommit(body.Data)
	if err != nil {
		t.Fatalf("UnmarshalCommit(SelfUpdate commit): %v", err)
	}
	if len(parsed.Proposals) != 0 {
		t.Fatalf("SelfUpdate commit covers %d proposals, want none", len(parsed.Proposals))
	}
	if parsed.Path == nil {
		t.Fatal("SelfUpdate commit has no UpdatePath")
	}

	// The sender's own leaf is rotated and the epoch advances.
	after := loadGroupForTest(t, alice, groupID)
	if bytes.Equal(oldLeafKey, after.MyLeafEncryptionKey()) {
		t.Fatal("alice's leaf key did not change after SelfUpdate")
	}
	if got := after.Epoch().AsUint64(); got != oldEpoch+1 {
		t.Fatalf("alice epoch after SelfUpdate = %d, want %d", got, oldEpoch+1)
	}

	// The other member processes the commit and reaches the same epoch, and messages cross both ways.
	if err := bob.ProcessCommit(ctx, bobGroupID, commit); err != nil {
		t.Fatalf("bob processing alice's SelfUpdate commit: %v", err)
	}
	bobAfter := loadGroupForTest(t, bob, bobGroupID)
	if got := bobAfter.Epoch().AsUint64(); got != oldEpoch+1 {
		t.Fatalf("bob epoch after processing SelfUpdate commit = %d, want %d", got, oldEpoch+1)
	}
	sent, err := alice.SendMessage(ctx, groupID, []byte("after self update"))
	if err != nil {
		t.Fatalf("alice sending post-update message: %v", err)
	}
	received, err := bob.ReceiveMessage(ctx, bobGroupID, sent)
	if err != nil {
		t.Fatalf("bob receiving post-update message: %v", err)
	}
	if string(received.Plaintext) != "after self update" {
		t.Fatalf("unexpected plaintext after SelfUpdate: %q", received.Plaintext)
	}
}

var cacheStrategies = []struct {
	name     string
	strategy CacheStrategy
}{
	{"CacheAlways", CacheAlways},
	{"CacheNone", CacheNone},
}

func newGroupIDTestClient(t *testing.T, id string, opts ...ClientOption) *Client {
	t.Helper()
	c, err := NewClient([]byte(id), ciphersuite.MLS128DHKEMP256, opts...)
	if err != nil {
		t.Fatalf("NewClient(%s): %v", id, err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func mustEpoch(t *testing.T, c *Client, groupID []byte) uint64 {
	t.Helper()
	epoch, err := c.Epoch(context.Background(), groupID)
	if err != nil {
		t.Fatalf("Epoch: %v", err)
	}
	return epoch
}

func mustEpochAuthenticator(t *testing.T, c *Client, groupID []byte) []byte {
	t.Helper()
	auth, err := c.EpochAuthenticator(context.Background(), groupID)
	if err != nil {
		t.Fatalf("EpochAuthenticator: %v", err)
	}
	return auth
}

// TestStaleWelcomeForJoinedGroupIsRefused checks that a Welcome for a group the Client already participates in
// is refused with ErrGroupExists and leaves the group where it was (RFC 9420 §12.4.3). The Welcome is an old one
// for a KeyPackage that is still pending, so it decrypts: before, it replaced the group and moved it back from
// epoch 3 to epoch 1.
func TestStaleWelcomeForJoinedGroupIsRefused(t *testing.T) {
	for _, cs := range cacheStrategies {
		t.Run(cs.name, func(t *testing.T) {
			ctx := context.Background()
			alice := newGroupIDTestClient(t, "alice")
			bob := newGroupIDTestClient(t, "bob", WithCacheStrategy(cs.strategy))

			kpOld, err := bob.FreshKeyPackageBytes(ctx)
			if err != nil {
				t.Fatalf("FreshKeyPackageBytes(old): %v", err)
			}
			kpNew, err := bob.FreshKeyPackageBytes(ctx)
			if err != nil {
				t.Fatalf("FreshKeyPackageBytes(new): %v", err)
			}
			groupID, err := alice.CreateGroup(ctx)
			if err != nil {
				t.Fatalf("CreateGroup: %v", err)
			}
			_, welcomeOld, err := alice.InviteMember(ctx, groupID, kpOld)
			if err != nil {
				t.Fatalf("InviteMember(old): %v", err)
			}
			// Remove bob before inviting him again, so the second invitation is not a duplicate member.
			if _, err := alice.RemoveMember(ctx, groupID, []byte("bob")); err != nil {
				t.Fatalf("RemoveMember: %v", err)
			}
			_, welcomeNew, err := alice.InviteMember(ctx, groupID, kpNew)
			if err != nil {
				t.Fatalf("InviteMember(new): %v", err)
			}
			if _, err := bob.JoinGroup(ctx, welcomeNew); err != nil {
				t.Fatalf("JoinGroup(new): %v", err)
			}
			if got := mustEpoch(t, bob, groupID); got != 3 {
				t.Fatalf("bob epoch before the old Welcome = %d, want 3", got)
			}
			authBefore := mustEpochAuthenticator(t, bob, groupID)

			if _, err := bob.JoinGroup(ctx, welcomeOld); !errors.Is(err, ErrGroupExists) {
				t.Fatalf("JoinGroup(old Welcome of a joined group) = %v, want ErrGroupExists", err)
			}
			if got := mustEpoch(t, bob, groupID); got != 3 {
				t.Fatalf("bob epoch after the old Welcome = %d, want 3", got)
			}
			if !bytes.Equal(mustEpochAuthenticator(t, bob, groupID), authBefore) {
				t.Fatal("bob's group state changed after the refused Welcome")
			}
		})
	}
}

// TestWelcomeForAnotherGroupKeepsExistingGroup checks the control of the uniqueness rule: a Welcome for a
// group with a different ID is accepted, and the group the Client already has keeps its epoch.
func TestWelcomeForAnotherGroupKeepsExistingGroup(t *testing.T) {
	ctx := context.Background()
	alice := newGroupIDTestClient(t, "alice")
	bob := newGroupIDTestClient(t, "bob")

	kp1, err := bob.FreshKeyPackageBytes(ctx)
	if err != nil {
		t.Fatalf("FreshKeyPackageBytes(1): %v", err)
	}
	kp2, err := bob.FreshKeyPackageBytes(ctx)
	if err != nil {
		t.Fatalf("FreshKeyPackageBytes(2): %v", err)
	}
	g1, err := alice.CreateGroup(ctx)
	if err != nil {
		t.Fatalf("CreateGroup(1): %v", err)
	}
	_, w1, err := alice.InviteMember(ctx, g1, kp1)
	if err != nil {
		t.Fatalf("InviteMember(1): %v", err)
	}
	if _, err := bob.JoinGroup(ctx, w1); err != nil {
		t.Fatalf("JoinGroup(1): %v", err)
	}
	if _, err := bob.SelfUpdate(ctx, g1); err != nil {
		t.Fatalf("SelfUpdate: %v", err)
	}

	g2, err := alice.CreateGroup(ctx)
	if err != nil {
		t.Fatalf("CreateGroup(2): %v", err)
	}
	_, w2, err := alice.InviteMember(ctx, g2, kp2)
	if err != nil {
		t.Fatalf("InviteMember(2): %v", err)
	}
	joined, err := bob.JoinGroup(ctx, w2)
	if err != nil {
		t.Fatalf("JoinGroup(2): %v", err)
	}
	if !bytes.Equal(joined, g2) {
		t.Fatalf("JoinGroup(2) = %x, want %x", joined, g2)
	}
	if got := mustEpoch(t, bob, g1); got != 2 {
		t.Fatalf("epoch of the first group = %d, want 2", got)
	}
}

// TestCreateGroupWithExtensionsRefusesGroupIDInUse checks that CreateGroupWithExtensions refuses an ID of a
// group the Client already has with ErrGroupExists and leaves that group intact, while a fresh ID is accepted.
func TestCreateGroupWithExtensionsRefusesGroupIDInUse(t *testing.T) {
	for _, cs := range cacheStrategies {
		t.Run(cs.name, func(t *testing.T) {
			ctx := context.Background()
			bob := newGroupIDTestClient(t, "bob", WithCacheStrategy(cs.strategy))

			groupID, err := bob.CreateGroup(ctx)
			if err != nil {
				t.Fatalf("CreateGroup: %v", err)
			}
			if _, err := bob.SelfUpdate(ctx, groupID); err != nil {
				t.Fatalf("SelfUpdate: %v", err)
			}
			kp, err := bob.FreshKeyPackageBytes(ctx)
			if err != nil {
				t.Fatalf("FreshKeyPackageBytes: %v", err)
			}
			if _, err := bob.CreateGroupWithExtensions(ctx, groupID, kp, nil); !errors.Is(err, ErrGroupExists) {
				t.Fatalf("CreateGroupWithExtensions(ID in use) = %v, want ErrGroupExists", err)
			}
			if got := mustEpoch(t, bob, groupID); got != 1 {
				t.Fatalf("epoch after the refused create = %d, want 1", got)
			}

			fresh := []byte("fresh-group-id")
			got, err := bob.CreateGroupWithExtensions(ctx, fresh, kp, nil)
			if err != nil {
				t.Fatalf("CreateGroupWithExtensions(fresh ID): %v", err)
			}
			if !bytes.Equal(got, fresh) {
				t.Fatalf("CreateGroupWithExtensions(fresh ID) = %x, want %x", got, fresh)
			}
		})
	}
}

// TestExternalJoinOfOwnGroupIsRefused checks that ExternalJoin, which is not a resync, refuses a GroupInfo of a
// group the Client already participates in (RFC 9420 §12.4.3), and that the group does not change.
func TestExternalJoinOfOwnGroupIsRefused(t *testing.T) {
	ctx := context.Background()
	alice := newGroupIDTestClient(t, "alice")
	bob := newGroupIDTestClient(t, "bob")

	groupID, err := alice.CreateGroup(ctx)
	if err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}
	kp, err := bob.FreshKeyPackageBytes(ctx)
	if err != nil {
		t.Fatalf("FreshKeyPackageBytes: %v", err)
	}
	_, welcome, err := alice.InviteMember(ctx, groupID, kp)
	if err != nil {
		t.Fatalf("InviteMember: %v", err)
	}
	if _, err := bob.JoinGroup(ctx, welcome); err != nil {
		t.Fatalf("JoinGroup: %v", err)
	}
	info, err := bob.GroupInfo(ctx, groupID)
	if err != nil {
		t.Fatalf("GroupInfo: %v", err)
	}
	before := mustEpochAuthenticator(t, alice, groupID)

	if _, _, err := alice.ExternalJoin(ctx, info); !errors.Is(err, ErrGroupExists) {
		t.Fatalf("ExternalJoin(own group) = %v, want ErrGroupExists", err)
	}
	if !bytes.Equal(mustEpochAuthenticator(t, alice, groupID), before) {
		t.Fatal("alice's group changed after the refused ExternalJoin")
	}
}

// TestExternalJoinOfCollidingGroupIDIsRefused checks that a GroupInfo of another group that reuses the ID of one
// of the Client's groups is refused with ErrGroupExists.
func TestExternalJoinOfCollidingGroupIDIsRefused(t *testing.T) {
	ctx := context.Background()
	alice := newGroupIDTestClient(t, "alice")
	mallory := newGroupIDTestClient(t, "mallory")

	groupID, err := alice.CreateGroup(ctx)
	if err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}
	kp, err := mallory.FreshKeyPackageBytes(ctx)
	if err != nil {
		t.Fatalf("FreshKeyPackageBytes: %v", err)
	}
	if _, err := mallory.CreateGroupWithExtensions(ctx, groupID, kp, nil); err != nil {
		t.Fatalf("mallory CreateGroupWithExtensions: %v", err)
	}
	info, err := mallory.GroupInfo(ctx, groupID)
	if err != nil {
		t.Fatalf("GroupInfo: %v", err)
	}
	if _, _, err := alice.ExternalJoin(ctx, info); !errors.Is(err, ErrGroupExists) {
		t.Fatalf("ExternalJoin(colliding group ID) = %v, want ErrGroupExists", err)
	}
}

// failLeafKeyDeleteStore fails DeleteLeafEncryptionKeys while failDelete is set.
type failLeafKeyDeleteStore struct {
	*memorystore.Store
	failDelete atomic.Bool
}

func (s *failLeafKeyDeleteStore) DeleteLeafEncryptionKeys(ctx context.Context, id *group.ID) error {
	if s.failDelete.Load() {
		return errors.New("injected: leaf key delete failed")
	}
	return s.Store.DeleteLeafEncryptionKeys(ctx, id)
}

// TestForgottenGroupDoesNotBlockRejoin checks that a group the Client left, whose cleanup did not finish, does
// not count as a group the Client participates in: a later Welcome to the same group is accepted, and the
// rejoined member agrees with the group.
func TestForgottenGroupDoesNotBlockRejoin(t *testing.T) {
	ctx := context.Background()
	ms := memorystore.NewStore()
	ks := &failLeafKeyDeleteStore{Store: ms}
	alice := newGroupIDTestClient(t, "alice")
	bob := newGroupIDTestClient(t, "bob", WithStorage(ms, ks))

	groupID, err := alice.CreateGroup(ctx)
	if err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}
	kp, err := bob.FreshKeyPackageBytes(ctx)
	if err != nil {
		t.Fatalf("FreshKeyPackageBytes: %v", err)
	}
	_, welcome, err := alice.InviteMember(ctx, groupID, kp)
	if err != nil {
		t.Fatalf("InviteMember: %v", err)
	}
	if _, err := bob.JoinGroup(ctx, welcome); err != nil {
		t.Fatalf("JoinGroup: %v", err)
	}

	ks.failDelete.Store(true)
	_, leaveErr := bob.LeaveGroup(ctx, groupID)
	ks.failDelete.Store(false)
	if leaveErr == nil {
		t.Fatal("LeaveGroup succeeded although the leaf key deletion was made to fail")
	}
	if _, err := bob.Epoch(ctx, groupID); !errors.Is(err, ErrGroupNotFound) {
		t.Fatalf("Epoch after leaving = %v, want ErrGroupNotFound", err)
	}

	if _, err := alice.RemoveMember(ctx, groupID, []byte("bob")); err != nil {
		t.Fatalf("RemoveMember: %v", err)
	}
	kp2, err := bob.FreshKeyPackageBytes(ctx)
	if err != nil {
		t.Fatalf("FreshKeyPackageBytes(2): %v", err)
	}
	_, welcome2, err := alice.InviteMember(ctx, groupID, kp2)
	if err != nil {
		t.Fatalf("InviteMember(2): %v", err)
	}
	if _, err := bob.JoinGroup(ctx, welcome2); err != nil {
		t.Fatalf("JoinGroup after leaving: %v", err)
	}
	if !bytes.Equal(mustEpochAuthenticator(t, bob, groupID), mustEpochAuthenticator(t, alice, groupID)) {
		t.Fatal("bob's epoch authenticator after rejoining differs from alice's")
	}
}

// barrierLoadStore holds LoadGroupState for the armed group ID until two calls have arrived, so two operations
// that check the same ID both get past the store check before either registers the group.
type barrierLoadStore struct {
	*memorystore.Store
	armed   []byte
	arrived chan struct{}
	release chan struct{}
}

func (s *barrierLoadStore) LoadGroupState(ctx context.Context, groupID *group.ID) ([]byte, error) {
	if bytes.Equal(groupID.AsSlice(), s.armed) {
		s.arrived <- struct{}{}
		select {
		case <-s.release:
		case <-time.After(5 * time.Second):
		}
	}
	return s.Store.LoadGroupState(ctx, groupID)
}

// TestConcurrentCreatesOfSameGroupIDOneWins checks that when two CreateGroupWithExtensions calls for the same
// free group ID both pass the store check, exactly one of them registers the group and the other gets
// ErrGroupExists, instead of both succeeding and the second replacing the first.
func TestConcurrentCreatesOfSameGroupIDOneWins(t *testing.T) {
	for _, cs := range cacheStrategies {
		t.Run(cs.name, func(t *testing.T) {
			ctx := context.Background()
			groupID := []byte("contested-group-id")
			ms := memorystore.NewStore()
			store := &barrierLoadStore{Store: ms, armed: groupID, arrived: make(chan struct{}, 2), release: make(chan struct{})}
			bob := newGroupIDTestClient(t, "bob", WithStorage(store, ms), WithCacheStrategy(cs.strategy))
			kps := make([][]byte, 2)
			for i := range kps {
				kp, err := bob.FreshKeyPackageBytes(ctx)
				if err != nil {
					t.Fatalf("FreshKeyPackageBytes: %v", err)
				}
				kps[i] = kp
			}

			errs := make([]error, 2)
			var wg sync.WaitGroup
			for i := range kps {
				wg.Add(1)
				go func(i int) {
					defer wg.Done()
					_, errs[i] = bob.CreateGroupWithExtensions(ctx, groupID, kps[i], nil)
				}(i)
			}
			for range kps {
				select {
				case <-store.arrived:
				case <-time.After(5 * time.Second):
					t.Fatal("the two creates did not both reach the store check")
				}
			}
			close(store.release)
			wg.Wait()

			if (errs[0] == nil) == (errs[1] == nil) {
				t.Fatalf("create 1 = %v, create 2 = %v, want exactly one success", errs[0], errs[1])
			}
			for _, err := range errs {
				if err != nil && !errors.Is(err, ErrGroupExists) {
					t.Fatalf("losing create returned %v, want ErrGroupExists", err)
				}
			}
		})
	}
}

// Tests for the fixes introduced:
//
//   1. WithX509Credential error propagation
//   2. EventHandler panic recovery
//   3. PendingCommitHandle / Close() race (requires -race flag)
//   4. LeaveGroup documentation (behaviour unchanged, guarded by existing test)

// ---------------------------------------------------------------------------
// Fix 1 - WithX509Credential must surface errors from NewClient
// ---------------------------------------------------------------------------

// TestWithX509Credential_InvalidDER verifies that passing a syntactically
// invalid DER blob to WithX509Credential causes NewClient to return a
// descriptive error rather than silently falling back to the Basic credential
// path and returning a confusing ErrEmptyIdentity.
func TestWithX509Credential_InvalidDER(t *testing.T) {
	t.Parallel()

	privKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generating ECDSA key: %v", err)
	}

	_, err = NewClient(
		[]byte(""), // empty identity - previously masked the real error
		ciphersuite.MLS128DHKEMP256,
		WithX509Credential([]byte("this is not a valid DER certificate"), privKey),
	)
	if err == nil {
		t.Fatal("NewClient should have returned an error for an invalid DER certificate")
	}

	// The error must come from the X.509 path, not be the generic ErrEmptyIdentity.
	if errors.Is(err, ErrEmptyIdentity) {
		t.Fatalf("got ErrEmptyIdentity - the certificate error was swallowed and "+
			"NewClient fell through to the Basic credential path: %v", err)
	}

	// The error message should reference the option so callers know where to look.
	if !strings.Contains(err.Error(), "WithX509Credential") {
		t.Errorf("error %q does not mention WithX509Credential; context unclear for callers", err)
	}
}

// TestWithX509Credential_NilPrivateKey verifies that a nil private key is
// rejected gracefully. The option function guards against nil and returns early,
// so NewClient falls through - but with an empty identity that should still
// produce a clear error rather than a panic.
func TestWithX509Credential_NilPrivateKey(t *testing.T) {
	t.Parallel()

	certDER, _ := generateTestCertificate(t)

	// nil key: the option skips setting credentialWithKey, NewClient uses Basic.
	// With a non-empty identity this must succeed (Basic credential path).
	_, err := NewClient(
		[]byte("fallback-identity"),
		ciphersuite.MLS128DHKEMP256,
		WithX509Credential(certDER, nil),
	)
	if err != nil {
		// The option silently no-ops on nil key; Basic path should succeed.
		t.Fatalf("unexpected error with nil key (option should no-op): %v", err)
	}
}

// TestWithX509Credential_EmptyCert verifies that an empty cert DER byte slice
// causes the option to no-op, and NewClient continues with the Basic credential
// path using the supplied identity.
func TestWithX509Credential_EmptyCert(t *testing.T) {
	t.Parallel()

	privKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generating ECDSA key: %v", err)
	}

	// Empty cert - option no-ops, Basic path used instead.
	_, err = NewClient(
		[]byte("alice"),
		ciphersuite.MLS128DHKEMP256,
		WithX509Credential([]byte{}, privKey),
	)
	if err != nil {
		t.Fatalf("unexpected error with empty cert DER (option should no-op): %v", err)
	}
}

// ---------------------------------------------------------------------------
// Fix 2 - EventHandler panics must not crash the calling goroutine
// ---------------------------------------------------------------------------

// TestEventHandler_PanicRecovery verifies that an EventHandler that panics on
// every invocation does not crash the process or leave the Client in a broken
// state. After the panicking invite, the client must still be able to send and
// receive messages.
func TestEventHandler_PanicRecovery(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	cs := ciphersuite.MLS128DHKEMP256

	// Register a handler that always panics.
	alice, err := NewClient([]byte("alice"), cs, WithEventHandler(func(GroupEvent) {
		panic("deliberate panic in event handler")
	}))
	if err != nil {
		t.Fatalf("NewClient(alice): %v", err)
	}
	bob, err := NewClient([]byte("bob"), cs)
	if err != nil {
		t.Fatalf("NewClient(bob): %v", err)
	}

	bobKP, err := bob.FreshKeyPackageBytes(ctx)
	if err != nil {
		t.Fatalf("FreshKeyPackageBytes: %v", err)
	}

	groupID, err := alice.CreateGroup(ctx)
	if err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}

	// InviteMember triggers EventMemberJoined + EventEpochAdvanced - both fire
	// the panicking handler. The test must not crash or deadlock.
	_, welcome, err := alice.InviteMember(ctx, groupID, bobKP)
	if err != nil {
		t.Fatalf("InviteMember: %v", err)
	}

	// Give goroutines time to execute the handler (and panic-recover).
	time.Sleep(50 * time.Millisecond)

	bobGroupID, err := bob.JoinGroup(ctx, welcome)
	if err != nil {
		t.Fatalf("JoinGroup: %v", err)
	}

	// Alice's Client must still be operational after the handler panicked.
	ct, err := alice.SendMessage(ctx, groupID, []byte("still works"))
	if err != nil {
		t.Fatalf("SendMessage after panicking handler: %v", err)
	}
	msg, err := bob.ReceiveMessage(ctx, bobGroupID, ct)
	if err != nil {
		t.Fatalf("ReceiveMessage after panicking handler: %v", err)
	}
	if string(msg.Plaintext) != "still works" {
		t.Fatalf("plaintext = %q, want \"still works\"", msg.Plaintext)
	}
}

// TestEventHandler_PanicIsIsolated verifies that panics from one event emission
// do not prevent subsequent events from firing. Two separate invocations should
// each independently reach the (panicking) handler.
func TestEventHandler_PanicIsIsolated(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	cs := ciphersuite.MLS128DHKEMP256

	var mu sync.Mutex
	callCount := 0

	alice, err := NewClient([]byte("alice"), cs, WithEventHandler(func(GroupEvent) {
		mu.Lock()
		callCount++
		mu.Unlock()
		panic("deliberate panic")
	}))
	if err != nil {
		t.Fatalf("NewClient(alice): %v", err)
	}
	bob, err := NewClient([]byte("bob"), cs)
	if err != nil {
		t.Fatalf("NewClient(bob): %v", err)
	}
	carol, err := NewClient([]byte("carol"), cs)
	if err != nil {
		t.Fatalf("NewClient(carol): %v", err)
	}

	groupID, err := alice.CreateGroup(ctx)
	if err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}

	// First invite (fires EventMemberJoined + EventEpochAdvanced).
	bobKP, _ := bob.FreshKeyPackageBytes(ctx)
	_, bobWelcome, err := alice.InviteMember(ctx, groupID, bobKP)
	if err != nil {
		t.Fatalf("InviteMember(bob): %v", err)
	}
	_, err = bob.JoinGroup(ctx, bobWelcome)
	if err != nil {
		t.Fatalf("JoinGroup(bob): %v", err)
	}

	// Second invite (fires the same events again).
	carolKP, _ := carol.FreshKeyPackageBytes(ctx)
	_, _, err = alice.InviteMember(ctx, groupID, carolKP)
	if err != nil {
		t.Fatalf("InviteMember(carol): %v", err)
	}

	// Allow goroutines to complete.
	time.Sleep(100 * time.Millisecond)

	mu.Lock()
	got := callCount
	mu.Unlock()

	// Two invites × two events each = four calls (EventMemberJoined + EventEpochAdvanced
	// for each). The count should be ≥ 2; if panics were silently stopping further
	// dispatch the count would be 1.
	if got < 2 {
		t.Errorf("handler called %d times; panics appear to have stopped further dispatch (want ≥ 2)", got)
	}
}

// ---------------------------------------------------------------------------
// Fix 3 - PendingCommitHandle / Close() race
// ---------------------------------------------------------------------------

// TestStagedCommit_CloseWhileHandlePending verifies that calling Close()
// concurrently with ConfirmPendingCommit does not produce a data race.
//
// Must be run with -race: go test -race -run TestStagedCommit_CloseWhileHandlePending
func TestStagedCommit_CloseWhileHandlePending(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	cs := ciphersuite.MLS128DHKEMP256

	alice, err := NewClient([]byte("alice"), cs)
	if err != nil {
		t.Fatalf("NewClient(alice): %v", err)
	}
	bob, err := NewClient([]byte("bob"), cs)
	if err != nil {
		t.Fatalf("NewClient(bob): %v", err)
	}

	groupID, err := alice.CreateGroup(ctx)
	if err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}

	bobKP, err := bob.FreshKeyPackageBytes(ctx)
	if err != nil {
		t.Fatalf("FreshKeyPackageBytes: %v", err)
	}
	_, err = alice.ProposeAddMember(ctx, groupID, bobKP)
	if err != nil {
		t.Fatalf("ProposeAddMember: %v", err)
	}

	handle, err := alice.CommitPendingProposalsStaged(ctx, groupID)
	if err != nil {
		t.Fatalf("CommitPendingProposalsStaged: %v", err)
	}

	// Race: Close() and ConfirmPendingCommit() concurrently.
	// Without the fix, Close() would close the store while persistGroup inside
	// ConfirmPendingCommit was still running, triggering a data race.
	var wg sync.WaitGroup
	wg.Add(2)

	go func() {
		defer wg.Done()
		// Small sleep so both goroutines have time to reach their critical path.
		time.Sleep(time.Millisecond)
		if err := alice.Close(); err != nil {
			t.Logf("Close: %v (may be expected if Confirm ran first)", err)
		}
	}()

	go func() {
		defer wg.Done()
		if _, err := alice.ConfirmPendingCommit(ctx, handle); err != nil {
			t.Logf("ConfirmPendingCommit: %v (may be expected if Close ran first)", err)
		}
	}()

	wg.Wait()
	// No assertions beyond "did not crash or race". The -race detector is the
	// enforcer here.
}

// TestStagedCommit_CloseWaitsForDiscard verifies the symmetric case: Close()
// must wait for DiscardPendingCommit to finish before tearing down the store.
func TestStagedCommit_CloseWaitsForDiscard(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	cs := ciphersuite.MLS128DHKEMP256

	alice, err := NewClient([]byte("alice"), cs)
	if err != nil {
		t.Fatalf("NewClient(alice): %v", err)
	}
	bob, err := NewClient([]byte("bob"), cs)
	if err != nil {
		t.Fatalf("NewClient(bob): %v", err)
	}

	groupID, err := alice.CreateGroup(ctx)
	if err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}

	bobKP, err := bob.FreshKeyPackageBytes(ctx)
	if err != nil {
		t.Fatalf("FreshKeyPackageBytes: %v", err)
	}
	_, err = alice.ProposeAddMember(ctx, groupID, bobKP)
	if err != nil {
		t.Fatalf("ProposeAddMember: %v", err)
	}

	handle, err := alice.CommitPendingProposalsStaged(ctx, groupID)
	if err != nil {
		t.Fatalf("CommitPendingProposalsStaged: %v", err)
	}

	var wg sync.WaitGroup
	wg.Add(2)

	go func() {
		defer wg.Done()
		time.Sleep(time.Millisecond)
		if err := alice.Close(); err != nil {
			t.Logf("Close: %v", err)
		}
	}()

	go func() {
		defer wg.Done()
		if err := alice.DiscardPendingCommit(ctx, handle); err != nil {
			t.Logf("DiscardPendingCommit: %v", err)
		}
	}()

	wg.Wait()
}

// TestStagedCommit_PendingHandlesCounterBalance verifies the WaitGroup
// accounting: every CommitPendingProposalsStaged call must be balanced by
// exactly one Confirm or Discard before Close() returns. If the counter were
// wrong (e.g. Add without Done), Close() would block forever and the test
// would time out.
func TestStagedCommit_PendingHandlesCounterBalance(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	cs := ciphersuite.MLS128DHKEMP256

	alice, err := NewClient([]byte("alice"), cs)
	if err != nil {
		t.Fatalf("NewClient(alice): %v", err)
	}
	bob, err := NewClient([]byte("bob"), cs)
	if err != nil {
		t.Fatalf("NewClient(bob): %v", err)
	}

	groupID, err := alice.CreateGroup(ctx)
	if err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}

	bobKP, err := bob.FreshKeyPackageBytes(ctx)
	if err != nil {
		t.Fatalf("FreshKeyPackageBytes: %v", err)
	}
	_, err = alice.ProposeAddMember(ctx, groupID, bobKP)
	if err != nil {
		t.Fatalf("ProposeAddMember: %v", err)
	}

	handle, err := alice.CommitPendingProposalsStaged(ctx, groupID)
	if err != nil {
		t.Fatalf("CommitPendingProposalsStaged: %v", err)
	}

	// Discard the handle - this must call pendingHandles.Done().
	if err := alice.DiscardPendingCommit(ctx, handle); err != nil {
		t.Fatalf("DiscardPendingCommit: %v", err)
	}

	// Close must return promptly (no pending handles outstanding).
	// If the WaitGroup counter was not decremented, this blocks forever.
	done := make(chan struct{})
	go func() {
		_ = alice.Close()
		close(done)
	}()

	select {
	case <-done:
		// pass
	case <-time.After(2 * time.Second):
		t.Fatal("Close() blocked - pendingHandles WaitGroup counter was not decremented by DiscardPendingCommit")
	}
}

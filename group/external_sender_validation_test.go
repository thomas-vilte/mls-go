package group

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"testing"

	"github.com/thomas-vilte/mls-go/ciphersuite"
	"github.com/thomas-vilte/mls-go/credentials"
	mlsext "github.com/thomas-vilte/mls-go/extensions"
	"github.com/thomas-vilte/mls-go/framing"
	"github.com/thomas-vilte/mls-go/internal/tls"
	"github.com/thomas-vilte/mls-go/keypackages"
	"github.com/thomas-vilte/mls-go/treesync"
)

// External senders used to enter a group with only their framing checked: any non-empty signature_key and
// any credential. The keys are now checked against the group's cipher suite and an X.509 certificate must
// carry the sender's key, wherever an external_senders extension is admitted (issue #221). The credentials
// also go through the CredentialValidator, as RFC 9420 §5.3.1 requires when the extension is added or
// updated and when a joiner receives the GroupInfo.

// externalSendersExt returns an external_senders extension with one sender.
func externalSendersExt(key []byte, cred *credentials.Credential) []Extension {
	entry := tls.NewWriter()
	entry.WriteVLBytes(key)
	entry.WriteRaw(cred.Marshal())
	w := tls.NewWriter()
	w.WriteVLBytes(entry.Bytes())
	return []Extension{{Type: mlsext.ExtensionTypeExternalSenders, Data: w.Bytes()}}
}

// externalSenderKeyCase is an external_senders extension for a P-256 group (cipher suite 2) and whether
// the group must refuse it.
type externalSenderKeyCase struct {
	name string
	exts []Extension
	bad  bool
}

// externalSenderKeyCases returns valid and invalid external senders for a group of cipher suite 2.
func externalSenderKeyCases(t *testing.T) []externalSenderKeyCase {
	t.Helper()
	basic := credentials.NewBasicCredentialFromString("ext")

	p256 := newTestUser(t, "external sender").sigPub.AsSlice()
	offCurve := bytes.Clone(p256)
	offCurve[len(offCurve)-1] ^= 0x01
	ed25519Key := make([]byte, ciphersuite.Ed25519KeySize)
	if _, err := rand.Read(ed25519Key); err != nil {
		t.Fatal(err)
	}
	p521, err := ciphersuite.GenerateSignaturePrivateKeyForCS(ciphersuite.MLS256DHKEMP521AES256GCM)
	if err != nil {
		t.Fatalf("GenerateSignaturePrivateKeyForCS(P-521): %v", err)
	}

	certKey, otherKey := newCredentialBindingTestKey(t), newCredentialBindingTestKey(t)
	certECDH, err := certKey.PublicKey.ECDH()
	if err != nil {
		t.Fatal(err)
	}
	x509Cred := credentials.NewX509Credential([][]byte{newCredentialBindingTestCertificate(t, certKey)})
	otherCred := credentials.NewX509Credential([][]byte{newCredentialBindingTestCertificate(t, otherKey)})

	return []externalSenderKeyCase{
		{"P-256 key", externalSendersExt(p256, basic), false},
		{"empty sender list", []Extension{{Type: mlsext.ExtensionTypeExternalSenders, Data: []byte{0x00}}}, false},
		{"X.509 certificate for the sender key", externalSendersExt(certECDH.Bytes(), x509Cred), false},
		{"P-256 point off the curve", externalSendersExt(offCurve, basic), true},
		{"truncated P-256 key", externalSendersExt(p256[:len(p256)-1], basic), true},
		{"Ed25519 key in a P-256 group", externalSendersExt(ed25519Key, basic), true},
		{"P-521 key in a P-256 group", externalSendersExt(p521.PublicKey().AsSlice(), basic), true},
		{"X.509 certificate for another key", externalSendersExt(certECDH.Bytes(), otherCred), true},
		// RFC 9420 §13.4. A check of the first list only would miss the senders of the second.
		{"two external_senders extensions", append([]Extension{{Type: mlsext.ExtensionTypeExternalSenders, Data: []byte{0x00}}},
			externalSendersExt(p256, basic)...), true},
	}
}

// checkRefused reports an unexpected result for a path that must refuse bad payloads with wantErr.
func checkRefused(t *testing.T, path string, bad bool, err, wantErr error) {
	t.Helper()
	if bad && !errors.Is(err, wantErr) {
		t.Errorf("%s: err = %v, want %v", path, err, wantErr)
	}
	if !bad && err != nil {
		t.Errorf("%s: %v", path, err)
	}
}

// TestExternalSenderKeysMatchCipherSuite checks that every path that admits an external_senders extension
// refuses a signature_key that is not a key of the group's signature scheme, an X.509 credential whose
// certificate carries another key, and a second external_senders extension: group creation, a
// GroupContextExtensions proposal (stored, filtered by the committer and by a receiver), a Welcome, an
// external commit, a ReInit proposal (stored and filtered) and the group created from a ReInit.
func TestExternalSenderKeysMatchCipherSuite(t *testing.T) {
	for _, tc := range externalSenderKeyCases(t) {
		t.Run(tc.name, func(t *testing.T) {
			alice, bob := newTestUser(t, "alice"), newTestUser(t, "bob")
			gid, err := NewGroupIDRandom()
			if err != nil {
				t.Fatal(err)
			}

			_, err = NewGroup(gid, ciphersuite.MLS128DHKEMP256, alice.kp, alice.priv, WithExtensions(tc.exts))
			if tc.bad && err == nil {
				t.Error("NewGroup accepted the external sender")
			}
			if !tc.bad && err != nil {
				t.Errorf("NewGroup: %v", err)
			}

			groups := newGroupWithMembers(t, alice, bob)
			aliceGroup, bobGroup := groups[0], groups[1]
			gce := NewGroupContextExtensionsProposal(tc.exts)

			err = aliceGroup.ProcessPublicMessage(memberProposalMessage(t, bobGroup, bob.sigPriv, gce))
			checkRefused(t, "received GroupContextExtensions", tc.bad, err, ErrInvalidProposal)

			_, err = newGroupProposalFilter(bobGroup).FilterAndValidateProposals(
				[]FilteredProposal{{Proposal: gce, Sender: 0}}, nil)
			checkRefused(t, "GroupContextExtensions receiver", tc.bad, err, ErrInvalidProposal)

			bobGroup.proposals.AddProposal(gce, bobGroup.ownLeafIndex)
			_, err = bobGroup.FilterProposalsForCommit(nil)
			checkRefused(t, "GroupContextExtensions committer", tc.bad, err, ErrInvalidProposal)

			reInit := makeReInitProposal([]byte("reinit-group-id"))
			reInit.Extensions = tc.exts
			err = aliceGroup.ProcessPublicMessage(memberProposalMessage(t, bobGroup, bob.sigPriv,
				&Proposal{Type: ProposalTypeReInit, ReInit: reInit}))
			checkRefused(t, "received ReInit", tc.bad, err, ErrInvalidProposal)

			_, err = newGroupProposalFilter(bobGroup).FilterAndValidateProposals(
				[]FilteredProposal{{Proposal: &Proposal{Type: ProposalTypeReInit, ReInit: reInit}, Sender: 0}}, nil)
			checkRefused(t, "ReInit proposal", tc.bad, err, ErrInvalidProposal)

			resumptionSecret := ciphersuite.NewSecret(bytes.Repeat([]byte{0xAB}, 32))
			carol := newTestUser(t, "carol")
			_, err = NewGroupFromReInit(reInit, resumptionSecret, []byte("old-group-id"), 0, carol.kp, carol.priv)
			if tc.bad && err == nil {
				t.Error("NewGroupFromReInit accepted the external sender")
			}
			if !tc.bad && err != nil {
				t.Errorf("NewGroupFromReInit: %v", err)
			}

			// A committer that skipped the checks: the extension is set on the GroupContext directly.
			welcome := welcomeWithGroupContextExtensions(t, tc.exts, carol)
			_, err = JoinFromWelcome(welcome, carol.kp, carol.priv, nil)
			checkRefused(t, "Welcome", tc.bad, err, ErrGroupInfoUnmarshal)

			// The payload is checked before the GroupInfo signature, so a changed GroupInfo is enough for the
			// bad cases. The valid ones join a group created with the extension.
			infoGroup, infoSig := aliceGroup, alice.sigPriv
			if !tc.bad {
				erin := newTestUser(t, "erin")
				gid, err := NewGroupIDRandom()
				if err != nil {
					t.Fatal(err)
				}
				if infoGroup, err = NewGroup(gid, ciphersuite.MLS128DHKEMP256, erin.kp, erin.priv, WithExtensions(tc.exts)); err != nil {
					t.Fatalf("NewGroup: %v", err)
				}
				infoSig = erin.sigPriv
			}
			groupInfo, err := infoGroup.GetGroupInfo(infoSig)
			if err != nil {
				t.Fatalf("GetGroupInfo: %v", err)
			}
			if tc.bad {
				groupInfo.GroupContext.Extensions = tc.exts
			}
			dave := newTestUser(t, "dave")
			_, _, err = ExternalCommit(groupInfo, infoGroup.cipherSuite, dave.sigPriv, dave.sigPub, nil, dave.kp.LeafNode.Credential)
			checkRefused(t, "ExternalCommit", tc.bad, err, ErrGroupInfoUnmarshal)
		})
	}
}

// TestReInitExternalSendersUseNewCipherSuite checks that the external senders of a ReInit are checked
// against the cipher suite of the new group, not that of the group that sends the ReInit.
func TestReInitExternalSendersUseNewCipherSuite(t *testing.T) {
	groups := newGroupWithMembers(t, newTestUser(t, "alice"), newTestUser(t, "bob"))
	basic := credentials.NewBasicCredentialFromString("ext")
	edKey, err := ciphersuite.GenerateSignaturePrivateKeyForCS(ciphersuite.MLS128DHKEMX25519)
	if err != nil {
		t.Fatalf("GenerateSignaturePrivateKeyForCS(Ed25519): %v", err)
	}
	p256Key := newTestUser(t, "external sender").sigPub.AsSlice()

	for _, tc := range []struct {
		name string
		key  []byte
		bad  bool
	}{
		{"Ed25519 key for an Ed25519 group", edKey.PublicKey().AsSlice(), false},
		{"P-256 key for an Ed25519 group", p256Key, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reInit := makeReInitProposal([]byte("reinit-group-id"))
			reInit.CipherSuite = keypackages.MLS128DHKEMX25519
			reInit.Extensions = externalSendersExt(tc.key, basic)
			// The sending group uses cipher suite 2 (P-256).
			_, err := newGroupProposalFilter(groups[1]).FilterAndValidateProposals(
				[]FilteredProposal{{Proposal: &Proposal{Type: ProposalTypeReInit, ReInit: reInit}, Sender: 0}}, nil)
			checkRefused(t, "ReInit proposal", tc.bad, err, ErrInvalidProposal)
		})
	}
}

// memberProposalMessage returns proposal p sent as a PublicMessage by the member that owns g, signed with sig.
func memberProposalMessage(t *testing.T, g *Group, sig *ciphersuite.SignaturePrivateKey, p *Proposal) *framing.PublicMessage {
	t.Helper()
	content := framing.FramedContent{
		GroupID: g.groupID.AsSlice(),
		Epoch:   g.epoch.AsUint64(),
		Sender:  framing.Sender{Type: framing.SenderTypeMember, LeafIndex: uint32(g.ownLeafIndex)},
		Body:    framing.ProposalBody{Data: ProposalMarshal(p)},
	}
	pm, err := framing.NewPublicMessage(content, sig, g.groupContext.Marshal(), g.epochSecrets.MembershipKey, g.cipherSuite)
	if err != nil {
		t.Fatalf("NewPublicMessage: %v", err)
	}
	return pm
}

// welcomeWithGroupContextExtensions creates a group for "alice" whose GroupContext has exts, set without the
// creation checks, and returns the Welcome that adds joiner to it.
func welcomeWithGroupContextExtensions(t *testing.T, exts []Extension, joiner *testUser) *Welcome {
	t.Helper()
	alice := newTestUser(t, "alice")
	gid, err := NewGroupIDRandom()
	if err != nil {
		t.Fatal(err)
	}
	g, err := NewGroup(gid, ciphersuite.MLS128DHKEMP256, alice.kp, alice.priv)
	if err != nil {
		t.Fatalf("NewGroup: %v", err)
	}
	g.groupContext.Extensions = exts
	return addAndWelcome(t, g, alice.sigPriv, joiner.kp)
}

// addAndWelcome adds kp to g in a Commit that g merges, and returns the Welcome for kp.
func addAndWelcome(t *testing.T, g *Group, sig *ciphersuite.SignaturePrivateKey, kp *keypackages.KeyPackage) *Welcome {
	t.Helper()
	if _, err := g.AddMember(kp); err != nil {
		t.Fatalf("AddMember: %v", err)
	}
	sc, err := g.Commit(sig, sig.PublicKey(), nil)
	if err != nil {
		t.Fatalf("Commit: %v", err)
	}
	if err := g.MergeCommit(sc); err != nil {
		t.Fatalf("MergeCommit: %v", err)
	}
	w, err := g.CreateWelcomeWithOpts([]*keypackages.KeyPackage{kp}, sig,
		WithJoinerSecret(sc.JoinerSecret()), WithStagedCommit(sc))
	if err != nil {
		t.Fatalf("CreateWelcome: %v", err)
	}
	return w
}

// policySenderExt returns an external_senders extension whose one sender has a valid P-256 key and a basic
// credential for identity.
func policySenderExt(t *testing.T, identity string) []Extension {
	t.Helper()
	key := newTestUser(t, "external sender key").sigPub.AsSlice()
	return externalSendersExt(key, credentials.NewBasicCredentialFromString(identity))
}

// TestExternalSenderCredentialsGoThroughValidator checks that the group's CredentialValidator runs on the
// credentials of the external senders that the group starts with or that a GroupContextExtensions proposal
// brings, when the proposal is received, committed or applied from another member's commit. A refused
// commit leaves the epoch unchanged.
func TestExternalSenderCredentialsGoThroughValidator(t *testing.T) {
	policy := WithCredentialValidator(admissionPolicy{})

	t.Run("group creation", func(t *testing.T) {
		_, kp, priv := newPolicyMember(t, "alice")
		gid, err := NewGroupIDRandom()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := NewGroup(gid, ciphersuite.MLS128DHKEMP256, kp, priv, policy,
			WithExtensions(policySenderExt(t, "carol"))); err != nil {
			t.Fatalf("NewGroup with an accepted sender: %v", err)
		}
		_, err = NewGroup(gid, ciphersuite.MLS128DHKEMP256, kp, priv, policy, WithExtensions(policySenderExt(t, rejectedIdentity)))
		if !errors.Is(err, errNotAdmitted) {
			t.Fatalf("NewGroup error = %v, want errNotAdmitted", err)
		}
		// Without a validator no policy applies.
		if _, err := NewGroup(gid, ciphersuite.MLS128DHKEMP256, kp, priv,
			WithExtensions(policySenderExt(t, rejectedIdentity))); err != nil {
			t.Fatalf("NewGroup without a validator: %v", err)
		}
	})

	t.Run("group created from a ReInit", func(t *testing.T) {
		kp, priv := makeSingleKP(t)
		reInit := makeReInitProposal([]byte("reinit-group-id"))
		reInit.Extensions = policySenderExt(t, rejectedIdentity)
		resumptionSecret := ciphersuite.NewSecret(bytes.Repeat([]byte{0xAB}, 32))
		_, err := NewGroupFromReInit(reInit, resumptionSecret, []byte("old-group-id"), 0, kp, priv, policy)
		if !errors.Is(err, errNotAdmitted) {
			t.Fatalf("NewGroupFromReInit error = %v, want errNotAdmitted", err)
		}
	})

	for _, tc := range []struct {
		identity string
		wantErr  bool
	}{
		{"carol", false},
		{rejectedIdentity, true},
	} {
		t.Run("received proposal/"+tc.identity, func(t *testing.T) {
			alice, aliceSig := newPolicyCreator(t, policy)
			bob, bobSig := addPolicyMemberAndJoin(t, alice, aliceSig, "bob")
			gce := NewGroupContextExtensionsProposal(policySenderExt(t, tc.identity))
			err := alice.ProcessPublicMessage(memberProposalMessage(t, bob, bobSig, gce))
			if tc.wantErr != errors.Is(err, errNotAdmitted) || (!tc.wantErr && err != nil) {
				t.Fatalf("ProcessPublicMessage error = %v, want refused = %v", err, tc.wantErr)
			}
			if tc.wantErr && len(alice.StoredProposals()) != 0 {
				t.Fatal("refused proposal was stored")
			}
		})

		t.Run("commit/"+tc.identity, func(t *testing.T) {
			alice, aliceSig := newPolicyCreator(t, policy)
			addPolicyMemberAndJoin(t, alice, aliceSig, "bob")
			alice.proposals.AddProposal(NewGroupContextExtensionsProposal(policySenderExt(t, tc.identity)), alice.ownLeafIndex)
			before := alice.Epoch().AsUint64()
			_, err := alice.Commit(aliceSig, aliceSig.PublicKey(), nil)
			if !tc.wantErr {
				if err != nil {
					t.Fatalf("Commit with an accepted sender: %v", err)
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

		t.Run("received commit/"+tc.identity, func(t *testing.T) {
			alice, aliceSig := newPolicyCreator(t, policy)
			// bob has no validator. The check that matters here is the receiver's, which is alice's.
			bob, bobSig := addPolicyMemberAndJoin(t, alice, aliceSig, "bob")
			bob.proposals.AddProposal(NewGroupContextExtensionsProposal(policySenderExt(t, tc.identity)), bob.ownLeafIndex)
			sc, err := bob.Commit(bobSig, bobSig.PublicKey(), nil)
			if err != nil {
				t.Fatalf("bob.Commit: %v", err)
			}
			before := alice.Epoch().AsUint64()
			err = alice.ProcessReceivedCommit(sc.AuthenticatedContent(), treesync.LeafIndex(1), alice.MyLeafEncryptionKey())
			if !tc.wantErr {
				if err != nil {
					t.Fatalf("alice refused an accepted sender: %v", err)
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

// TestJoinCredentialValidator checks that WithJoinCredentialValidator checks the members and the external
// senders of the group a Welcome or an external commit joins, and that the joined group keeps the validator.
func TestJoinCredentialValidator(t *testing.T) {
	joinPolicy := WithJoinCredentialValidator(admissionPolicy{})

	t.Run("Welcome", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			sender  string
			member  string
			wantErr bool
		}{
			{"accepted group", "carol", "dave", false},
			{"refused external sender", rejectedIdentity, "dave", true},
			{"refused member", "carol", rejectedIdentity, true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				// The creator has no validator, so the group can hold credentials the joiner refuses.
				_, kp, priv := newPolicyMember(t, "alice")
				gid, err := NewGroupIDRandom()
				if err != nil {
					t.Fatal(err)
				}
				alice, err := NewGroup(gid, ciphersuite.MLS128DHKEMP256, kp, priv, WithExtensions(policySenderExt(t, tc.sender)))
				if err != nil {
					t.Fatalf("NewGroup: %v", err)
				}
				aliceSig := priv.GetSignaturePrivateKey()
				addPolicyMemberAndJoin(t, alice, aliceSig, tc.member)

				_, joinerKP, joinerPriv := newPolicyMember(t, "bob")
				welcome := addAndWelcome(t, alice, aliceSig, joinerKP)
				joined, err := JoinFromWelcomeWithOptions(context.Background(), welcome, joinerKP, joinerPriv, nil, joinPolicy)
				if tc.wantErr {
					if !errors.Is(err, errNotAdmitted) {
						t.Fatalf("JoinFromWelcomeWithOptions error = %v, want errNotAdmitted", err)
					}
					return
				}
				if err != nil {
					t.Fatalf("JoinFromWelcomeWithOptions: %v", err)
				}
				_, refused, _ := newPolicyMember(t, rejectedIdentity)
				if _, err := joined.AddMember(refused); !errors.Is(err, errNotAdmitted) {
					t.Fatalf("joined group AddMember error = %v, want errNotAdmitted", err)
				}
			})
		}
	})

	t.Run("external commit", func(t *testing.T) {
		for _, tc := range []struct {
			sender  string
			wantErr bool
		}{
			{"carol", false},
			{rejectedIdentity, true},
		} {
			t.Run(tc.sender, func(t *testing.T) {
				_, kp, priv := newPolicyMember(t, "alice")
				gid, err := NewGroupIDRandom()
				if err != nil {
					t.Fatal(err)
				}
				alice, err := NewGroup(gid, ciphersuite.MLS128DHKEMP256, kp, priv, WithExtensions(policySenderExt(t, tc.sender)))
				if err != nil {
					t.Fatalf("NewGroup: %v", err)
				}
				groupInfo, err := alice.GetGroupInfo(priv.GetSignaturePrivateKey())
				if err != nil {
					t.Fatalf("GetGroupInfo: %v", err)
				}
				bob := newTestUser(t, "bob")
				joined, _, err := ExternalCommitWithOptions(context.Background(), groupInfo, alice.cipherSuite,
					bob.sigPriv, bob.sigPub, nil, bob.kp.LeafNode.Credential, joinPolicy)
				if tc.wantErr {
					if !errors.Is(err, errNotAdmitted) {
						t.Fatalf("ExternalCommitWithOptions error = %v, want errNotAdmitted", err)
					}
					return
				}
				if err != nil {
					t.Fatalf("ExternalCommitWithOptions: %v", err)
				}
				if joined.credentialValidator == nil {
					t.Fatal("the group joined by external commit does not keep the validator")
				}
			})
		}
	})
}

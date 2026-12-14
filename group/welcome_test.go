package group

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/thomas-vilte/mls-go/ciphersuite"
	"github.com/thomas-vilte/mls-go/credentials"
	"github.com/thomas-vilte/mls-go/internal/tls"
	"github.com/thomas-vilte/mls-go/keypackages"
)

// unsupportedCipherSuites includes unregistered values and the unimplemented CS4.
var unsupportedCipherSuites = []uint16{0x0080, 0x0000, 0xFFFF, 0x0004}

// mustNotPanic runs fn and fails the test with the panic value if fn panics.
// Without it, a panic inside a subtest aborts the whole test binary.
func mustNotPanic(t *testing.T, what string, fn func()) {
	t.Helper()
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("%s panicked: %v", what, r)
		}
	}()
	fn()
}

// newCipherSuiteTestKeyPackage returns a valid CS1 KeyPackage and its private keys.
func newCipherSuiteTestKeyPackage(t *testing.T) (*keypackages.KeyPackage, *keypackages.KeyPackagePrivateKeys) {
	t.Helper()
	cred, _, err := credentials.GenerateCredentialWithKeyForCS([]byte("alice"), ciphersuite.MLS128DHKEMX25519)
	if err != nil {
		t.Fatalf("GenerateCredentialWithKeyForCS: %v", err)
	}
	kp, priv, err := keypackages.Generate(cred, keypackages.MLS128DHKEMX25519)
	if err != nil {
		t.Fatalf("keypackages.Generate: %v", err)
	}
	return kp, priv
}

// newCipherSuiteTestKeyPackageBytes returns a CS1 KeyPackage encoded with its cipher_suite
// (bytes 2-3, after protocol_version) replaced by cs. The signature no longer
// matches, which is irrelevant: the parser must reject the suite before that.
func newCipherSuiteTestKeyPackageBytes(t *testing.T, cs uint16) []byte {
	t.Helper()
	kp, _ := newCipherSuiteTestKeyPackage(t)
	data := kp.Marshal()
	data[2], data[3] = byte(cs>>8), byte(cs)
	return data
}

// TestWelcomeUnsupportedCipherSuite checks that Welcome, GroupInfo, and KeyPackage
// processing rejects unsupported cipher suites without panicking.
func TestWelcomeUnsupportedCipherSuite(t *testing.T) {
	t.Parallel()

	for _, cs := range unsupportedCipherSuites {
		t.Run(fmt.Sprintf("UnmarshalWelcome/cs=0x%04x", cs), func(t *testing.T) {
			// 4 bytes for 0x0080: suite, empty secrets<V>, empty encrypted_group_info<V>.
			data := (&Welcome{CipherSuite: ciphersuite.CipherSuite(cs), EncryptedGroupInfo: []byte{}}).Marshal()
			mustNotPanic(t, "UnmarshalWelcome", func() {
				if _, err := UnmarshalWelcome(data); !errors.Is(err, ErrUnsupportedCipherSuite) {
					t.Fatalf("UnmarshalWelcome err = %v, want ErrUnsupportedCipherSuite", err)
				}
			})
		})

		t.Run(fmt.Sprintf("JoinFromWelcome/cs=0x%04x", cs), func(t *testing.T) {
			kp, privKeys := newCipherSuiteTestKeyPackage(t)
			// Built by hand, so it never went through UnmarshalWelcome.
			welcome := &Welcome{
				CipherSuite:        ciphersuite.CipherSuite(cs),
				Secrets:            []EncryptedGroupSecrets{{NewMember: []byte{0x01, 0x02, 0x03}}},
				EncryptedGroupInfo: []byte{},
			}
			mustNotPanic(t, "JoinFromWelcome", func() {
				if _, err := JoinFromWelcome(welcome, kp, privKeys, nil); !errors.Is(err, ErrUnsupportedCipherSuite) {
					t.Fatalf("JoinFromWelcome err = %v, want ErrUnsupportedCipherSuite", err)
				}
			})
		})

		t.Run(fmt.Sprintf("UnmarshalGroupInfo/cs=0x%04x", cs), func(t *testing.T) {
			// Use 64-byte hashes so the fixture also accommodates CS4's hash length.
			data := (&Info{
				GroupContext: &GroupContext{
					Version:                 keypackages.MLS10,
					CipherSuite:             ciphersuite.CipherSuite(cs),
					GroupID:                 NewGroupID([]byte("alice")),
					Epoch:                   NewGroupEpoch(0),
					TreeHash:                make([]byte, 64),
					ConfirmedTranscriptHash: make([]byte, 64),
				},
				ConfirmationTag: make([]byte, 64),
			}).Marshal()
			mustNotPanic(t, "UnmarshalGroupInfo", func() {
				if _, err := UnmarshalGroupInfo(data); !errors.Is(err, ErrUnsupportedCipherSuite) {
					t.Fatalf("UnmarshalGroupInfo err = %v, want ErrUnsupportedCipherSuite", err)
				}
			})
		})

		t.Run(fmt.Sprintf("UnmarshalKeyPackage/cs=0x%04x", cs), func(t *testing.T) {
			data := newCipherSuiteTestKeyPackageBytes(t, cs)
			mustNotPanic(t, "UnmarshalKeyPackage", func() {
				if _, err := keypackages.UnmarshalKeyPackage(data); !errors.Is(err, ciphersuite.ErrUnsupportedSuite) {
					t.Fatalf("UnmarshalKeyPackage err = %v, want ciphersuite.ErrUnsupportedSuite", err)
				}
			})
		})

		t.Run(fmt.Sprintf("UnmarshalKeyPackageFromReader/cs=0x%04x", cs), func(t *testing.T) {
			data := newCipherSuiteTestKeyPackageBytes(t, cs)
			mustNotPanic(t, "UnmarshalKeyPackageFromReader", func() {
				if _, err := keypackages.UnmarshalKeyPackageFromReader(tls.NewReader(data)); !errors.Is(err, ciphersuite.ErrUnsupportedSuite) {
					t.Fatalf("UnmarshalKeyPackageFromReader err = %v, want ciphersuite.ErrUnsupportedSuite", err)
				}
			})
		})
	}

	// Control: a supported cipher suite can still join with the tree delivered separately.
	t.Run("control/passive-client-welcome.json-cs1", func(t *testing.T) {
		data, err := os.ReadFile("../testdata/mls-interop-testvectors/test-vectors/passive-client-welcome.json")
		if err != nil {
			t.Skipf("passive-client-welcome.json not found: %v", err)
		}
		var vectors []passiveClientWelcomeVector
		if err := json.Unmarshal(data, &vectors); err != nil {
			t.Fatalf("parse passive-client-welcome.json: %v", err)
		}
		idx := -1
		for i, v := range vectors {
			if v.CipherSuite == uint16(ciphersuite.MLS128DHKEMX25519) && v.RatchetTree != "" && len(v.ExternalPsks) == 0 {
				idx = i
				break
			}
		}
		if idx < 0 {
			t.Skip("passive-client-welcome.json has no cipher_suite 1 vector with a separate tree and no PSKs")
		}
		v := vectors[idx]

		kpData := mustDecodeHexBytes(t, v.KeyPackage)
		if len(kpData) < 4 {
			t.Fatalf("key_package MLSMessage too short: %d", len(kpData))
		}
		kp, err := keypackages.UnmarshalKeyPackage(kpData[4:])
		if err != nil {
			t.Fatalf("UnmarshalKeyPackage: %v", err)
		}
		initPriv, err := ecdh.X25519().NewPrivateKey(mustDecodeHexBytes(t, v.InitPriv))
		if err != nil {
			t.Fatalf("parse init_priv: %v", err)
		}
		welcomeData := mustDecodeHexBytes(t, v.Welcome)
		if len(welcomeData) < 4 {
			t.Fatalf("welcome MLSMessage too short: %d", len(welcomeData))
		}
		welcome, err := UnmarshalWelcome(welcomeData[4:])
		if err != nil {
			t.Fatalf("UnmarshalWelcome: %v", err)
		}
		privKeys := &keypackages.KeyPackagePrivateKeys{InitKey: initPriv}
		tree := WithExternalRatchetTree(mustDecodeHexBytes(t, v.RatchetTree))
		if _, err := JoinFromWelcomeWithOptions(t.Context(), welcome, kp, privKeys, nil, tree); err != nil {
			t.Fatalf("JoinFromWelcomeWithOptions: %v", err)
		}
	})
}

// TestKeyPackageRefCipherSuiteValidation covers unsupported suites, supported suite
// reference lengths, and nil KeyPackages.
func TestKeyPackageRefCipherSuiteValidation(t *testing.T) {
	t.Parallel()
	kp, _ := newCipherSuiteTestKeyPackage(t)

	if _, err := keyPackageRef(kp, 0x0080); !errors.Is(err, ErrUnsupportedCipherSuite) {
		t.Fatalf("keyPackageRef(cs=0x0080) err = %v, want ErrUnsupportedCipherSuite", err)
	}
	ref, err := keyPackageRef(kp, ciphersuite.MLS128DHKEMX25519)
	if err != nil {
		t.Fatalf("keyPackageRef(cs=1) err = %v", err)
	}
	if len(ref) != 32 {
		t.Fatalf("keyPackageRef(cs=1) len = %d, want 32 (SHA-256)", len(ref))
	}
	if ref, err := keyPackageRef(nil, 0x0080); ref != nil || err != nil {
		t.Fatalf("keyPackageRef(nil) = %x, %v; want nil, nil", ref, err)
	}
}

// TestJoinFromWelcomeFailurePreservesGroupInfo checks that a suite mismatch
// preserves the caller's original GroupInfo.
func TestJoinFromWelcomeFailurePreservesGroupInfo(t *testing.T) {
	welcome, bob := newCipherSuiteTestWelcome(t, func(g *Group) {
		g.groupContext.CipherSuite = ciphersuite.MLS128DHKEMX25519
	})
	// The committer's Welcome already carries a GroupInfo. The join decodes its own copy,
	// so a failed join must leave the field pointing at the original value.
	original := welcome.GroupInfo
	if _, err := joinCipherSuiteTestWelcome(t, welcome, bob.kp, bob.priv); !errors.Is(err, ErrWelcomeCipherSuiteMismatch) {
		t.Fatalf("JoinFromWelcome err = %v, want ErrWelcomeCipherSuiteMismatch", err)
	}
	if welcome.GroupInfo != original {
		t.Fatal("the failed join replaced welcome.GroupInfo with the decoded copy")
	}
}

// TestJoinFromWelcomeSuccessSetsGroupInfo checks that a successful join records
// the GroupInfo on the caller's Welcome.
func TestJoinFromWelcomeSuccessSetsGroupInfo(t *testing.T) {
	welcome, bob := newCipherSuiteTestWelcome(t, nil)
	if _, err := joinCipherSuiteTestWelcome(t, welcome, bob.kp, bob.priv); err != nil {
		t.Fatalf("JoinFromWelcome(valid) err = %v", err)
	}
	if welcome.GroupInfo == nil {
		t.Fatal("a successful join did not record the GroupInfo on the Welcome")
	}
}

// TestJoinerPathNodeKeyMustMatchTheTree checks that the joiner derives a key only when it corresponds
// to the public key of the current node.
func TestJoinerPathNodeKeyMustMatchTheTree(t *testing.T) {
	cs := ciphersuite.MLS128DHKEMP256
	pathSecret, err := ciphersuite.NewSecretRandomCS(cs)
	if err != nil {
		t.Fatal(err)
	}
	nodeSecret, err := pathSecret.DeriveSecret(cs, "node")
	if err != nil {
		t.Fatal(err)
	}
	expected, err := ciphersuite.DeriveKeyPair(cs, nodeSecret.AsSlice())
	if err != nil {
		t.Fatal(err)
	}
	other, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		key  *ecdh.PublicKey
	}{
		{name: "different public key", key: other.PublicKey()},
		{name: "missing public key"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			priv, next, err := deriveJoinerPathNodeKey(cs, pathSecret, tc.key)
			if err == nil || priv != nil || next != nil {
				t.Fatal("expected an error and no derived key or next path secret")
			}
		})
	}
	priv, next, err := deriveJoinerPathNodeKey(cs, pathSecret, expected.PublicKey())
	if err != nil {
		t.Fatalf("deriving the key for the matching node: %v", err)
	}
	if !bytes.Equal(priv, expected.Bytes()) {
		t.Error("derived a different private key")
	}
	expectedNext, err := pathSecret.DeriveSecret(cs, "path")
	if err != nil {
		t.Fatal(err)
	}
	if next == nil || !bytes.Equal(next.AsSlice(), expectedNext.AsSlice()) {
		t.Error("derived a different next path secret")
	}
}

// TestJoinFromWelcomeChecksPathKeysAgainstTheTree checks that a joiner stores path keys that match the tree
// after an ordinary Welcome, and refuses a Welcome whose path_secret does not derive them (RFC 9420 §12.4.3.1).
func TestJoinFromWelcomeChecksPathKeysAgainstTheTree(t *testing.T) {
	alice := newTestUser(t, "alice")
	g := newGroupWithMembers(t, alice, newTestUser(t, "bob"), newTestUser(t, "charlie"))[0]
	dave := newTestUser(t, "dave")
	if _, err := g.AddMember(dave.kp); err != nil {
		t.Fatalf("AddMember(dave): %v", err)
	}
	sc, err := g.Commit(alice.sigPriv, alice.sigPub, nil)
	if err != nil {
		t.Fatalf("Commit: %v", err)
	}
	if err := g.MergeCommit(sc); err != nil {
		t.Fatalf("MergeCommit: %v", err)
	}

	// Control: the path_secret of the commit gives the keys of the tree.
	w, err := g.CreateWelcomeWithOpts([]*keypackages.KeyPackage{dave.kp}, alice.sigPriv,
		WithJoinerSecret(sc.JoinerSecret()), WithStagedCommit(sc))
	if err != nil {
		t.Fatalf("CreateWelcome: %v", err)
	}
	dg, err := JoinFromWelcome(w, dave.kp, dave.priv, nil)
	if err != nil {
		t.Fatalf("JoinFromWelcome with the commit's path_secret: %v", err)
	}
	if len(dg.pathNodePrivKeys) == 0 {
		t.Fatal("joiner derived no path keys")
	}
	for idx, priv := range dg.pathNodePrivKeys {
		pk, err := ecdh.P256().NewPrivateKey(priv)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(pk.PublicKey().Bytes(), dg.ratchetTree.Nodes[idx].EncryptionKey.Bytes()) {
			t.Errorf("node %d: derived key does not match the tree", idx)
		}
	}

	bad := make([]byte, 32)
	if _, err := rand.Read(bad); err != nil {
		t.Fatal(err)
	}
	w, err = g.CreateWelcomeWithOpts([]*keypackages.KeyPackage{dave.kp}, alice.sigPriv,
		WithJoinerSecret(sc.JoinerSecret()), WithPathSecret(bad))
	if err != nil {
		t.Fatalf("CreateWelcome: %v", err)
	}
	if _, err := JoinFromWelcome(w, dave.kp, dave.priv, nil); !errors.Is(err, ErrWelcomeInvalidGroupSecrets) {
		t.Errorf("JoinFromWelcome with a path_secret that does not match the tree: err=%v, want ErrWelcomeInvalidGroupSecrets", err)
	}
}

func welcomeWithSeparateTree(t *testing.T) (*Welcome, *Group, joinTestMember) {
	t.Helper()
	alice := newJoinTestMember(t, "alice")
	bob := newJoinTestMember(t, "bob")
	creator := createJoinTestGroup(t, alice)
	if _, err := creator.AddMember(bob.kp); err != nil {
		t.Fatalf("AddMember: %v", err)
	}
	staged, err := creator.Commit(alice.sig, alice.sig.PublicKey(), nil)
	if err != nil {
		t.Fatalf("Commit: %v", err)
	}
	joinerSecret := staged.JoinerSecret()
	if err := creator.MergeCommit(staged); err != nil {
		t.Fatalf("MergeCommit: %v", err)
	}
	welcome, err := creator.CreateWelcomeWithOpts([]*keypackages.KeyPackage{bob.kp}, alice.sig,
		WithJoinerSecret(joinerSecret),
		WithStagedCommit(staged),
		WithGroupInfoOptions(WithRatchetTree(false)),
	)
	if err != nil {
		t.Fatalf("CreateWelcomeWithOpts: %v", err)
	}
	parsed, err := UnmarshalWelcome(welcome.Marshal())
	if err != nil {
		t.Fatalf("UnmarshalWelcome: %v", err)
	}
	return parsed, creator, bob
}

func TestJoinFromWelcomeRequiresRatchetTree(t *testing.T) {
	welcome, _, bob := welcomeWithSeparateTree(t)
	joiners := []struct {
		name string
		join func() (*Group, error)
	}{
		{"default", func() (*Group, error) { return JoinFromWelcome(welcome, bob.kp, bob.priv, nil) }},
		{"context", func() (*Group, error) { return JoinFromWelcomeWithContext(t.Context(), welcome, bob.kp, bob.priv, nil) }},
		{"options", func() (*Group, error) { return JoinFromWelcomeWithOptions(t.Context(), welcome, bob.kp, bob.priv, nil) }},
	}
	for _, tc := range joiners {
		t.Run(tc.name, func(t *testing.T) {
			joined, err := tc.join()
			if joined != nil || !errors.Is(err, ErrRatchetTreeMissing) {
				t.Fatalf("join without a ratchet tree: got %v, want ErrRatchetTreeMissing", err)
			}
			if welcome.GroupInfo != nil {
				t.Fatal("failed join mutated Welcome.GroupInfo")
			}
		})
	}
}

func TestJoinFromWelcomeMatchesSeparatelyDeliveredTree(t *testing.T) {
	welcome, creator, bob := welcomeWithSeparateTree(t)
	unrelated := createJoinTestGroup(t, newJoinTestMember(t, "carol"))
	join := func(tree []byte) (*Group, error) {
		return JoinFromWelcomeWithOptions(t.Context(), welcome, bob.kp, bob.priv, nil, WithExternalRatchetTree(tree))
	}
	if joined, err := join(unrelated.MarshalRatchetTreeRFC()); joined != nil || !errors.Is(err, ErrTreeHashMismatch) {
		t.Fatalf("join with a different group's tree: got %v, want ErrTreeHashMismatch", err)
	}
	joined, err := join(creator.MarshalRatchetTreeRFC())
	if err != nil {
		t.Fatalf("join with the matching tree: %v", err)
	}
	if joined.OwnLeafIndex() != 1 {
		t.Fatalf("joiner leaf = %d, want 1", joined.OwnLeafIndex())
	}
	if !bytes.Equal(joined.EpochAuthenticator(), creator.EpochAuthenticator()) {
		t.Fatal("epoch authenticators differ after join")
	}
}

func TestWelcomeJoinKeepsOnlyNextInitSecret(t *testing.T) {
	welcome, creator, bob := welcomeWithSeparateTree(t)
	joined, err := JoinFromWelcomeWithOptions(t.Context(), welcome, bob.kp, bob.priv, nil,
		WithExternalRatchetTree(creator.MarshalRatchetTreeRFC()))
	if err != nil {
		t.Fatalf("join with matching tree: %v", err)
	}
	if joined.keySchedule.GetRawPskSecret() != nil {
		t.Fatal("joined group still holds the temporary schedule's raw PSK secret")
	}
	if !bytes.Equal(joined.keySchedule.InitSecret().AsSlice(), joined.epochSecrets.InitSecret.AsSlice()) {
		t.Fatal("joined group did not retain the next init secret")
	}
}

// newCipherSuiteTestWelcome builds a CS2 group in which Alice adds Bob and returns the Welcome for
// Bob's KeyPackage together with Bob's identity. mutate, when not nil, runs after the
// commit is merged and before the Welcome is created, so it can change the GroupInfo
// that the Welcome carries.
func newCipherSuiteTestWelcome(t *testing.T, mutate func(*Group)) (*Welcome, *testUser) {
	t.Helper()
	alice := newTestUser(t, "alice")
	bob := newTestUser(t, "bob")
	groupID, err := NewGroupIDRandom()
	if err != nil {
		t.Fatalf("NewGroupIDRandom: %v", err)
	}
	aliceGroup, err := NewGroup(groupID, ciphersuite.MLS128DHKEMP256, alice.kp, alice.priv)
	if err != nil {
		t.Fatalf("NewGroup: %v", err)
	}
	if _, err := aliceGroup.AddMember(bob.kp); err != nil {
		t.Fatalf("AddMember: %v", err)
	}
	sc, err := aliceGroup.Commit(alice.sigPriv, alice.sigPub, nil)
	if err != nil {
		t.Fatalf("Commit: %v", err)
	}
	joinerSecret := sc.JoinerSecret()
	if err := aliceGroup.MergeCommit(sc); err != nil {
		t.Fatalf("MergeCommit: %v", err)
	}
	if mutate != nil {
		mutate(aliceGroup)
	}
	welcome, err := aliceGroup.CreateWelcomeWithOpts(
		[]*keypackages.KeyPackage{bob.kp},
		alice.sigPriv,
		WithJoinerSecret(joinerSecret),
		WithStagedCommit(sc),
	)
	if err != nil {
		t.Fatalf("CreateWelcomeWithOpts: %v", err)
	}
	return welcome, bob
}

// joinCipherSuiteTestWelcome runs JoinFromWelcome and fails the test if it panics.
func joinCipherSuiteTestWelcome(t *testing.T, welcome *Welcome, kp *keypackages.KeyPackage, priv *keypackages.KeyPackagePrivateKeys) (*Group, error) {
	t.Helper()
	var (
		joined *Group
		err    error
	)
	mustNotPanic(t, "JoinFromWelcome", func() {
		joined, err = JoinFromWelcome(welcome, kp, priv, nil)
	})
	return joined, err
}

// TestJoinFromWelcomeCipherSuiteMismatch verifies that the Welcome, KeyPackage,
// and GroupInfo use the same cipher suite.
func TestJoinFromWelcomeCipherSuiteMismatch(t *testing.T) {
	t.Parallel()

	t.Run("welcome_cs_differs_from_kp", func(t *testing.T) {
		welcome, bob := newCipherSuiteTestWelcome(t, nil)
		// The Welcome says CS1 while Bob's KeyPackage is CS2. The join must stop at the
		// comparison and not reach the HPKE decryption with the wrong suite.
		mismatched := *welcome
		mismatched.CipherSuite = ciphersuite.MLS128DHKEMX25519

		if _, err := joinCipherSuiteTestWelcome(t, &mismatched, bob.kp, bob.priv); !errors.Is(err, ErrWelcomeCipherSuiteMismatch) {
			t.Fatalf("JoinFromWelcome err = %v, want ErrWelcomeCipherSuiteMismatch", err)
		}
	})

	t.Run("kp_cs_differs_from_welcome", func(t *testing.T) {
		welcome, bob := newCipherSuiteTestWelcome(t, nil)
		// Bob's KeyPackage now declares CS3 while the Welcome is CS2. Raw keeps the wire
		// bytes that the committer hashed, so key_package_ref still finds Bob's entry and
		// the declared suite is the only difference.
		kp := *bob.kp
		kp.Raw = bob.kp.Marshal()
		kp.CipherSuite = ciphersuite.MLS128DHKEMX25519ChaCha20

		if _, err := joinCipherSuiteTestWelcome(t, welcome, &kp, bob.priv); !errors.Is(err, ErrWelcomeCipherSuiteMismatch) {
			t.Fatalf("JoinFromWelcome err = %v, want ErrWelcomeCipherSuiteMismatch", err)
		}
	})

	t.Run("group_info_cs_differs_from_welcome", func(t *testing.T) {
		// The committer builds the GroupInfo from a GroupContext that says CS1, while the
		// Welcome itself is CS2. Every other field is valid for CS2.
		welcome, bob := newCipherSuiteTestWelcome(t, func(g *Group) {
			g.groupContext.CipherSuite = ciphersuite.MLS128DHKEMX25519
		})

		if _, err := joinCipherSuiteTestWelcome(t, welcome, bob.kp, bob.priv); !errors.Is(err, ErrWelcomeCipherSuiteMismatch) {
			t.Fatalf("JoinFromWelcome err = %v, want ErrWelcomeCipherSuiteMismatch", err)
		}
	})

	// Control: a Welcome whose suites all agree still joins.
	t.Run("control_valid_join", func(t *testing.T) {
		welcome, bob := newCipherSuiteTestWelcome(t, nil)

		joined, err := joinCipherSuiteTestWelcome(t, welcome, bob.kp, bob.priv)
		if err != nil {
			t.Fatalf("JoinFromWelcome(valid) err = %v", err)
		}
		if joined == nil {
			t.Fatal("JoinFromWelcome(valid) returned nil group")
		}
		if got := joined.CipherSuite(); got != ciphersuite.MLS128DHKEMP256 {
			t.Fatalf("joined cipher suite = %v, want %v", got, ciphersuite.MLS128DHKEMP256)
		}
	})
}

// interopWelcomeBody returns the Welcome body (without the MLSMessage header) of the first interop vector
// whose cipher suite is implemented.
func interopWelcomeBody(t *testing.T) []byte {
	t.Helper()
	data, err := os.ReadFile("../testdata/mls-interop-testvectors/test-vectors/welcome.json")
	if err != nil {
		t.Fatalf("read welcome.json: %v", err)
	}
	var vectors []welcomeVector
	if err := json.Unmarshal(data, &vectors); err != nil {
		t.Fatalf("parse welcome.json: %v", err)
	}
	for _, v := range vectors {
		if !ciphersuite.CipherSuite(v.CipherSuite).IsSupported() {
			continue
		}
		msg := mustDecodeHexBytes(t, v.Welcome)
		if len(msg) < 4 {
			t.Fatalf("welcome MLSMessage too short: %d", len(msg))
		}
		return msg[4:]
	}
	t.Fatal("welcome.json has no Welcome vector with an implemented cipher suite")
	return nil
}

// oneMemberGroupInfoBytes returns the serialized GroupInfo of a one-member group.
func oneMemberGroupInfoBytes(t *testing.T) []byte {
	t.Helper()
	cred, _, err := credentials.GenerateCredentialWithKey([]byte("parse-test"))
	if err != nil {
		t.Fatalf("GenerateCredentialWithKey: %v", err)
	}
	kp, priv, err := keypackages.Generate(cred, keypackages.MLS128DHKEMP256)
	if err != nil {
		t.Fatalf("keypackages.Generate: %v", err)
	}
	gid, err := NewGroupIDRandom()
	if err != nil {
		t.Fatalf("NewGroupIDRandom: %v", err)
	}
	g, err := NewGroup(gid, ciphersuite.MLS128DHKEMP256, kp, priv)
	if err != nil {
		t.Fatalf("NewGroup: %v", err)
	}
	gi, err := g.GetGroupInfo(ciphersuite.NewSignaturePrivateKey(priv.SignatureKey))
	if err != nil {
		t.Fatalf("GetGroupInfo: %v", err)
	}
	return gi.Marshal()
}

// TestWelcomeParsersRejectTrailingAndMalformedData checks that UnmarshalWelcome, UnmarshalGroupInfo and
// UnmarshalGroupSecrets refuse bytes after the structure, and that a malformed entry in the Welcome secrets
// vector is an error. Each mutated input follows a control that parses, so a failure comes from the mutation.
func TestWelcomeParsersRejectTrailingAndMalformedData(t *testing.T) {
	trailing := []byte{0xDE, 0xAD, 0xBE, 0xEF}

	t.Run("Welcome/trailing_bytes", func(t *testing.T) {
		body := interopWelcomeBody(t)
		if _, err := UnmarshalWelcome(body); err != nil {
			t.Fatalf("control: valid Welcome rejected: %v", err)
		}
		mutated := append(append([]byte(nil), body...), trailing...)
		if _, err := UnmarshalWelcome(mutated); err == nil {
			t.Error("UnmarshalWelcome accepted 4 trailing bytes")
		}
	})

	t.Run("GroupInfo/trailing_bytes", func(t *testing.T) {
		data := oneMemberGroupInfoBytes(t)
		if _, err := UnmarshalGroupInfo(data); err != nil {
			t.Fatalf("control: valid GroupInfo rejected: %v", err)
		}
		mutated := append(append([]byte(nil), data...), trailing...)
		if _, err := UnmarshalGroupInfo(mutated); err == nil {
			t.Error("UnmarshalGroupInfo accepted 4 trailing bytes")
		}
	})

	t.Run("GroupSecrets/trailing_bytes", func(t *testing.T) {
		data := (&Secrets{JoinerSecret: ciphersuite.NewSecret(bytes.Repeat([]byte{0x42}, 32))}).Marshal()
		if _, err := UnmarshalGroupSecrets(data); err != nil {
			t.Fatalf("control: valid GroupSecrets rejected: %v", err)
		}
		mutated := append(append([]byte(nil), data...), trailing...)
		if _, err := UnmarshalGroupSecrets(mutated); err == nil {
			t.Error("UnmarshalGroupSecrets accepted 4 trailing bytes")
		}
	})

	t.Run("Welcome/truncated_secret_entry", func(t *testing.T) {
		body := interopWelcomeBody(t)
		if _, err := UnmarshalWelcome(body); err != nil {
			t.Fatalf("control: valid Welcome rejected: %v", err)
		}

		// Rebuild the Welcome with one malformed entry at the end of the secrets vector:
		// a length prefix of 63 with no data behind it.
		r := tls.NewReader(body)
		cs, err := r.ReadUint16()
		if err != nil {
			t.Fatal(err)
		}
		secrets, err := r.ReadVLBytes()
		if err != nil {
			t.Fatal(err)
		}
		egi, err := r.ReadVLBytes()
		if err != nil {
			t.Fatal(err)
		}
		w := tls.NewWriter()
		w.WriteUint16(cs)
		w.WriteVLBytes(append(append([]byte(nil), secrets...), 0x3F))
		w.WriteVLBytes(egi)

		if _, err := UnmarshalWelcome(w.Bytes()); err == nil {
			t.Error("UnmarshalWelcome dropped a truncated secrets entry without an error")
		}
	})
}

// TestJoinFromWelcomeUnknownCipherSuite verifies that an unknown Welcome cipher
// suite returns an error without panicking.
func TestJoinFromWelcomeUnknownCipherSuite(t *testing.T) {
	welcome, bob := newCipherSuiteTestWelcome(t, nil)
	welcome.CipherSuite = ciphersuite.CipherSuite(0xFFFF)

	if _, err := joinCipherSuiteTestWelcome(t, welcome, bob.kp, bob.priv); err == nil {
		t.Fatal("JoinFromWelcome with an unknown Welcome cipher suite returned no error")
	}
}

// Tests for the epoch secrets that a joiner derives from a Welcome.

// joinTestMember is a member with its key package, private keys and signing key.
type joinTestMember struct {
	name string
	kp   *keypackages.KeyPackage
	priv *keypackages.KeyPackagePrivateKeys
	sig  *ciphersuite.SignaturePrivateKey
}

func newJoinTestMember(t *testing.T, name string) joinTestMember {
	t.Helper()
	cred, _, err := credentials.GenerateCredentialWithKey([]byte(name))
	if err != nil {
		t.Fatalf("GenerateCredentialWithKey(%s): %v", name, err)
	}
	kp, priv, err := keypackages.Generate(cred, keypackages.MLS128DHKEMP256)
	if err != nil {
		t.Fatalf("Generate KeyPackage(%s): %v", name, err)
	}
	return joinTestMember{name: name, kp: kp, priv: priv, sig: ciphersuite.NewSignaturePrivateKey(priv.SignatureKey)}
}

// createJoinTestGroup creates a one-member group for u (epoch 0).
func createJoinTestGroup(t *testing.T, u joinTestMember) *Group {
	t.Helper()
	gid, err := NewGroupIDRandom()
	if err != nil {
		t.Fatalf("NewGroupIDRandom: %v", err)
	}
	g, err := NewGroup(gid, ciphersuite.MLS128DHKEMP256, u.kp, u.priv)
	if err != nil {
		t.Fatalf("NewGroup(%s): %v", u.name, err)
	}
	return g
}

// joinThroughWelcome commits the pending proposals of committer, merges the commit, and joins each user in
// joiners through one Welcome. The joiners derive their state from the Welcome alone.
func joinThroughWelcome(t *testing.T, committer *Group, by joinTestMember, joiners ...joinTestMember) []*Group {
	t.Helper()
	staged, err := committer.Commit(by.sig, by.sig.PublicKey(), nil)
	if err != nil {
		t.Fatalf("Commit by %s: %v", by.name, err)
	}
	joinerSecret := staged.JoinerSecret()
	if err := committer.MergeCommit(staged); err != nil {
		t.Fatalf("MergeCommit by %s: %v", by.name, err)
	}
	kps := make([]*keypackages.KeyPackage, len(joiners))
	for i, j := range joiners {
		kps[i] = j.kp
	}
	welcome, err := committer.CreateWelcomeWithOpts(kps, by.sig, WithJoinerSecret(joinerSecret), WithStagedCommit(staged))
	if err != nil {
		t.Fatalf("CreateWelcome by %s: %v", by.name, err)
	}
	out := make([]*Group, len(joiners))
	for i, j := range joiners {
		out[i], err = JoinFromWelcome(welcome, j.kp, j.priv, nil)
		if err != nil {
			t.Fatalf("JoinFromWelcome(%s): %v", j.name, err)
		}
	}
	return out
}

// assertSameExport checks that two groups derive the same exporter output.
func assertSameExport(t *testing.T, a, b *Group) {
	t.Helper()
	ea, err := a.Export("join-test", []byte("ctx"), 32)
	if err != nil {
		t.Fatalf("Export(a): %v", err)
	}
	eb, err := b.Export("join-test", []byte("ctx"), 32)
	if err != nil {
		t.Fatalf("Export(b): %v", err)
	}
	if !bytes.Equal(ea, eb) {
		t.Fatalf("exporter differs between members: %x vs %x", ea, eb)
	}
}

// assertSameEpochSecrets fails unless every epoch secret of a equals the one of b. setupTwoMemberGroup uses
// it instead of copying the committer's secrets into the joiner, because the copy hid any difference.
func assertSameEpochSecrets(t *testing.T, a, b *Group) {
	t.Helper()
	x, y := a.epochSecrets, b.epochSecrets
	checks := []struct {
		name string
		p, q *ciphersuite.Secret
	}{
		{"init", x.InitSecret, y.InitSecret},
		{"sender_data", x.SenderDataSecret, y.SenderDataSecret},
		{"encryption", x.EncryptionSecret, y.EncryptionSecret},
		{"exporter", x.ExporterSecret, y.ExporterSecret},
		{"external", x.ExternalSecret, y.ExternalSecret},
		{"confirmation", x.ConfirmationKey, y.ConfirmationKey},
		{"membership", x.MembershipKey, y.MembershipKey},
		{"authentication", x.AuthenticationSecret, y.AuthenticationSecret},
		{"resumption", x.ResumptionSecret, y.ResumptionSecret},
	}
	for _, c := range checks {
		if c.p == nil || c.q == nil {
			t.Errorf("%s secret is missing on one of the members", c.name)
			continue
		}
		if !bytes.Equal(c.p.AsSlice(), c.q.AsSlice()) {
			t.Errorf("joiner derives a different %s secret than the committer", c.name)
		}
	}
}

// TestJoinerDerivesCommitterEpochSecrets checks that bob, who joins through a Welcome, has the same epoch
// secrets as alice. This is the check that setupTwoMemberGroup now makes instead of copying the secrets.
func TestJoinerDerivesCommitterEpochSecrets(t *testing.T) {
	alice := newJoinTestMember(t, "Alice")
	bob := newJoinTestMember(t, "Bob")
	ag := createJoinTestGroup(t, alice)
	if _, err := ag.AddMember(bob.kp); err != nil {
		t.Fatalf("AddMember: %v", err)
	}
	bg := joinThroughWelcome(t, ag, alice, bob)[0]
	assertSameEpochSecrets(t, ag, bg)
	assertSameExport(t, ag, bg)
}

// encodeTestGroupSecrets encodes GroupSecrets with the given presence octet, path secret (used when the octet
// is 1) and psks<V> body.
func encodeTestGroupSecrets(presence uint8, pathSecret, psks []byte) []byte {
	w := tls.NewWriter()
	w.WriteVLBytes(bytes.Repeat([]byte{0x11}, 32))
	w.WriteUint8(presence)
	if presence == 1 {
		w.WriteVLBytes(pathSecret)
	}
	w.WriteVLBytes(psks)
	return w.Bytes()
}

// encodeTestExternalPSKID encodes one external PreSharedKeyID with the given psktype octet.
func encodeTestExternalPSKID(pskType uint8) []byte {
	psk := tls.NewWriter()
	psk.WriteUint8(pskType)
	psk.WriteVLBytes([]byte{0xAB}) // id
	psk.WriteVLBytes([]byte{0xCD}) // nonce
	return psk.Bytes()
}

// TestUnmarshalGroupSecretsRejectsInvalidPresenceOctet checks that optional<PathSecret> accepts a presence
// octet of 0 or 1 only.
func TestUnmarshalGroupSecretsRejectsInvalidPresenceOctet(t *testing.T) {
	path := bytes.Repeat([]byte{0x22}, 32)
	cases := []struct {
		presence uint8
		ok       bool
	}{{0, true}, {1, true}, {2, false}, {0xFF, false}}
	for _, tc := range cases {
		_, err := UnmarshalGroupSecrets(encodeTestGroupSecrets(tc.presence, path, nil))
		if tc.ok && err != nil {
			t.Errorf("presence octet %d rejected: %v", tc.presence, err)
		}
		if !tc.ok && err == nil {
			t.Errorf("presence octet %d accepted, want rejection (RFC 9420 §2.1.1)", tc.presence)
		}
	}
}

// TestUnmarshalGroupSecretsRejectsUndefinedPSKType checks that external and resumption PSK IDs parse and every
// other PSKType is an error (RFC 9420 §8.4).
func TestUnmarshalGroupSecretsRejectsUndefinedPSKType(t *testing.T) {
	if _, err := UnmarshalGroupSecrets(encodeTestGroupSecrets(0, nil, encodeTestExternalPSKID(1))); err != nil {
		t.Fatalf("control: external psktype rejected: %v", err)
	}
	resumption := tls.NewWriter()
	resumption.WriteUint8(2)              // psktype resumption
	resumption.WriteUint8(1)              // usage
	resumption.WriteVLBytes([]byte{0x01}) // psk_group_id
	resumption.WriteUint64(7)             // psk_epoch
	resumption.WriteVLBytes([]byte{0xCD}) // psk_nonce
	if _, err := UnmarshalGroupSecrets(encodeTestGroupSecrets(0, nil, resumption.Bytes())); err != nil {
		t.Fatalf("control: resumption psktype rejected: %v", err)
	}
	for _, ty := range []uint8{0, 3, 7} {
		if _, err := UnmarshalGroupSecrets(encodeTestGroupSecrets(0, nil, encodeTestExternalPSKID(ty))); err == nil {
			t.Errorf("GroupSecrets accepted undefined psktype %d", ty)
		}
	}
}

// TestUnmarshalPreSharedKeyProposalRejectsUndefinedPSKType checks that the PreSharedKey proposal follows the
// same PSKType rule as GroupSecrets.
func TestUnmarshalPreSharedKeyProposalRejectsUndefinedPSKType(t *testing.T) {
	build := func(pskType uint8) []byte {
		w := tls.NewWriter()
		w.WriteUint16(uint16(ProposalTypePreSharedKey))
		w.WriteUint8(pskType)
		w.WriteVLBytes([]byte{0xAB}) // id
		w.WriteVLBytes([]byte{0xCD}) // nonce
		return w.Bytes()
	}
	if _, err := UnmarshalProposal(build(1)); err != nil {
		t.Fatalf("control: external psktype proposal rejected: %v", err)
	}
	for _, ty := range []uint8{0, 3, 7} {
		if _, err := UnmarshalProposal(build(ty)); err == nil {
			t.Errorf("PreSharedKey proposal accepted undefined psktype %d", ty)
		}
	}
}

// TestUnmarshalProposalRejectsTrailingBytes checks that a Remove proposal followed by bytes is an error.
func TestUnmarshalProposalRejectsTrailingBytes(t *testing.T) {
	w := tls.NewWriter()
	w.WriteUint16(uint16(ProposalTypeRemove))
	w.WriteUint32(1)
	remove := w.Bytes()
	if _, err := UnmarshalProposal(remove); err != nil {
		t.Fatalf("control: UnmarshalProposal(remove) = %v", err)
	}
	if _, err := UnmarshalProposal(append(append([]byte{}, remove...), 0xDE, 0xAD, 0xBE, 0xEF)); err == nil {
		t.Error("UnmarshalProposal(remove) accepted 4 trailing bytes")
	}
}

// TestUnmarshalGroupContextRejectsTrailingBytes checks that UnmarshalGroupContext reads exactly one
// GroupContext, while the reader variant leaves the remaining bytes to its caller.
func TestUnmarshalGroupContextRejectsTrailingBytes(t *testing.T) {
	gc := &GroupContext{
		Version:                 keypackages.MLS10,
		CipherSuite:             ciphersuite.MLS128DHKEMP256,
		GroupID:                 NewGroupID([]byte("parse-group")),
		Epoch:                   NewGroupEpoch(3),
		TreeHash:                bytes.Repeat([]byte{0x33}, 32),
		ConfirmedTranscriptHash: bytes.Repeat([]byte{0x44}, 32),
	}
	raw := gc.Marshal()
	if _, err := UnmarshalGroupContext(raw); err != nil {
		t.Fatalf("control: UnmarshalGroupContext(valid) = %v", err)
	}
	if _, err := UnmarshalGroupContext(append(append([]byte{}, raw...), 0xAA)); err == nil {
		t.Error("UnmarshalGroupContext accepted a trailing byte")
	}

	r := tls.NewReader(append(append([]byte{}, raw...), 0xAA))
	if _, err := UnmarshalGroupContextFromReader(r); err != nil {
		t.Fatalf("UnmarshalGroupContextFromReader: %v", err)
	}
	if r.Remaining() != 1 {
		t.Errorf("reader left %d bytes after the GroupContext, want 1", r.Remaining())
	}
}

func TestJoinFromWelcome_MissingInitKey(t *testing.T) {
	welcome, bob := newCipherSuiteTestWelcome(t, nil)
	bob.priv.InitKey = nil
	bob.priv.InitKeyRaw = nil

	_, err := joinCipherSuiteTestWelcome(t, welcome, bob.kp, bob.priv)
	if err == nil {
		t.Fatal("expected error for missing init key")
	}
	if !strings.Contains(err.Error(), "init key not set") {
		t.Errorf("err = %v, want init key not set", err)
	}
}

func TestJoinFromWelcome_MismatchedEncryptionKey(t *testing.T) {
	welcome, bob := newCipherSuiteTestWelcome(t, nil)
	bob.priv.EncryptionKeyRaw = bytes.Repeat([]byte{0xff}, 32)

	_, err := joinCipherSuiteTestWelcome(t, welcome, bob.kp, bob.priv)
	if err == nil {
		t.Fatal("expected error for mismatched encryption key")
	}
	if !strings.Contains(err.Error(), "raw and concrete disagree") {
		t.Errorf("err = %v, want raw and concrete disagree", err)
	}
}

func TestJoinFromWelcome_InitKeyFallback(t *testing.T) {
	welcome, bob := newCipherSuiteTestWelcome(t, nil)
	initBytes := bob.priv.InitKey.Bytes()

	// Drop the concrete init key and re-supply the same bytes as raw, so
	// InitKeyBytes resolves through the raw-only path.
	bob.priv.InitKey = nil
	bob.priv.InitKeyRaw = append([]byte(nil), initBytes...)

	bob.priv.EncryptionKey = nil
	bob.priv.EncryptionKeyRaw = nil

	g, err := joinCipherSuiteTestWelcome(t, welcome, bob.kp, bob.priv)
	if err != nil {
		t.Fatalf("JoinFromWelcome: %v", err)
	}
	if !bytes.Equal(g.MyLeafEncryptionKey(), initBytes) {
		t.Errorf("MyLeafEncryptionKey does not equal the InitKey bytes")
	}
}

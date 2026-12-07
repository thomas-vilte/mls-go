package extensions_test

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"testing"

	"github.com/thomas-vilte/mls-go/ciphersuite"
	"github.com/thomas-vilte/mls-go/credentials"
	"github.com/thomas-vilte/mls-go/extensions"
	"github.com/thomas-vilte/mls-go/group"
	"github.com/thomas-vilte/mls-go/keypackages"
	"github.com/thomas-vilte/mls-go/treesync"
)

// newRatchetTreeTestGroup returns a group of cs whose creator added members-1 members and then
// committed twice, so with more than one member the parents of the creator's path have keys.
func newRatchetTreeTestGroup(t *testing.T, cs ciphersuite.CipherSuite, members int) *group.Group {
	t.Helper()
	newKP := func(name string) (*keypackages.KeyPackage, *keypackages.KeyPackagePrivateKeys) {
		cred, _, err := credentials.GenerateCredentialWithKeyForCS([]byte(name), cs)
		if err != nil {
			t.Fatalf("GenerateCredentialWithKeyForCS: %v", err)
		}
		kp, priv, err := keypackages.Generate(cred, cs)
		if err != nil {
			t.Fatalf("keypackages.Generate: %v", err)
		}
		return kp, priv
	}
	creatorKP, creatorPriv := newKP("member-0")
	gid, err := group.NewGroupIDRandom()
	if err != nil {
		t.Fatalf("NewGroupIDRandom: %v", err)
	}
	g, err := group.NewGroup(gid, cs, creatorKP, creatorPriv)
	if err != nil {
		t.Fatalf("NewGroup: %v", err)
	}
	for i := 1; i < members; i++ {
		kp, _ := newKP(fmt.Sprintf("member-%d", i))
		if _, err := g.AddMember(kp); err != nil {
			t.Fatalf("AddMember: %v", err)
		}
	}
	sig := creatorPriv.GetSignaturePrivateKey()
	for range 2 {
		st, err := g.Commit(sig, sig.PublicKey(), nil)
		if err != nil {
			t.Fatalf("Commit: %v", err)
		}
		if err := g.MergeCommit(st); err != nil {
			t.Fatalf("MergeCommit: %v", err)
		}
	}
	return g
}

// TestRatchetTreeExtensionUsesTheRFCEncodingOfAGroupTree checks that the ratchet_tree extension
// codec writes and reads the RFC 9420 §12.4.3.3 encoding of a group's tree, keeping the leaf
// contents and the parent keys. The codec used to write its own layout, and its decoder dropped
// both.
func TestRatchetTreeExtensionUsesTheRFCEncodingOfAGroupTree(t *testing.T) {
	for _, cs := range []ciphersuite.CipherSuite{
		ciphersuite.MLS128DHKEMX25519,
		ciphersuite.MLS128DHKEMP256,
		ciphersuite.MLS256DHKEMP521AES256GCM,
	} {
		t.Run(fmt.Sprintf("suite %d", cs), func(t *testing.T) {
			g := newRatchetTreeTestGroup(t, cs, 3)
			rfcBytes := g.MarshalRatchetTreeRFC()
			want, err := treesync.UnmarshalTreeFromExtension(rfcBytes, cs)
			if err != nil {
				t.Fatalf("UnmarshalTreeFromExtension: %v", err)
			}
			want = want.ExpandToPowerOf2()

			if got := extensions.NewRatchetTreeExtension(want).Marshal(); !bytes.Equal(got, rfcBytes) {
				t.Errorf("Marshal is not the RFC encoding of the tree (%d bytes, want %d)", len(got), len(rfcBytes))
			}

			generic := &extensions.Extension{Type: extensions.ExtensionTypeRatchetTree, Data: rfcBytes}
			withSuite, err := extensions.FromExtensionWithCipherSuite(generic, cs)
			if err != nil {
				t.Fatalf("FromExtensionWithCipherSuite: %v", err)
			}
			inferred, err := extensions.FromExtension(generic)
			if err != nil {
				t.Fatalf("FromExtension: %v", err)
			}
			for name, ext := range map[string]*extensions.RatchetTreeExtension{"with the suite": withSuite, "inferred": inferred} {
				if !bytes.Equal(ext.Tree.TreeHash(), g.GroupContext().TreeHash) {
					t.Errorf("%s: the decoded tree has another tree hash", name)
				}
				leaf := ext.Tree.GetLeaf(0)
				if leaf == nil || leaf.LeafData == nil || !bytes.Equal(leaf.LeafData.EncryptionKey, want.GetLeaf(0).LeafData.EncryptionKey) {
					t.Errorf("%s: leaf 0 lost its LeafNode", name)
				}
				if ext.Tree.Nodes[ext.Tree.Root()].EncryptionKey == nil {
					t.Errorf("%s: the root lost its encryption_key", name)
				}
				if got := ext.Marshal(); !bytes.Equal(got, rfcBytes) {
					t.Errorf("%s: a decode and encode round trip changed the bytes", name)
				}
			}
		})
	}
}

// TestUnmarshalRatchetTreeExtensionInfersTheSuiteOfATreeWithoutParentKeys checks that the
// deprecated decoder, which infers the cipher suite, hashes a one-member P-521 tree with SHA-512.
// Such a tree has no parent keys, so only its leaf key tells the suite apart.
func TestUnmarshalRatchetTreeExtensionInfersTheSuiteOfATreeWithoutParentKeys(t *testing.T) {
	g := newRatchetTreeTestGroup(t, ciphersuite.MLS256DHKEMP521AES256GCM, 1)
	ext, err := extensions.UnmarshalRatchetTreeExtension(g.MarshalRatchetTreeRFC())
	if err != nil {
		t.Fatalf("UnmarshalRatchetTreeExtension: %v", err)
	}
	if !bytes.Equal(ext.Tree.TreeHash(), g.GroupContext().TreeHash) {
		t.Fatalf("tree hash %x, want %x", ext.Tree.TreeHash(), g.GroupContext().TreeHash)
	}
}

// TestUnmarshalRatchetTreeExtensionWithCipherSuiteParsesTheKeysOfThatSuite checks that the decoder
// that takes the cipher suite parses the parent keys with it, so a P-256 tree decodes as P-256 and
// is refused as X25519, and that empty data gives no tree.
func TestUnmarshalRatchetTreeExtensionWithCipherSuiteParsesTheKeysOfThatSuite(t *testing.T) {
	rfcBytes := newRatchetTreeTestGroup(t, ciphersuite.MLS128DHKEMP256, 3).MarshalRatchetTreeRFC()
	if _, err := extensions.UnmarshalRatchetTreeExtensionWithCipherSuite(rfcBytes, ciphersuite.MLS128DHKEMP256); err != nil {
		t.Fatalf("a P-256 tree was refused as P-256: %v", err)
	}
	if _, err := extensions.UnmarshalRatchetTreeExtensionWithCipherSuite(rfcBytes, ciphersuite.MLS128DHKEMX25519); err == nil {
		t.Fatal("P-256 parent keys were parsed as X25519 keys")
	}
	if ext, err := extensions.UnmarshalRatchetTreeExtensionWithCipherSuite(nil, ciphersuite.MLS128DHKEMP256); err != nil || ext.Tree != nil {
		t.Fatalf("empty data: got %v, %v, want an extension with no tree", ext, err)
	}
	if _, err := extensions.FromExtensionWithCipherSuite(&extensions.Extension{Type: extensions.ExtensionTypeApplicationID, Data: rfcBytes}, ciphersuite.MLS128DHKEMP256); err == nil {
		t.Fatal("FromExtensionWithCipherSuite accepted an extension of another type")
	}
}

// TestRatchetTreeExtensionMatchesTheTreeValidationVectors checks the codec against the trees of the
// tree-validation test vectors for every supported cipher suite: each one decodes to the tree hash
// of the vector, with and without the suite, and encodes back to the same bytes.
func TestRatchetTreeExtensionMatchesTheTreeValidationVectors(t *testing.T) {
	data, err := os.ReadFile("../testdata/mls-interop-testvectors/test-vectors/tree-validation.json")
	if err != nil {
		t.Fatalf("reading tree-validation.json: %v", err)
	}
	var vectors []struct {
		CipherSuite uint16   `json:"cipher_suite"`
		Tree        string   `json:"tree"`
		TreeHashes  []string `json:"tree_hashes"`
	}
	if err := json.Unmarshal(data, &vectors); err != nil {
		t.Fatalf("parsing tree-validation.json: %v", err)
	}

	tested := 0
	for i, v := range vectors {
		cs := ciphersuite.CipherSuite(v.CipherSuite)
		if !cs.IsSupported() {
			continue
		}
		tested++
		t.Run(fmt.Sprintf("vector %d suite %d", i, cs), func(t *testing.T) {
			treeBytes, err := hex.DecodeString(v.Tree)
			if err != nil {
				t.Fatalf("decoding tree: %v", err)
			}
			rootHash, err := hex.DecodeString(v.TreeHashes[len(v.TreeHashes)/2])
			if err != nil {
				t.Fatalf("decoding tree hash: %v", err)
			}

			withSuite, err := extensions.UnmarshalRatchetTreeExtensionWithCipherSuite(treeBytes, cs)
			if err != nil {
				t.Fatalf("UnmarshalRatchetTreeExtensionWithCipherSuite: %v", err)
			}
			inferred, err := extensions.UnmarshalRatchetTreeExtension(treeBytes)
			if err != nil {
				t.Fatalf("UnmarshalRatchetTreeExtension: %v", err)
			}
			for name, ext := range map[string]*extensions.RatchetTreeExtension{"with the suite": withSuite, "inferred": inferred} {
				if got := len(ext.Tree.Nodes); got != len(v.TreeHashes) {
					t.Errorf("%s: %d nodes, want %d", name, got, len(v.TreeHashes))
				}
				if got := ext.Tree.TreeHash(); !bytes.Equal(got, rootHash) {
					t.Errorf("%s: tree hash %x, want %x", name, got, rootHash)
				}
				if got := ext.Marshal(); !bytes.Equal(got, treeBytes) {
					t.Errorf("%s: Marshal does not give back the bytes of the vector", name)
				}
			}
		})
	}
	if tested == 0 {
		t.Fatal("no vector with a supported cipher suite")
	}
}

// TestUnmarshalRatchetTreeExtensionRefusesATruncatedVector checks that both decoders refuse a
// ratchet_tree whose node vector ends before its length.
func TestUnmarshalRatchetTreeExtensionRefusesATruncatedVector(t *testing.T) {
	data := []byte{1}
	for name, decode := range map[string]func([]byte) (*extensions.RatchetTreeExtension, error){
		"inferred": extensions.UnmarshalRatchetTreeExtension,
		"explicit": func(data []byte) (*extensions.RatchetTreeExtension, error) {
			return extensions.UnmarshalRatchetTreeExtensionWithCipherSuite(data, ciphersuite.MLS128DHKEMX25519)
		},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := decode(data)
			if err == nil || got != nil {
				t.Fatal("a truncated ratchet_tree vector was accepted")
			}
		})
	}
}

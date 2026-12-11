package group

import (
	"bytes"
	"crypto/ecdh"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"testing"

	"github.com/thomas-vilte/mls-go/ciphersuite"
	"github.com/thomas-vilte/mls-go/framing"
	"github.com/thomas-vilte/mls-go/keypackages"
)

type passiveClientCommitVector struct {
	CipherSuite               int     `json:"cipher_suite"`
	KeyPackage                string  `json:"key_package"`
	SignaturePriv             string  `json:"signature_priv"`
	EncryptionPriv            string  `json:"encryption_priv"`
	InitPriv                  string  `json:"init_priv"`
	Welcome                   string  `json:"welcome"`
	RatchetTree               *string `json:"ratchet_tree"`
	InitialEpochAuthenticator string  `json:"initial_epoch_authenticator"`
	ExternalPsks              []struct {
		PskID string `json:"psk_id"`
		Psk   string `json:"psk"`
	} `json:"external_psks"`
	Epochs []struct {
		Proposals          []string `json:"proposals"`
		Commit             string   `json:"commit"`
		EpochAuthenticator string   `json:"epoch_authenticator"`
	} `json:"epochs"`
}

func TestPassiveClientHandlingCommitVectors(t *testing.T) {
	data, err := os.ReadFile("../testdata/mls-interop-testvectors/test-vectors/passive-client-handling-commit.json")
	if err != nil {
		t.Fatalf("reading test vectors: %v", err)
	}

	var vecs []passiveClientCommitVector
	if err := json.Unmarshal(data, &vecs); err != nil {
		t.Fatalf("unmarshaling test vectors: %v", err)
	}

	tested := 0
	for i, v := range vecs {
		cs := ciphersuite.CipherSuite(v.CipherSuite)
		if !cs.IsSupported() {
			continue
		}
		t.Run(fmt.Sprintf("vector-%d", i), func(t *testing.T) {
			runPassiveClientCommitVector(t, &v)
		})
		tested++
	}
	if tested == 0 {
		t.Fatal("no supported cipher suite vectors found")
	}
}

func runPassiveClientCommitVector(t *testing.T, v *passiveClientCommitVector) {
	t.Helper()

	// Parse key_package (MLSMessage-wrapped: skip 4-byte header)
	kpData := mustDecodeHex(t, v.KeyPackage)
	kp, err := keypackages.UnmarshalKeyPackage(kpData[4:])
	if err != nil {
		t.Fatalf("UnmarshalKeyPackage: %v", err)
	}

	// Build private keys
	cs := ciphersuite.CipherSuite(v.CipherSuite)
	var curve ecdh.Curve
	switch cs {
	case ciphersuite.MLS128DHKEMX25519, ciphersuite.MLS128DHKEMX25519ChaCha20:
		curve = ecdh.X25519()
	case ciphersuite.MLS256DHKEMP521AES256GCM:
		curve = ecdh.P521()
	default:
		curve = ecdh.P256()
	}

	initPrivBytes := padECDHPrivKey(curve, mustDecodeHex(t, v.InitPriv))
	initPrivKey, err := curve.NewPrivateKey(initPrivBytes)
	if err != nil {
		t.Fatalf("init_priv: %v", err)
	}

	encPrivBytes := padECDHPrivKey(curve, mustDecodeHex(t, v.EncryptionPriv))
	encPrivKey, err := curve.NewPrivateKey(encPrivBytes)
	if err != nil {
		t.Fatalf("encryption_priv: %v", err)
	}

	privKeys := &keypackages.KeyPackagePrivateKeys{
		InitKey:       initPrivKey,
		EncryptionKey: encPrivKey,
	}

	// Build external PSK map
	psks := make(map[string][]byte)
	for _, p := range v.ExternalPsks {
		id := mustDecodeHex(t, p.PskID)
		psk := mustDecodeHex(t, p.Psk)
		psks[string(id)] = psk
	}

	// Parse welcome (MLSMessage-wrapped: skip 4-byte header)
	welcomeData := mustDecodeHex(t, v.Welcome)
	welcome, err := UnmarshalWelcome(welcomeData[4:])
	if err != nil {
		t.Fatalf("UnmarshalWelcome: %v", err)
	}

	// Join
	group, err := JoinFromWelcome(welcome, kp, privKeys, psks)
	if err != nil {
		t.Fatalf("JoinFromWelcome: %v", err)
	}

	// Verify initial epoch authenticator
	wantInitEA := mustDecodeHex(t, v.InitialEpochAuthenticator)
	if !bytes.Equal(group.EpochAuthenticator(), wantInitEA) {
		t.Fatalf("initial_epoch_authenticator sametch:\n  got  %x\n  want %x",
			group.EpochAuthenticator(), wantInitEA)
	}

	// Process each epoch
	for epochIdx, epoch := range v.Epochs {
		// Process proposals first
		for propIdx, propHex := range epoch.Proposals {
			propBytes := mustDecodeHex(t, propHex)
			msg, err := framing.UnmarshalMLSMessage(propBytes)
			if err != nil {
				t.Fatalf("epoch %d proposal %d: UnmarshalMLSMessage: %v", epochIdx, propIdx, err)
			}
			if pm, ok := msg.AsPublic(); ok {
				if err := group.ProcessPublicMessage(pm); err != nil {
					t.Fatalf("epoch %d proposal %d: ProcessPublicMessage: %v", epochIdx, propIdx, err)
				}
			}
			// Private proposals are skipped (can't decrypt without sender data key)
		}

		// Process commit
		commitBytes := mustDecodeHex(t, epoch.Commit)
		msg, err := framing.UnmarshalMLSMessage(commitBytes)
		if err != nil {
			t.Fatalf("epoch %d: UnmarshalMLSMessage(commit): %v", epochIdx, err)
		}

		if pm, ok := msg.AsPublic(); ok {
			if err := group.ProcessPublicMessage(pm); err != nil {
				t.Fatalf("epoch %d: ProcessPublicMessage(commit): %v", epochIdx, err)
			}
		} else {
			t.Fatalf("epoch %d: expected PublicMessage commit, got wire_format=%d", epochIdx, msg.WireFormat())
		}

		// Verify epoch authenticator
		wantEA := mustDecodeHex(t, epoch.EpochAuthenticator)
		if !bytes.Equal(group.EpochAuthenticator(), wantEA) {
			t.Fatalf("epoch %d: epoch_authenticator sametch:\n  got  %x\n  want %x",
				epochIdx, group.EpochAuthenticator(), wantEA)
		}
	}
}

func mustDecodeHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("hex decode: %v", err)
	}
	return b
}

// padECDHPrivKey left-pads a private key scalar to the curve's required size.
// Some test vectors omit leading zero bytes from P521 scalars (65 bytes instead of 66).
func padECDHPrivKey(curve ecdh.Curve, key []byte) []byte {
	if curve == ecdh.P521() && len(key) < 66 {
		padded := make([]byte, 66)
		copy(padded[66-len(key):], key)
		return padded
	}
	return key
}

// TestPassiveClientRandomVectors checks that a passive client follows the official passive-client-random
// vector (mlswg/mls-implementations, test-vectors/passive-client-random.json). It shares the schema of
// passive-client-handling-commit.json, so it reuses the same runner.
func TestPassiveClientRandomVectors(t *testing.T) {
	data, err := os.ReadFile("../testdata/mls-interop-testvectors/test-vectors/passive-client-random.json")
	if err != nil {
		t.Fatalf("reading test vectors: %v", err)
	}

	var vecs []passiveClientCommitVector
	if err := json.Unmarshal(data, &vecs); err != nil {
		t.Fatalf("unmarshaling test vectors: %v", err)
	}

	tested := 0
	for i, v := range vecs {
		cs := ciphersuite.CipherSuite(v.CipherSuite)
		if !cs.IsSupported() {
			continue
		}
		t.Run(fmt.Sprintf("vector-%d", i), func(t *testing.T) {
			runPassiveClientCommitVector(t, &v)
		})
		tested++
	}
	if tested == 0 {
		t.Fatal("no supported cipher suite vectors found")
	}
}

type passiveClientExternalPsk struct {
	PskID string `json:"psk_id"`
	Psk   string `json:"psk"`
}

type passiveClientWelcomeVector struct {
	CipherSuite               uint16                     `json:"cipher_suite"`
	ExternalPsks              []passiveClientExternalPsk `json:"external_psks"`
	KeyPackage                string                     `json:"key_package"`
	InitPriv                  string                     `json:"init_priv"`
	Welcome                   string                     `json:"welcome"`
	RatchetTree               string                     `json:"ratchet_tree"`
	InitialEpochAuthenticator string                     `json:"initial_epoch_authenticator"`
}

func TestPassiveClientWelcomeVectors(t *testing.T) {
	data, err := os.ReadFile("../testdata/mls-interop-testvectors/test-vectors/passive-client-welcome.json")
	if err != nil {
		t.Skipf("passive-client-welcome.json not found: %v", err)
	}

	var vectors []passiveClientWelcomeVector
	if err := json.Unmarshal(data, &vectors); err != nil {
		t.Fatalf("parse passive-client-welcome.json: %v", err)
	}

	for i, v := range vectors {
		cs := ciphersuite.CipherSuite(v.CipherSuite)
		if !cs.IsSupported() {
			continue
		}

		t.Run(fmt.Sprintf("vector-%d", i), func(t *testing.T) {
			kpData := mustDecodeHexBytes(t, v.KeyPackage)
			if len(kpData) < 4 {
				t.Fatalf("key_package MLSMessage too short: %d", len(kpData))
			}
			kp, err := keypackages.UnmarshalKeyPackage(kpData[4:])
			if err != nil {
				t.Fatalf("UnmarshalKeyPackage: %v", err)
			}

			initPrivRaw := mustDecodeHexBytes(t, v.InitPriv)
			var curve ecdh.Curve
			switch cs {
			case ciphersuite.MLS128DHKEMX25519, ciphersuite.MLS128DHKEMX25519ChaCha20:
				curve = ecdh.X25519()
			case ciphersuite.MLS256DHKEMP521AES256GCM:
				curve = ecdh.P521()
			default:
				curve = ecdh.P256()
			}
			initPrivBytes := padECDHPrivKey(curve, initPrivRaw)
			var initPrivKey *ecdh.PrivateKey
			initPrivKey, err = curve.NewPrivateKey(initPrivBytes)
			if err != nil {
				t.Fatalf("parse init_priv: %v", err)
			}
			privKeys := &keypackages.KeyPackagePrivateKeys{InitKey: initPrivKey}

			welcomeData := mustDecodeHexBytes(t, v.Welcome)
			if len(welcomeData) < 4 {
				t.Fatalf("welcome MLSMessage too short: %d", len(welcomeData))
			}
			welcome, err := UnmarshalWelcome(welcomeData[4:])
			if err != nil {
				t.Fatalf("UnmarshalWelcome: %v", err)
			}

			externalPsks := make(map[string][]byte, len(v.ExternalPsks))
			for _, psk := range v.ExternalPsks {
				pskID := mustDecodeHexBytes(t, psk.PskID)
				pskBytes := mustDecodeHexBytes(t, psk.Psk)
				externalPsks[string(pskID)] = pskBytes
			}

			var opts []JoinOption
			if v.RatchetTree != "" {
				opts = append(opts, WithExternalRatchetTree(mustDecodeHexBytes(t, v.RatchetTree)))
			}
			group, err := JoinFromWelcomeWithOptions(t.Context(), welcome, kp, privKeys, externalPsks, opts...)
			if err != nil {
				t.Fatalf("JoinFromWelcome: %v", err)
			}
			if group == nil {
				t.Fatal("expected non-nil group")
			}

			wantAuth := mustDecodeHexBytes(t, v.InitialEpochAuthenticator)
			gotAuth := group.EpochAuthenticator()
			if !ciphersuite.EqualCT(gotAuth, wantAuth) {
				t.Fatalf("initial_epoch_authenticator sametch\n  got  %x\n  want %x", gotAuth, wantAuth)
			}
		})
	}
}

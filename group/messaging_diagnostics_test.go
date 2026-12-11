//go:build diagnostics

package group

import (
	"bytes"
	"encoding/json"
	"errors"
	"testing"

	"github.com/thomas-vilte/mls-go/ciphersuite"
	"github.com/thomas-vilte/mls-go/framing"
	"github.com/thomas-vilte/mls-go/internal/tls"
	"github.com/thomas-vilte/mls-go/keypackages"
	"github.com/thomas-vilte/mls-go/secrettree"
)

// forgeFromFreshTree seals a message from a fresh secret tree built from the epoch's encryption secret. The
// forger's tree is not the receiver's tree: sealPrivateMessage seals with the receiver's own tree, and
// framing.Encrypt advances that tree's sequence number, which would be counted as a change by a
// rejected forgery.
func forgeFromFreshTree(t *testing.T, g *Group, sigKey *ciphersuite.SignaturePrivateKey, leaf uint32, body framing.FramedContentBody) *framing.PrivateMessage {
	t.Helper()
	tree, err := secrettree.NewTree(g.epochSecrets.EncryptionSecret, g.ratchetTree.NumLeaves, g.cipherSuite)
	if err != nil {
		t.Fatalf("secrettree.NewTree: %v", err)
	}
	pm, err := framing.Encrypt(framing.EncryptParams{
		Content: framing.FramedContent{
			GroupID:           g.groupID.AsSlice(),
			Epoch:             g.epoch.AsUint64(),
			Sender:            framing.Sender{Type: framing.SenderTypeMember, LeafIndex: leaf},
			AuthenticatedData: []byte{},
			Body:              body,
		},
		SenderLeafIndex:  leaf,
		CipherSuite:      g.cipherSuite,
		SenderDataSecret: g.epochSecrets.SenderDataSecret,
		SecretTree:       tree,
		SigKey:           sigKey,
		GroupContext:     g.groupContext.Marshal(),
	})
	if err != nil {
		t.Fatalf("framing.Encrypt: %v", err)
	}
	return pm
}

// TestForgedMessageFailsOnSignature checks the reason of the rejection. The forged application message is
// sealed with Bob's key but names Alice's leaf, so it has a valid AEAD and an invalid signature.
// TestForgedSignatureDoesNotConsumeGeneration asserts only err != nil, which any failure would satisfy.
func TestForgedMessageFailsOnSignature(t *testing.T) {
	aliceGroup, bobGroup, alice, bob := makeTwoMemberGroups(t)
	m0, err := aliceGroup.SendMessage([]byte("diagnostics m0"), alice.sigPriv)
	if err != nil {
		t.Fatalf("alice SendMessage: %v", err)
	}
	forged := forgeFromFreshTree(t, bobGroup, bob.sigPriv, uint32(aliceGroup.ownLeafIndex), framing.ApplicationData{Data: []byte("forged")})

	_, _, _, err = bobGroup.ReceiveApplicationMessage(forged)
	var sigErr *ErrInvalidSignature
	if !errors.As(err, &sigErr) {
		t.Fatalf("forged message rejected for another reason: err = %v, want *ErrInvalidSignature", err)
	}

	got, _, _, err := bobGroup.ReceiveApplicationMessage(m0)
	if err != nil {
		t.Fatalf("honest generation 0 refused after the forged one: %v", err)
	}
	if !bytes.Equal(got, []byte("diagnostics m0")) {
		t.Fatalf("plaintext = %q, want %q", got, "diagnostics m0")
	}
}

// leafMark holds the ratchet position of one leaf in the serialized secret tree.
type leafMark struct {
	Generation     uint32 `json:"generation"`
	SequenceNumber uint64 `json:"sequence_number"`
}

// ratchetDelta lists the differences between two serialized states that matter for the ratchet and the
// replay record. Top-level fields and secret-tree fields other than leaf_states must be byte-identical. A
// leaf entry that already existed must not move. A leaf entry created by the rejection is allowed only at
// generation 0 and sequence number 0, which is the lazy cache of LeafForIndex.
func ratchetDelta(t *testing.T, before, after []byte) []string {
	t.Helper()
	var a, b map[string]json.RawMessage
	if err := json.Unmarshal(before, &a); err != nil {
		t.Fatalf("state before: %v", err)
	}
	if err := json.Unmarshal(after, &b); err != nil {
		t.Fatalf("state after: %v", err)
	}
	var out []string
	for k := range a {
		if k != "secret_tree" && !bytes.Equal(a[k], b[k]) {
			out = append(out, k)
		}
	}
	var sa, sb map[string]json.RawMessage
	if err := json.Unmarshal(a["secret_tree"], &sa); err != nil {
		t.Fatalf("secret_tree before: %v", err)
	}
	if err := json.Unmarshal(b["secret_tree"], &sb); err != nil {
		t.Fatalf("secret_tree after: %v", err)
	}
	for k := range sa {
		if k != "leaf_states" && !bytes.Equal(sa[k], sb[k]) {
			out = append(out, "secret_tree."+k)
		}
	}
	var la, lb map[string]leafMark
	if sa["leaf_states"] != nil {
		if err := json.Unmarshal(sa["leaf_states"], &la); err != nil {
			t.Fatalf("leaf_states before: %v", err)
		}
	}
	if sb["leaf_states"] != nil {
		if err := json.Unmarshal(sb["leaf_states"], &lb); err != nil {
			t.Fatalf("leaf_states after: %v", err)
		}
	}
	for leaf, mark := range la {
		if lb[leaf] != mark {
			out = append(out, "leaf "+leaf+" moved")
		}
	}
	for leaf, mark := range lb {
		if _, existed := la[leaf]; !existed && (mark.Generation != 0 || mark.SequenceNumber != 0) {
			out = append(out, "leaf "+leaf+" created at a non-initial position")
		}
	}
	return out
}

// TestRejectedForgeryLeavesRatchetAndReplayRecordUnchanged checks the claim in the
// framing.Decrypt comment ("a message that fails authentication changes neither the replay record nor the
// ratchet") against the serialized state of Bob, the receiver.
func TestRejectedForgeryLeavesRatchetAndReplayRecordUnchanged(t *testing.T) {
	aliceGroup, bobGroup, alice, bob := makeTwoMemberGroups(t)
	m0, err := aliceGroup.SendMessage([]byte("diagnostics state"), alice.sigPriv)
	if err != nil {
		t.Fatalf("alice SendMessage: %v", err)
	}

	before, err := bobGroup.MarshalState()
	if err != nil {
		t.Fatalf("MarshalState before forgery: %v", err)
	}
	forged := forgeFromFreshTree(t, bobGroup, bob.sigPriv, uint32(aliceGroup.ownLeafIndex), framing.ApplicationData{Data: []byte("forged")})
	if _, _, _, err := bobGroup.ReceiveApplicationMessage(forged); err == nil {
		t.Fatal("forged message was accepted")
	}
	after, err := bobGroup.MarshalState()
	if err != nil {
		t.Fatalf("MarshalState after forgery: %v", err)
	}
	if delta := ratchetDelta(t, before, after); len(delta) > 0 {
		t.Fatalf("a rejected forgery changed the ratchet or replay record: %v", delta)
	}

	if _, _, _, err := bobGroup.ReceiveApplicationMessage(m0); err != nil {
		t.Fatalf("honest generation 0 refused: %v", err)
	}
}

// TestWrongSenderIndexIsRefusedWithoutConsumingGeneration checks that ReceiveMessage, called with the wrong
// sender index, refuses the honest message without consuming its generation, and accepts it with the right
// index. The ratchet comes from the sender data of the message, but the signature key comes from the
// caller's index.
func TestWrongSenderIndexIsRefusedWithoutConsumingGeneration(t *testing.T) {
	aliceGroup, bobGroup, alice, _ := makeTwoMemberGroups(t)
	pm, err := aliceGroup.SendMessage([]byte("diagnostics index"), alice.sigPriv)
	if err != nil {
		t.Fatalf("alice SendMessage: %v", err)
	}

	wrong := bobGroup.ownLeafIndex
	if wrong == aliceGroup.ownLeafIndex {
		t.Fatal("SETUP: test needs two distinct leaves")
	}
	if _, err := bobGroup.ReceiveMessage(pm, wrong); err == nil {
		t.Fatal("message accepted with another member's leaf index as the sender")
	}

	got, err := bobGroup.ReceiveMessage(pm, aliceGroup.ownLeafIndex)
	if err != nil {
		t.Fatalf("honest message refused after the wrong-index attempt: %v", err)
	}
	if !bytes.Equal(got, []byte("diagnostics index")) {
		t.Fatalf("plaintext = %q, want %q", got, "diagnostics index")
	}
}

// Additional diagnostics for the parsers of the group package.

// encodeDiagnosticGroupSecrets encodes GroupSecrets with a joiner_secret, an optional<PathSecret> with the
// given presence octet and an empty psks<V>.
func encodeDiagnosticGroupSecrets(presence uint8, withPath bool) []byte {
	w := tls.NewWriter()
	w.WriteVLBytes(bytes.Repeat([]byte{0x11}, 32))
	w.WriteUint8(presence)
	if withPath {
		w.WriteVLBytes(bytes.Repeat([]byte{0x22}, 32))
	}
	w.WriteVLBytes(nil)
	return w.Bytes()
}

// TestGroupSecretsPresenceOctetOutOfRange checks that a presence octet other than 0 or 1 is refused as
// malformed instead of being read as absent (RFC 9420 §2.1.1).
func TestGroupSecretsPresenceOctetOutOfRange(t *testing.T) {
	if _, err := UnmarshalGroupSecrets(encodeDiagnosticGroupSecrets(0, false)); err != nil {
		t.Fatalf("control presence=0: %v", err)
	}
	if _, err := UnmarshalGroupSecrets(encodeDiagnosticGroupSecrets(1, true)); err != nil {
		t.Fatalf("control presence=1: %v", err)
	}
	if _, err := UnmarshalGroupSecrets(encodeDiagnosticGroupSecrets(2, false)); err == nil {
		t.Errorf("UnmarshalGroupSecrets accepted optional<PathSecret> presence octet 2 (RFC 9420 §2.1.1 requires rejection)")
	}
}

// TestTopLevelParsersRejectTrailingBytes checks that the top-level parsers of the group package refuse bytes
// after the structure.
func TestTopLevelParsersRejectTrailingBytes(t *testing.T) {
	tail := []byte{0xDE, 0xAD, 0xBE, 0xEF}
	gc := &GroupContext{
		Version:                 keypackages.MLS10,
		CipherSuite:             ciphersuite.MLS128DHKEMP256,
		GroupID:                 NewGroupID([]byte("parse-group")),
		Epoch:                   NewGroupEpoch(3),
		TreeHash:                bytes.Repeat([]byte{0x33}, 32),
		ConfirmedTranscriptHash: bytes.Repeat([]byte{0x44}, 32),
	}
	removeWriter := tls.NewWriter()
	removeWriter.WriteUint16(uint16(ProposalTypeRemove))
	removeWriter.WriteUint32(1)

	cases := []struct {
		name  string
		data  []byte
		parse func([]byte) error
	}{
		{"UnmarshalProposal(remove)", removeWriter.Bytes(), func(b []byte) error {
			_, err := UnmarshalProposal(b)
			return err
		}},
		{"UnmarshalGroupContext", gc.Marshal(), func(b []byte) error {
			_, err := UnmarshalGroupContext(b)
			return err
		}},
		{"UnmarshalCommit(control, ya rechazaba)", []byte{0x00, 0x00}, func(b []byte) error {
			_, err := UnmarshalCommit(b)
			return err
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if err := c.parse(c.data); err != nil {
				t.Fatalf("control: parse(valid) = %v", err)
			}
			withTail := append(append([]byte{}, c.data...), tail...)
			if err := c.parse(withTail); err == nil {
				t.Errorf("%s accepted 4 trailing bytes", c.name)
			}
		})
	}
}

// TestWelcomeRejectsTruncatedSecretEntry checks that a Welcome whose secrets list ends in a truncated entry is
// an error instead of a shorter list.
func TestWelcomeRejectsTruncatedSecretEntry(t *testing.T) {
	entries := tls.NewWriter()
	// A complete entry: new_member, kem_output, ciphertext.
	entries.WriteVLBytes([]byte{0xA1, 0xA2})
	entries.WriteVLBytes([]byte{0xB1})
	entries.WriteVLBytes([]byte{0xC1})
	// A truncated entry: new_member only.
	entries.WriteVLBytes([]byte{0xA3})

	w := tls.NewWriter()
	w.WriteUint16(uint16(ciphersuite.MLS128DHKEMP256))
	w.WriteVLBytes(entries.Bytes())
	w.WriteVLBytes([]byte{0x01})

	if _, err := UnmarshalWelcome(w.Bytes()); err == nil {
		t.Errorf("UnmarshalWelcome accepted a secrets vector whose last entry is truncated")
	}
}

// TestGroupSecretsRejectsReservedAndUndefinedPSKTypes checks that a reserved (0) or undefined PSKType is not
// read as an external PSK (RFC 9420 §8.4).
func TestGroupSecretsRejectsReservedAndUndefinedPSKTypes(t *testing.T) {
	build := func(pskType uint8) []byte {
		psk := tls.NewWriter()
		psk.WriteUint8(pskType)
		psk.WriteVLBytes([]byte{0xAB})
		psk.WriteVLBytes([]byte{0xCD})
		w := tls.NewWriter()
		w.WriteVLBytes(bytes.Repeat([]byte{0x11}, 32))
		w.WriteUint8(0)
		w.WriteVLBytes(psk.Bytes())
		return w.Bytes()
	}
	if _, err := UnmarshalGroupSecrets(build(1)); err != nil {
		t.Fatalf("control psktype=external: %v", err)
	}
	for _, ty := range []uint8{0, 3, 7} {
		if _, err := UnmarshalGroupSecrets(build(ty)); err == nil {
			t.Errorf("UnmarshalGroupSecrets accepted psktype %d (RFC 9420 §8.4 defines only reserved, external and resumption)", ty)
		}
	}
}

package group

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"slices"
	"testing"

	"github.com/thomas-vilte/mls-go/ciphersuite"
	"github.com/thomas-vilte/mls-go/framing"
	"github.com/thomas-vilte/mls-go/internal/tls"
)

// TestRegisteredDecodersFindBodyBoundary checks the body boundary of unauthenticated messages through the
// decoders that this package registers in framing_registration.go.
func TestRegisteredDecodersFindBodyBoundary(t *testing.T) {
	t.Cleanup(func() {
		framing.RegisterRawBodyDecoders(decodeProposalBodyLength, decodeCommitBodyLength)
	})

	t.Run("InvalidCommitBodyBoundedCalls", func(t *testing.T) {
		for _, n := range []int{256, 1024, 4096} {
			calls, decoded := 0, 0
			framing.RegisterRawBodyDecoders(
				countingBodyDecoder(decodeProposalBodyLength, &calls, &decoded),
				countingBodyDecoder(decodeCommitBodyLength, &calls, &decoded),
			)
			junk := bytes.Repeat([]byte{0xFF}, n) // 0xFF is an invalid MLS varint prefix
			if _, err := framing.UnmarshalPublicMessage(commitPublicMessageWithoutTail(junk)); err == nil {
				t.Fatalf("n=%d: expected an error for an invalid commit body", n)
			}
			if calls > 2 || decoded > 2*n {
				t.Errorf("n=%d: decoder calls=%d bytes=%d, want at most 2 calls and %d bytes", n, calls, decoded, 2*n)
			}
		}
	})

	t.Run("ValidCommitVectorsDecodeOnce", func(t *testing.T) {
		// Control: every valid message of the passive-client commit vectors must
		// still decode with a single decoder call and a body that re-parses exactly.
		data, err := os.ReadFile("../testdata/mls-interop-testvectors/test-vectors/passive-client-handling-commit.json")
		if err != nil {
			t.Fatalf("reading vectors: %v", err)
		}
		var vecs []passiveClientCommitVector
		if err := json.Unmarshal(data, &vecs); err != nil {
			t.Fatalf("parsing vectors: %v", err)
		}

		calls, decoded := 0, 0
		framing.RegisterRawBodyDecoders(
			countingBodyDecoder(decodeProposalBodyLength, &calls, &decoded),
			countingBodyDecoder(decodeCommitBodyLength, &calls, &decoded),
		)

		checked := 0
		for vi := range vecs {
			// Same filter as TestPassiveClientHandlingCommitVectors: unsupported
			// cipher suites are not exercised by this implementation.
			if !ciphersuite.CipherSuite(vecs[vi].CipherSuite).IsSupported() {
				continue
			}
			for _, epoch := range vecs[vi].Epochs {
				messages := append(append([]string{}, epoch.Proposals...), epoch.Commit)
				for _, h := range messages {
					raw := mustDecodeHex(t, h)
					calls = 0
					msg, err := framing.UnmarshalMLSMessage(raw)
					if err != nil {
						t.Fatalf("vector %d: UnmarshalMLSMessage: %v", vi, err)
					}
					if calls != 1 {
						t.Fatalf("vector %d: valid message decoded with %d decoder calls, want 1", vi, calls)
					}
					if msg.PublicMessage == nil {
						t.Fatalf("vector %d: expected a PublicMessage, got wire_format=%d", vi, msg.WireFormat())
					}
					switch body := msg.PublicMessage.Content.Body.(type) {
					case framing.CommitBody:
						if _, err := UnmarshalCommit(body.Data); err != nil {
							t.Fatalf("vector %d: commit body does not re-parse exactly: %v", vi, err)
						}
					case framing.ProposalBody:
						if _, err := UnmarshalProposal(body.Data); err != nil {
							t.Fatalf("vector %d: proposal body does not re-parse: %v", vi, err)
						}
					default:
						t.Fatalf("vector %d: unexpected body type %T", vi, body)
					}
					checked++
				}
			}
		}
		if checked == 0 {
			t.Fatal("no vector messages were checked")
		}
	})
}

// countingBodyDecoder wraps a raw body decoder and records its calls and input bytes.
func countingBodyDecoder(next func([]byte) (int, error), calls, decoded *int) func([]byte) (int, error) {
	return func(data []byte) (int, error) {
		*calls++
		*decoded += len(data)
		return next(data)
	}
}

// commitPublicMessageWithoutTail wraps body in a PublicMessage header for a commit sent by
// member leaf 0. No auth tail follows body, so the body boundary has to be found
// from the bytes after the header alone.
func commitPublicMessageWithoutTail(body []byte) []byte {
	w := tls.NewWriter()
	w.WriteUint16(uint16(framing.WireFormatPublicMessage))
	w.WriteVLBytes([]byte("boundary-group")) // group_id
	w.WriteUint64(1)                         // epoch
	w.WriteUint8(uint8(framing.SenderTypeMember))
	w.WriteUint32(0)    // leaf_index
	w.WriteVLBytes(nil) // authenticated_data
	w.WriteUint8(uint8(framing.ContentTypeCommit))
	w.WriteRaw(body)
	return w.Bytes()
}

// splitTestMessages returns proposals in PublicMessages: an Add and a Remove of an external sender, and an Add and a
// Remove of a member, which carry a membership_tag.
func splitTestMessages(t testing.TB) [][]byte {
	t.Helper()
	g, memberSig, extSig := newGroupWithExternalSender(t)
	messages := [][]byte{
		framing.NewMLSMessagePublic(externalSenderProposalMessage(t, g, extSig, addProposalForNewMember(t, g))).Marshal(),
		framing.NewMLSMessagePublic(externalSenderProposalMessage(t, g, extSig, NewRemoveProposal(0))).Marshal(),
	}
	for _, p := range []*Proposal{addProposalForNewMember(t, g), NewRemoveProposal(0)} {
		message, err := g.SignProposalAsPublicMessage(p, memberSig)
		if err != nil {
			t.Fatalf("SignProposalAsPublicMessage: %v", err)
		}
		messages = append(messages, message)
	}
	return messages
}

// TestSplitProposalMessages checks that a list of proposal messages is split into the bytes of each message, and
// that UnmarshalMLSMessage takes each of them but not the list.
func TestSplitProposalMessages(t *testing.T) {
	m := splitTestMessages(t)
	extAdd, extRemove, memberAdd, memberRemove := m[0], m[1], m[2], m[3]
	update := splitTestPublicMessage(framing.ProposalBody{
		Data: ProposalMarshal(NewUpdateProposal(newTestUser(t, "updated").kp.LeafNode)),
	}).Marshal()

	for _, tc := range []struct {
		name     string
		messages [][]byte
	}{
		{"empty list", nil},
		{"external add", [][]byte{extAdd}},
		{"external remove", [][]byte{extRemove}},
		{"member add", [][]byte{memberAdd}},
		{"external add and remove", [][]byte{extAdd, extRemove}},
		{"member remove and add", [][]byte{memberRemove, memberAdd}},
		{"update and remove", [][]byte{update, memberRemove}},
		{"three of both senders", [][]byte{extRemove, memberAdd, extAdd}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			list := bytes.Join(tc.messages, nil)
			got, err := framing.SplitProposalMessages(list)
			if err != nil {
				t.Fatalf("SplitProposalMessages: %v", err)
			}
			if !slices.EqualFunc(got, tc.messages, bytes.Equal) {
				t.Fatalf("SplitProposalMessages = %x, want %x", got, tc.messages)
			}
			for i, message := range got {
				if _, err := framing.UnmarshalMLSMessage(message); err != nil {
					t.Errorf("UnmarshalMLSMessage(message %d): %v", i, err)
				}
			}
			if len(got) > 1 {
				if _, err := framing.UnmarshalMLSMessage(list); err == nil {
					t.Error("UnmarshalMLSMessage took a list of messages as one")
				}
				// Appending to a message must not write over the next one.
				_ = append(got[0], 0xFF)
				if !bytes.Equal(got[1], tc.messages[1]) {
					t.Error("append to the first message changed the second")
				}
			}
		})
	}
}

// TestSplitProposalMessagesRefusesTheWholeList checks that one bad entry after a good one gives an error and no
// messages.
func TestSplitProposalMessagesRefusesTheWholeList(t *testing.T) {
	m := splitTestMessages(t)
	extAdd, memberRemove := m[0], m[3]

	commit := splitTestPublicMessage(framing.CommitBody{Data: []byte{0x00, 0x00}}) // no proposals, no path
	commit.PublicMessage.Auth.ConfirmationTag = []byte("tag")
	unknownProposal := splitTestPublicMessage(framing.ProposalBody{Data: []byte{0xFF, 0x01, 0x00}})
	user := newTestUser(t, "wrapped")
	wrapped := func(proposalType ProposalType, content []byte) []byte {
		w := tls.NewWriter()
		w.WriteUint16(uint16(proposalType))
		w.WriteVLBytes(content)
		message := splitTestPublicMessage(framing.ProposalBody{Data: w.Bytes()}).Marshal()
		if _, err := framing.UnmarshalMLSMessage(message); err != nil {
			t.Fatalf("precondition: UnmarshalMLSMessage of a wrapped proposal: %v", err)
		}
		return message
	}
	otherVersion := bytes.Clone(extAdd)
	otherVersion[1] = 0x02

	for _, tc := range []struct {
		name string
		bad  []byte
		want error // nil when any error will do
	}{
		{"commit", commit.Marshal(), framing.ErrInvalidContentType},
		{"application message", splitTestPublicMessage(framing.ApplicationData{Data: []byte("hi")}).Marshal(), framing.ErrInvalidContentType},
		{"not a PublicMessage", (&framing.MLSMessage{Welcome: []byte{0x00}}).Marshal(), framing.ErrInvalidWireFormat},
		{"other version", otherVersion, framing.ErrInvalidMessage},
		{"wrapped add", wrapped(ProposalTypeAdd, user.kp.Marshal()), framing.ErrInvalidMessage},
		{"wrapped update", wrapped(ProposalTypeUpdate, user.kp.LeafNode.Marshal()), framing.ErrInvalidMessage},
		{"unknown proposal type", unknownProposal.Marshal(), nil},
		{"garbage", []byte{0x00}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := framing.SplitProposalMessages(slices.Concat(extAdd, tc.bad))
			if err == nil || got != nil {
				t.Fatalf("SplitProposalMessages = %x, %v, want an error and no messages", got, err)
			}
			if tc.want != nil && !errors.Is(err, tc.want) {
				t.Fatalf("SplitProposalMessages: err = %v, want %v", err, tc.want)
			}
		})
	}

	t.Run("last message cut", func(t *testing.T) {
		for _, last := range [][]byte{extAdd, memberRemove} {
			for n := 1; n < len(last); n++ {
				if got, err := framing.SplitProposalMessages(slices.Concat(extAdd, last[:n])); err == nil || got != nil {
					t.Fatalf("last message cut to %d of %d bytes: got %x, %v, want an error and no messages", n, len(last), got, err)
				}
			}
		}
	})
}

// splitTestPublicMessage returns an unsigned PublicMessage of leaf 0 with that body.
func splitTestPublicMessage(body framing.FramedContentBody) *framing.MLSMessage {
	return framing.NewMLSMessagePublic(&framing.PublicMessage{
		Content: framing.FramedContent{
			GroupID: []byte("group"),
			Sender:  framing.Sender{Type: framing.SenderTypeMember},
			Body:    body,
		},
		Auth:          framing.FramedContentAuthData{Signature: ciphersuite.NewSignature([]byte("signature"))},
		MembershipTag: []byte("tag"),
	})
}

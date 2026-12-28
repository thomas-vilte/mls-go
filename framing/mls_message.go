package framing

import (
	"errors"
	"fmt"

	"github.com/thomas-vilte/mls-go/internal/tls"
	"github.com/thomas-vilte/mls-go/keypackages"
)

// MLSMessage is the top-level wrapper for all MLS messages (RFC 9420 §6).
//
// On the wire, messages are always transmitted as MLSMessage — never as
// PublicMessage or PrivateMessage alone.
//
// Structure:
//
//	struct {
//	    ProtocolVersion version = mls10;
//	    WireFormat wire_format;
//	    select (MLSMessage.wire_format) {
//	        case mls_public_message:  PublicMessage public_message;
//	        case mls_private_message: PrivateMessage private_message;
//	        case mls_welcome:         Welcome welcome;
//	        case mls_group_info:      GroupInfo group_info;
//	        case mls_key_package:     KeyPackage key_package;
//	    };
//	} MLSMessage;
//
// For Welcome, GroupInfo, and KeyPackage (not yet implemented) opaque payloads are used.
type MLSMessage struct {
	// Exactly one of these fields is non-nil.
	PublicMessage  *PublicMessage
	PrivateMessage *PrivateMessage
	// Opaque payloads until Welcome/GroupInfo/KeyPackage are implemented.
	Welcome    []byte
	GroupInfo  []byte
	KeyPackage []byte
}

// NewMLSMessagePublic creates an MLSMessage from a PublicMessage.
func NewMLSMessagePublic(pm *PublicMessage) *MLSMessage {
	return &MLSMessage{PublicMessage: pm}
}

// NewMLSMessagePrivate creates an MLSMessage from a PrivateMessage.
func NewMLSMessagePrivate(pm *PrivateMessage) *MLSMessage {
	return &MLSMessage{PrivateMessage: pm}
}

// WireFormat returns the wire_format of the message.
func (m *MLSMessage) WireFormat() WireFormat {
	switch {
	case m.PublicMessage != nil:
		return WireFormatPublicMessage
	case m.PrivateMessage != nil:
		return WireFormatPrivateMessage
	case m.Welcome != nil:
		return WireFormatWelcome
	case m.GroupInfo != nil:
		return WireFormatGroupInfo
	case m.KeyPackage != nil:
		return WireFormatKeyPackage
	default:
		return 0
	}
}

// AsPrivate returns the PrivateMessage and true if the message is encrypted.
func (m *MLSMessage) AsPrivate() (*PrivateMessage, bool) {
	if m.PrivateMessage != nil {
		return m.PrivateMessage, true
	}
	return nil, false
}

// AsPublic returns the PublicMessage and true if the message is cleartext.
func (m *MLSMessage) AsPublic() (*PublicMessage, bool) {
	if m.PublicMessage != nil {
		return m.PublicMessage, true
	}
	return nil, false
}

// Marshal serializes the MLSMessage for transmission.
//
// Wire encoding: version(2) + wire_format(2) + payload.
// Since PublicMessage.Marshal() and PrivateMessage.Marshal() already include
// the wire_format as the first field, we simply prepend the version.
func (m *MLSMessage) Marshal() []byte {
	w := tls.NewWriter()
	w.WriteUint16(uint16(keypackages.MLS10))
	switch {
	case m.PublicMessage != nil:
		// PublicMessage.Marshal() = wire_format(2) + content + auth + [tag]
		w.WriteRaw(m.PublicMessage.Marshal())
	case m.PrivateMessage != nil:
		// PrivateMessage.Marshal() = wire_format(2) + group_id + epoch + ...
		w.WriteRaw(m.PrivateMessage.Marshal())
	case m.Welcome != nil:
		w.WriteUint16(uint16(WireFormatWelcome))
		w.WriteRaw(m.Welcome)
	case m.GroupInfo != nil:
		w.WriteUint16(uint16(WireFormatGroupInfo))
		w.WriteRaw(m.GroupInfo)
	case m.KeyPackage != nil:
		w.WriteUint16(uint16(WireFormatKeyPackage))
		w.WriteRaw(m.KeyPackage)
	}
	return w.Bytes()
}

// UnmarshalMLSMessage parses an MLSMessage from its wire representation.
// Includes the version prefix (2 bytes) at the beginning.
func UnmarshalMLSMessage(data []byte) (*MLSMessage, error) {
	r := tls.NewReader(data)

	version, err := r.ReadUint16()
	if err != nil {
		return nil, fmt.Errorf("framing: reading version: %w", err)
	}
	if keypackages.ProtocolVersion(version) != keypackages.MLS10 {
		return nil, fmt.Errorf("%w: unsupported protocol version %d", ErrInvalidMessage, version)
	}

	// Peek wire_format to choose parser; then delegate with remaining data
	// (which starts with wire_format, as expected by UnmarshalPublicMessage/PrivateMessage).
	remaining := r.BytesAfterPosition()

	if len(remaining) < 2 {
		return nil, fmt.Errorf("framing: MLSMessage too short")
	}
	wf := WireFormat(uint16(remaining[0])<<8 | uint16(remaining[1]))

	switch wf {
	case WireFormatPublicMessage:
		pm, err := UnmarshalPublicMessage(remaining)
		if err != nil {
			return nil, err
		}
		return &MLSMessage{PublicMessage: pm}, nil

	case WireFormatPrivateMessage:
		pm, err := UnmarshalPrivateMessage(remaining)
		if err != nil {
			return nil, err
		}
		return &MLSMessage{PrivateMessage: pm}, nil

	case WireFormatWelcome:
		payload := remaining[2:]
		cp := make([]byte, len(payload))
		copy(cp, payload)
		return &MLSMessage{Welcome: cp}, nil

	case WireFormatGroupInfo:
		payload := remaining[2:]
		cp := make([]byte, len(payload))
		copy(cp, payload)
		return &MLSMessage{GroupInfo: cp}, nil

	case WireFormatKeyPackage:
		payload := remaining[2:]
		cp := make([]byte, len(payload))
		copy(cp, payload)
		return &MLSMessage{KeyPackage: cp}, nil

	default:
		return nil, fmt.Errorf("%w: %d", ErrInvalidWireFormat, wf)
	}
}

// SplitProposalMessages splits the contents of an MLSMessage list<V> whose entries are PublicMessages carrying a
// proposal. The entries have no length of their own, so UnmarshalMLSMessage, which takes exactly one message,
// cannot read them from the list.
//
// data is the list without its length prefix. The messages come back in order as slices of data, not re-encoded.
// An empty list has no messages.
//
// It only finds where each message ends: it verifies nothing, and each message still has to go through
// UnmarshalMLSMessage. If an entry cannot be read, is not a proposal in a PublicMessage, or has a proposal type that
// this library does not know, the start of the next one is unknown, so the whole list is refused.
//
// The proposal decoder is registered by the group package, which the program must import.
func SplitProposalMessages(data []byte) ([][]byte, error) {
	if len(data) == 0 {
		return nil, nil
	}
	if proposalBodyDecoder == nil {
		return nil, errors.New("framing: no proposal decoder registered, import the group package")
	}
	var messages [][]byte
	for start := 0; start < len(data); {
		n, err := proposalMessageLen(data[start:])
		if err != nil {
			return nil, fmt.Errorf("framing: proposal message %d: %w", len(messages), err)
		}
		end := start + n
		// The capacity ends with the message, so an append to it cannot overwrite the next one.
		messages = append(messages, data[start:end:end])
		start = end
	}
	return messages, nil
}

// proposalMessageLen returns the length of the MLSMessage at the start of data, which must be a PublicMessage
// carrying a proposal.
func proposalMessageLen(data []byte) (int, error) {
	r := tls.NewReader(data)
	version, err := r.ReadUint16()
	if err != nil {
		return 0, fmt.Errorf("reading version: %w", err)
	}
	if keypackages.ProtocolVersion(version) != keypackages.MLS10 {
		return 0, fmt.Errorf("%w: unsupported protocol version %d", ErrInvalidMessage, version)
	}
	wf, err := r.ReadUint16()
	if err != nil {
		return 0, fmt.Errorf("reading wire_format: %w", err)
	}
	if WireFormat(wf) != WireFormatPublicMessage {
		return 0, fmt.Errorf("%w: got %d, want a PublicMessage", ErrInvalidWireFormat, wf)
	}

	if err := skipVLBytes(r); err != nil {
		return 0, fmt.Errorf("reading group_id: %w", err)
	}
	if _, err := r.ReadUint64(); err != nil {
		return 0, fmt.Errorf("reading epoch: %w", err)
	}
	sender, err := UnmarshalSender(r)
	if err != nil {
		return 0, fmt.Errorf("reading sender: %w", err)
	}
	if err := skipVLBytes(r); err != nil {
		return 0, fmt.Errorf("reading authenticated_data: %w", err)
	}
	ct, err := r.ReadUint8()
	if err != nil {
		return 0, fmt.Errorf("reading content_type: %w", err)
	}
	if ContentType(ct) != ContentTypeProposal {
		return 0, fmt.Errorf("%w: got %d, want a proposal", ErrInvalidContentType, ct)
	}

	body := r.BytesAfterPosition()
	consumed, err := proposalBodyDecoder(body)
	if err != nil {
		return 0, fmt.Errorf("reading proposal: %w", err)
	}
	if consumed <= 0 || consumed > len(body) {
		return 0, fmt.Errorf("%w: proposal of %d bytes with %d left", ErrInvalidMessage, consumed, len(body))
	}
	if isWrappedProposal(body[:consumed]) {
		return 0, fmt.Errorf("%w: proposal with a length prefix that RFC 9420 does not have", ErrInvalidMessage)
	}
	r.Skip(consumed)

	if err := skipVLBytes(r); err != nil {
		return 0, fmt.Errorf("reading signature: %w", err)
	}
	// RFC 9420 §6.2: only a member sender has a membership_tag.
	if sender.Type == SenderTypeMember {
		if err := skipVLBytes(r); err != nil {
			return 0, fmt.Errorf("reading membership_tag: %w", err)
		}
	}
	return r.Position(), nil
}

// isWrappedProposal reports whether proposal is an Add or an Update whose KeyPackage or LeafNode is inside a vector.
// The decoder accepts that encoding when the one of RFC 9420 §12.1 does not parse. In a list it is ambiguous: the
// bytes of the next message can make a wrapped Update parse as a longer one without the wrapping.
func isWrappedProposal(proposal []byte) bool {
	r := tls.NewReader(proposal)
	proposalType, err := r.ReadUint16()
	if err != nil || (proposalType != 1 && proposalType != 2) { // add, update
		return false
	}
	// Without the wrapping, fields follow the first vector: a KeyPackage starts with its version, which reads as an
	// empty vector, and a LeafNode with its encryption key.
	return skipVLBytes(r) == nil && r.Remaining() == 0
}

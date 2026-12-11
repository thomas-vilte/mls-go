package group

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/thomas-vilte/mls-go/ciphersuite"
	"github.com/thomas-vilte/mls-go/framing"
	"github.com/thomas-vilte/mls-go/internal/tls"
	"github.com/thomas-vilte/mls-go/keypackages"
	"github.com/thomas-vilte/mls-go/schedule"
)

func TestNewResumptionPSKProposal(t *testing.T) {
	t.Parallel()

	groupID := []byte("test-group-1234")
	var epoch uint64 = 42
	nonce := []byte("nonce-bytes-here1234567890123456") // 32 bytes

	p := NewResumptionPSKProposal(groupID, epoch, nonce)

	if p.Type != ProposalTypePreSharedKey {
		t.Fatalf("expected ProposalTypePreSharedKey, got %d", p.Type)
	}
	if p.PreSharedKey == nil {
		t.Fatal("expected non-nil PreSharedKey")
	}
	if p.PreSharedKey.PskType != 2 {
		t.Fatalf("expected PskType 2 (resumption), got %d", p.PreSharedKey.PskType)
	}
	id := p.PreSharedKey.PskID
	if id.Usage != uint8(schedule.ResumptionUsageApplication) {
		t.Fatalf("expected Usage 0x%02x (application), got 0x%02x", schedule.ResumptionUsageApplication, id.Usage)
	}
	if !bytes.Equal(id.PskGroupID, groupID) {
		t.Fatalf("group ID mismatch: got %x, want %x", id.PskGroupID, groupID)
	}
	if id.PskEpoch != epoch {
		t.Fatalf("epoch mismatch: got %d, want %d", id.PskEpoch, epoch)
	}
	if !bytes.Equal(id.Nonce, nonce) {
		t.Fatalf("nonce mismatch: got %x, want %x", id.Nonce, nonce)
	}
}

func TestNewBranchPSKProposal(t *testing.T) {
	t.Parallel()

	groupID := []byte("branch-group-5678")
	var epoch uint64 = 99
	nonce := []byte("branch-nonce-1234567890123456789") // 32 bytes

	p := NewBranchPSKProposal(groupID, epoch, nonce)

	if p.Type != ProposalTypePreSharedKey {
		t.Fatalf("expected ProposalTypePreSharedKey, got %d", p.Type)
	}
	if p.PreSharedKey == nil {
		t.Fatal("expected non-nil PreSharedKey")
	}
	if p.PreSharedKey.PskType != 2 {
		t.Fatalf("expected PskType 2 (resumption), got %d", p.PreSharedKey.PskType)
	}
	id := p.PreSharedKey.PskID
	if id.Usage != uint8(schedule.ResumptionUsageBranch) {
		t.Fatalf("expected Usage 0x%02x (branch), got 0x%02x", schedule.ResumptionUsageBranch, id.Usage)
	}
	if !bytes.Equal(id.PskGroupID, groupID) {
		t.Fatalf("group ID mismatch: got %x, want %x", id.PskGroupID, groupID)
	}
	if id.PskEpoch != epoch {
		t.Fatalf("epoch mismatch: got %d, want %d", id.PskEpoch, epoch)
	}
	if !bytes.Equal(id.Nonce, nonce) {
		t.Fatalf("nonce mismatch: got %x, want %x", id.Nonce, nonce)
	}
}

func TestNewReInitProposal(t *testing.T) {
	t.Parallel()

	newGroupID := []byte("new-group-id")
	extensions := []Extension{
		{Type: 0xff01, Data: []byte("ext1")},
	}

	p := NewReInitProposal(newGroupID, 1, 0x0001, extensions)

	if p.Type != ProposalTypeReInit {
		t.Fatalf("expected ProposalTypeReInit, got %d", p.Type)
	}
	if p.ReInit == nil {
		t.Fatal("expected non-nil ReInit")
	}
	if !bytes.Equal(p.ReInit.GroupID, newGroupID) {
		t.Fatalf("group ID mismatch: got %x, want %x", p.ReInit.GroupID, newGroupID)
	}
	if len(p.ReInit.Extensions) != 1 {
		t.Fatalf("expected 1 extension, got %d", len(p.ReInit.Extensions))
	}
}

func TestNewGroupContextExtensionsProposal(t *testing.T) {
	t.Parallel()

	extensions := []Extension{
		{Type: 0xff01, Data: []byte("data1")},
		{Type: 0xff02, Data: []byte("data2")},
	}

	p := NewGroupContextExtensionsProposal(extensions)

	if p.Type != ProposalTypeGroupContextExtensions {
		t.Fatalf("expected ProposalTypeGroupContextExtensions, got %d", p.Type)
	}
	if p.GroupContextExtensions == nil {
		t.Fatal("expected non-nil GroupContextExtensions")
	}
	if len(p.GroupContextExtensions.Extensions) != 2 {
		t.Fatalf("expected 2 extensions, got %d", len(p.GroupContextExtensions.Extensions))
	}
	if p.GroupContextExtensions.Extensions[0].Type != 0xff01 {
		t.Fatalf("unexpected extension type: %d", p.GroupContextExtensions.Extensions[0].Type)
	}
}

// TestParseExtensions_RoundTrip verifies ParseExtensions (the exported
// wrapper Client.ProposeGroupContextExtensions uses to decode caller-supplied
// TLS-encoded extension bytes) round-trips a real extension correctly.
//
// NOTE: `go test ./...` (no -coverpkg) attributes coverage per-package, so a
// root-package test calling this indirectly does not count towards group's
// own coverage — this direct test is what actually closes that gap.
func TestParseExtensions_RoundTrip(t *testing.T) {
	t.Parallel()

	ext := Extension{Type: 0xff01, Data: []byte("hello")}
	data := ext.Marshal()

	got, err := ParseExtensions(data)
	if err != nil {
		t.Fatalf("ParseExtensions: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("expected 1 extension, got %d", len(got))
	}
	if got[0].Type != ext.Type || !bytes.Equal(got[0].Data, ext.Data) {
		t.Fatalf("round-trip mismatch: got %+v, want %+v", got[0], ext)
	}
}

func TestParseExtensions_Invalid(t *testing.T) {
	t.Parallel()

	if _, err := ParseExtensions([]byte{0xFF, 0xFF, 0xFF}); err == nil {
		t.Fatal("expected error for malformed extension bytes")
	}
}

func TestNewGroupContextExtensionsProposal_Empty(t *testing.T) {
	t.Parallel()

	p := NewGroupContextExtensionsProposal(nil)

	if p.Type != ProposalTypeGroupContextExtensions {
		t.Fatalf("expected ProposalTypeGroupContextExtensions, got %d", p.Type)
	}
	if p.GroupContextExtensions == nil {
		t.Fatal("expected non-nil GroupContextExtensions")
	}
	if len(p.GroupContextExtensions.Extensions) != 0 {
		t.Fatalf("expected 0 extensions, got %d", len(p.GroupContextExtensions.Extensions))
	}
}

// reInitProposalBytes encodes a ReInit proposal with a fixed group_id, version MLS10, cipher suite
// MLS128DHKEMP256 and the given extensions<V> vector, already encoded.
func reInitProposalBytes(extensions []byte) []byte {
	w := tls.NewWriter()
	w.WriteUint16(uint16(ProposalTypeReInit))
	w.WriteVLBytes([]byte{0x01, 0x02, 0x03, 0x04})
	w.WriteUint16(uint16(keypackages.MLS10))
	w.WriteUint16(uint16(ciphersuite.MLS128DHKEMP256))
	w.WriteVLBytes(extensions)
	return w.Bytes()
}

// groupContextExtensionsProposalBytes encodes a GroupContextExtensions proposal with the given
// extensions<V> vector, already encoded.
func groupContextExtensionsProposalBytes(extensions []byte) []byte {
	w := tls.NewWriter()
	w.WriteUint16(uint16(ProposalTypeGroupContextExtensions))
	w.WriteVLBytes(extensions)
	return w.Bytes()
}

// oneExtensionList encodes an extensions<V> vector that holds a single Extension.
func oneExtensionList(extType uint16, data []byte) []byte {
	w := tls.NewWriter()
	w.WriteUint16(extType)
	w.WriteVLBytes(data)
	return w.Bytes()
}

// TestUnmarshalProposalRejectsMalformedExtensionList checks that a malformed extensions<V> list in a
// ReInit or GroupContextExtensions proposal is an error. The parse error used to be discarded, so the
// proposal was accepted with nil extensions, as if the list were empty.
func TestUnmarshalProposalRejectsMalformedExtensionList(t *testing.T) {
	valid := oneExtensionList(0x0001, []byte{0xAA})
	// An Extension without its extension_data<V>: the list ends in the middle of an entry.
	truncatedEntry := []byte{0x00, 0x01}
	// extension_data<V> declares 5 bytes and carries only 1.
	shortData := []byte{0x00, 0x01, 0x05, 0xAA}

	// Controls: a valid list is accepted and keeps its extension.
	p, err := UnmarshalProposal(groupContextExtensionsProposalBytes(valid))
	if err != nil {
		t.Fatalf("control: valid GroupContextExtensions = %v", err)
	}
	if n := len(p.GroupContextExtensions.Extensions); n != 1 {
		t.Fatalf("control: valid GroupContextExtensions decoded %d extensions, want 1", n)
	}
	p, err = UnmarshalProposal(reInitProposalBytes(valid))
	if err != nil {
		t.Fatalf("control: valid ReInit = %v", err)
	}
	if n := len(p.ReInit.Extensions); n != 1 {
		t.Fatalf("control: valid ReInit decoded %d extensions, want 1", n)
	}

	for _, ext := range [][]byte{truncatedEntry, shortData} {
		if p, err := UnmarshalProposal(groupContextExtensionsProposalBytes(ext)); err == nil {
			t.Errorf("GroupContextExtensions accepted malformed extension list %x as %d extensions",
				ext, len(p.GroupContextExtensions.Extensions))
		}
		if p, err := UnmarshalProposal(reInitProposalBytes(ext)); err == nil {
			t.Errorf("ReInit accepted malformed extension list %x as %d extensions",
				ext, len(p.ReInit.Extensions))
		}
	}
}

// TestStoreProposalIgnoresRepeatedProposalRef checks that the store keeps one entry per ProposalRef:
// two copies built from the same AuthenticatedContent (different pointers) take one entry, and the
// by-ref index keeps pointing at the stored proposal. A different AuthenticatedContent still adds an entry.
func TestStoreProposalIgnoresRepeatedProposalRef(t *testing.T) {
	aliceGroup, _, _, _ := setupTwoMemberGroup(t)
	before := len(aliceGroup.proposals.Proposals)
	stored := &Proposal{Type: ProposalTypeRemove, Remove: &RemoveProposal{Removed: 2}}
	copied := &Proposal{Type: ProposalTypeRemove, Remove: &RemoveProposal{Removed: 2}}
	acBytes := []byte("authenticated content of a Remove")

	ref := aliceGroup.StoreProposal(stored, 1, acBytes)
	aliceGroup.StoreProposal(copied, 1, acBytes)
	if got := len(aliceGroup.proposals.Proposals); got != before+1 {
		t.Fatalf("proposals stored = %d, want %d: the same ProposalRef was stored more than once", got, before+1)
	}
	if aliceGroup.proposalByRef[string(ref)] != stored {
		t.Fatal("proposalByRef does not point at the stored proposal")
	}

	aliceGroup.StoreProposal(copied, 1, []byte("a different authenticated content"))
	if got := len(aliceGroup.proposals.Proposals); got != before+2 {
		t.Fatalf("control: proposals stored = %d, want %d: different proposals must accumulate", got, before+2)
	}
}

// TestUnmarshalGroupStateKeepsOneEntryPerProposalRef checks that a state saved with the same ProposalRef
// repeated (before repeated copies were ignored) is restored with a single entry.
func TestUnmarshalGroupStateKeepsOneEntryPerProposalRef(t *testing.T) {
	aliceGroup, _, _, _ := setupTwoMemberGroup(t)
	ref := []byte("repeated ProposalRef")
	remove := &Proposal{Type: ProposalTypeRemove, Remove: &RemoveProposal{Removed: 2}}
	aliceGroup.proposals.AddProposalWithRef(remove, 1, ref)
	aliceGroup.proposals.AddProposalWithRef(remove, 1, ref)

	data, err := aliceGroup.MarshalState()
	if err != nil {
		t.Fatalf("MarshalState: %v", err)
	}
	restored, err := UnmarshalGroupState(data)
	if err != nil {
		t.Fatalf("UnmarshalGroupState: %v", err)
	}
	copies := 0
	for _, sp := range restored.proposals.Proposals {
		if bytes.Equal(sp.Ref, ref) {
			copies++
		}
	}
	if copies != 1 {
		t.Fatalf("restored entries with the same ProposalRef = %d, want 1", copies)
	}
	if _, ok := restored.proposalByRef[string(ref)]; !ok {
		t.Fatal("proposalByRef does not index the restored proposal")
	}
}

// TestOwnProposalEchoIsRecognizedAfterRestore checks that the ProposalRef of a Remove that alice signs
// is kept as LocalRef. After the state is saved and restored, the echo that the delivery service sends
// back to alice is recognized as the same proposal: it is not stored again and the store does not change.
func TestOwnProposalEchoIsRecognizedAfterRestore(t *testing.T) {
	aliceGroup, _, alicePriv, _ := setupTwoMemberGroup(t)
	proposal, err := aliceGroup.RemoveMember(1)
	if err != nil {
		t.Fatalf("RemoveMember: %v", err)
	}
	sigKey := ciphersuite.NewSignaturePrivateKey(alicePriv.SignatureKey)
	msg, err := aliceGroup.SignProposalAsPublicMessage(proposal, sigKey)
	if err != nil {
		t.Fatalf("SignProposalAsPublicMessage: %v", err)
	}
	before := len(aliceGroup.proposals.Proposals)

	data, err := aliceGroup.MarshalState()
	if err != nil {
		t.Fatalf("MarshalState: %v", err)
	}
	restored, err := UnmarshalGroupState(data)
	if err != nil {
		t.Fatalf("UnmarshalGroupState: %v", err)
	}
	if got := len(restored.proposals.Proposals); got != before {
		t.Fatalf("restored proposals = %d, want %d", got, before)
	}

	m, err := framing.UnmarshalMLSMessage(msg)
	if err != nil {
		t.Fatalf("UnmarshalMLSMessage: %v", err)
	}
	pm, ok := m.AsPublic()
	if !ok {
		t.Fatal("the signed proposal is not a PublicMessage")
	}
	if err := restored.ProcessPublicMessage(pm); err != nil {
		t.Fatalf("echo of the own Remove after a state restore: %v", err)
	}
	if got := len(restored.proposals.Proposals); got != before {
		t.Fatalf("the echo was stored again: proposals = %d, want %d", got, before)
	}
}

// TestUnmarshalGroupStateCollapsesLegacyOwnEcho checks that a state saved without LocalRef (by an earlier
// version) holds the own proposal and, next to it, its echo as a copy with a ProposalRef. Restoring it
// leaves one entry and makes the proposal available in the by-reference index.
func TestUnmarshalGroupStateCollapsesLegacyOwnEcho(t *testing.T) {
	aliceGroup, _, _, _ := setupTwoMemberGroup(t)
	proposal, err := aliceGroup.RemoveMember(1)
	if err != nil {
		t.Fatalf("RemoveMember: %v", err)
	}
	echoRef := []byte("ProposalRef of a legacy echo")
	aliceGroup.proposals.AddProposalWithRef(proposal, aliceGroup.ownLeafIndex, echoRef)

	data, err := aliceGroup.MarshalState()
	if err != nil {
		t.Fatalf("MarshalState: %v", err)
	}
	restored, err := UnmarshalGroupState(data)
	if err != nil {
		t.Fatalf("UnmarshalGroupState: %v", err)
	}
	if got := len(restored.proposals.Proposals); got != 1 {
		t.Fatalf("restored proposals = %d, want 1: a legacy echo must not be restored as a copy", got)
	}
	stored := restored.proposals.Proposals[0]
	if !bytes.Equal(stored.LocalRef, echoRef) {
		t.Fatal("the own proposal did not take the ProposalRef of its legacy echo")
	}
	if restored.proposalByRef[string(echoRef)] != stored.Proposal {
		t.Fatal("the by-reference index does not resolve the legacy echo to the own proposal")
	}
}

// TestValidateProposalErrorsAreInvalidProposals checks that every error of ValidateProposal wraps
// ErrInvalidProposal once, like the other proposal checks of a Commit, and keeps its specific error.
func TestValidateProposalErrorsAreInvalidProposals(t *testing.T) {
	const customType ProposalType = 0x0F0F
	for _, tc := range []struct {
		name     string
		proposal *Proposal
		caps     *keypackages.Capabilities
		specific error
	}{
		{name: "nil proposal", specific: ErrNilProposal},
		{name: "unsupported type", proposal: &Proposal{Type: customType}, specific: ErrUnsupportedProposalType},
		{
			name:     "unknown type listed in the capabilities",
			proposal: &Proposal{Type: customType},
			caps:     &keypackages.Capabilities{Proposals: []uint16{uint16(customType)}},
			specific: ErrUnknownProposalType,
		},
		{name: "nil Add", proposal: &Proposal{Type: ProposalTypeAdd}, specific: ErrNilAddProposal},
		{name: "Add without KeyPackage", proposal: &Proposal{Type: ProposalTypeAdd, Add: &AddProposal{}}, specific: ErrNilKeyPackage},
		{name: "nil Update", proposal: &Proposal{Type: ProposalTypeUpdate}, specific: ErrNilUpdateProposal},
		{name: "Update without LeafNode", proposal: &Proposal{Type: ProposalTypeUpdate, Update: &UpdateProposal{}}, specific: ErrNilLeafNode},
		{name: "nil Remove", proposal: &Proposal{Type: ProposalTypeRemove}, specific: ErrNilRemoveProposal},
		{name: "nil PreSharedKey", proposal: &Proposal{Type: ProposalTypePreSharedKey}, specific: ErrNilPreSharedKeyProposal},
		{
			name: "PreSharedKey with two psktypes",
			proposal: &Proposal{Type: ProposalTypePreSharedKey, PreSharedKey: &PreSharedKeyProposal{
				PskType: 1, PskID: PskID{PskType: 2},
			}},
		},
		{name: "nil ReInit", proposal: &Proposal{Type: ProposalTypeReInit}, specific: ErrNilReInitProposal},
		{name: "ReInit without group ID", proposal: &Proposal{Type: ProposalTypeReInit, ReInit: makeReInitProposal(nil)}, specific: ErrEmptyGroupID},
		{name: "nil ExternalInit", proposal: &Proposal{Type: ProposalTypeExternalInit}, specific: ErrNilExternalInitProposal},
		{name: "ExternalInit without KEM output", proposal: &Proposal{Type: ProposalTypeExternalInit, ExternalInit: &ExternalInitProposal{}}},
		{name: "nil GroupContextExtensions", proposal: &Proposal{Type: ProposalTypeGroupContextExtensions}, specific: ErrNilGroupContextExtensionsProposal},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateProposal(tc.proposal, tc.caps)
			if !errors.Is(err, ErrInvalidProposal) {
				t.Fatalf("ValidateProposal: err = %v, want ErrInvalidProposal", err)
			}
			if tc.specific != nil && !errors.Is(err, tc.specific) {
				t.Fatalf("ValidateProposal: err = %v, want it to wrap %v too", err, tc.specific)
			}
			if n := strings.Count(err.Error(), ErrInvalidProposal.Error()); n != 1 {
				t.Fatalf("ValidateProposal: err = %q names ErrInvalidProposal %d times, want once", err, n)
			}
		})
	}

	if err := ValidateProposal(NewRemoveProposal(1), nil); err != nil {
		t.Fatalf("ValidateProposal(valid Remove): %v", err)
	}
}

// TestProposalFiltersPreserveInvalidProposalErrors checks that the member and external Commit
// proposal validators refuse a proposal that fails ValidateProposal with ErrInvalidProposal, keep
// its specific error, and leave the group state unchanged.
func TestProposalFiltersPreserveInvalidProposalErrors(t *testing.T) {
	g, _ := newSingleMemberGroup(t, "alice")
	filter := NewProposalFilter(g.groupContext, g.ownLeafIndex, g.members, g.cipherSuite, g.ratchetTree)
	before, err := g.MarshalState()
	if err != nil {
		t.Fatalf("MarshalState before validation: %v", err)
	}

	t.Run("member proposal", func(t *testing.T) {
		proposal := &Proposal{Type: ProposalTypeReInit, ReInit: makeReInitProposal(nil)}
		err := filter.validateSingleProposal(FilteredProposal{Proposal: proposal, Sender: g.ownLeafIndex}, nil, nil)
		if !errors.Is(err, ErrInvalidProposal) || !errors.Is(err, ErrEmptyGroupID) {
			t.Fatalf("validation returned %v, want ErrInvalidProposal wrapping ErrEmptyGroupID", err)
		}
	})
	t.Run("external proposal", func(t *testing.T) {
		proposal := &Proposal{Type: ProposalTypeExternalInit, ExternalInit: &ExternalInitProposal{}}
		err := filter.validateExternalCommitProposals([]*Proposal{proposal}, nil)
		if !errors.Is(err, ErrInvalidProposal) {
			t.Fatalf("validation returned %v, want ErrInvalidProposal", err)
		}
	})

	after, err := g.MarshalState()
	if err != nil {
		t.Fatalf("MarshalState after validation: %v", err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("failed proposal validation changed the group state")
	}
}

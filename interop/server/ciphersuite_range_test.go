package main

import (
	"context"
	"strings"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/thomas-vilte/mls-go/interop/server/proto"
)

// requireOutOfRange fails unless err is the InvalidArgument error for a cipher_suite outside the uint16 range.
func requireOutOfRange(t *testing.T, name string, value uint32, err error) {
	t.Helper()
	if status.Code(err) != codes.InvalidArgument || !strings.Contains(err.Error(), "out of range") {
		t.Errorf("%s(cipher_suite=%d): err = %v, want InvalidArgument out of range", name, value, err)
	}
}

// TestCipherSuiteOutOfRangeIsRejected checks that a cipher_suite that does not fit in the uint16 of RFC 9420
// §17.1 is an InvalidArgument error and is not truncated to another suite (65537 would become suite 1).
func TestCipherSuiteOutOfRangeIsRejected(t *testing.T) {
	ctx := context.Background()
	s := NewServer()

	created, err := s.CreateGroup(ctx, &proto.CreateGroupRequest{CipherSuite: 1, GroupId: []byte("g1"), Identity: []byte("alice")})
	if err != nil {
		t.Fatalf("CreateGroup(1): %v", err)
	}
	info, err := s.GroupInfo(ctx, &proto.GroupInfoRequest{StateId: created.StateId, ExternalTree: true})
	if err != nil {
		t.Fatalf("GroupInfo: %v", err)
	}
	signer, err := s.CreateExternalSigner(ctx, &proto.CreateExternalSignerRequest{CipherSuite: 1, Identity: []byte("ext")})
	if err != nil {
		t.Fatalf("CreateExternalSigner(1): %v", err)
	}

	for _, bad := range []uint32{65536, 65537, 1<<32 - 1} {
		_, err = s.CreateGroup(ctx, &proto.CreateGroupRequest{CipherSuite: bad, GroupId: []byte("g"), Identity: []byte("alice")})
		requireOutOfRange(t, "CreateGroup", bad, err)
		_, err = s.CreateKeyPackage(ctx, &proto.CreateKeyPackageRequest{CipherSuite: bad, Identity: []byte("bob")})
		requireOutOfRange(t, "CreateKeyPackage", bad, err)
		_, err = s.CreateExternalSigner(ctx, &proto.CreateExternalSignerRequest{CipherSuite: bad, Identity: []byte("ext")})
		requireOutOfRange(t, "CreateExternalSigner", bad, err)
		_, err = s.ReInitProposal(ctx, &proto.ReInitProposalRequest{StateId: created.StateId, CipherSuite: bad, GroupId: []byte("g2")})
		requireOutOfRange(t, "ReInitProposal", bad, err)
		_, err = s.ExternalSignerProposal(ctx, &proto.ExternalSignerProposalRequest{
			SignerId:    signer.SignerId,
			GroupInfo:   info.GroupInfo,
			RatchetTree: info.RatchetTree,
			Description: &proto.ProposalDescription{ProposalType: []byte("reinit"), GroupId: []byte("g2"), CipherSuite: bad},
		})
		requireOutOfRange(t, "ExternalSignerProposal(reinit)", bad, err)
	}

	if _, err := s.ReInitProposal(ctx, &proto.ReInitProposalRequest{StateId: created.StateId, CipherSuite: 1, GroupId: []byte("g2")}); err != nil {
		t.Errorf("ReInitProposal(cipher_suite=1): %v", err)
	}

	// The largest value of the uint16 range is not out of range: it is just not a supported suite.
	_, err = s.CreateGroup(ctx, &proto.CreateGroupRequest{CipherSuite: 65535, GroupId: []byte("g"), Identity: []byte("alice")})
	if err == nil || strings.Contains(err.Error(), "out of range") {
		t.Errorf("CreateGroup(cipher_suite=65535): err = %v, want an unsupported suite error", err)
	}
}

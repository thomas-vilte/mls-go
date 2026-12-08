package keypackages

import (
	"strings"
	"testing"

	mlsext "github.com/thomas-vilte/mls-go/extensions"
)

// TestKeyPackageExtensionsMustBeListedInLeafCapabilities checks that KeyPackage.Validate refuses a KeyPackage
// extension that leaf_node.capabilities does not list, except the default types and the GREASE values
// (RFC 9420 §7.2, §10, §13.5).
func TestKeyPackageExtensionsMustBeListedInLeafCapabilities(t *testing.T) {
	tests := []struct {
		name    string
		extType uint16
		listed  bool
		wantErr bool
	}{
		{"unlisted private type", 0xFF00, false, true},
		{"listed private type", 0xFF00, true, false},
		{"reserved type 0", 0x0000, false, true},
		{"default type 5", 0x0005, false, false},
		{"first non-default type", 0x0006, false, true},
		{"first GREASE value", 0x0A0A, false, false},
		{"last GREASE value", 0xEAEA, false, false},
		{"0xFAFA is not GREASE", 0xFAFA, false, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			kp := generateKP(t)
			kp.LeafNode.Capabilities.Extensions = nil
			if tt.listed {
				kp.LeafNode.Capabilities.Extensions = []uint16{tt.extType}
			}
			kp.Extensions = []Extension{{Type: mlsext.ExtensionType(tt.extType)}}

			err := kp.Validate()
			if tt.wantErr && (err == nil || !strings.Contains(err.Error(), "not declared in leaf_node capabilities")) {
				t.Fatalf("Validate() = %v, want the undeclared extension error", err)
			}
			if !tt.wantErr && err != nil {
				t.Fatalf("Validate() = %v, want nil", err)
			}
		})
	}
}

// TestLeafNodeValidateRequiresItsOwnCredentialType checks that LeafNode.Validate refuses a leaf whose
// capabilities.credentials does not list the type of its own credential (RFC 9420 §7.2).
func TestLeafNodeValidateRequiresItsOwnCredentialType(t *testing.T) {
	ln := generateKP(t).LeafNode
	if err := ln.Validate(); err != nil {
		t.Fatalf("Validate() on the generated leaf = %v, want nil", err)
	}

	ln.Capabilities.Credentials = []uint16{0x0002}
	err := ln.Validate()
	if err == nil || !strings.Contains(err.Error(), "not listed in capabilities.credentials") {
		t.Fatalf("Validate() = %v, want the unlisted credential type error", err)
	}
}

// TestLeafNodeValidateAcceptsOnlyGREASEUnlistedExtensions checks that LeafNode.Validate lets an unlisted
// extension through only when its type is a GREASE value (RFC 9420 §7.2, §13.5).
func TestLeafNodeValidateAcceptsOnlyGREASEUnlistedExtensions(t *testing.T) {
	tests := []struct {
		name    string
		extType uint16
		wantErr bool
	}{
		{"first GREASE value", 0x0A0A, false},
		{"last GREASE value", 0xEAEA, false},
		{"0xFAFA is not GREASE", 0xFAFA, true},
		{"private type", 0xFF00, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ln := generateKP(t).LeafNode
			ln.Capabilities.Extensions = nil
			ln.Extensions = []Extension{{Type: mlsext.ExtensionType(tt.extType)}}

			err := ln.Validate()
			if tt.wantErr && (err == nil || !strings.Contains(err.Error(), "not declared in capabilities.extensions")) {
				t.Fatalf("Validate() = %v, want the undeclared extension error", err)
			}
			if !tt.wantErr && err != nil {
				t.Fatalf("Validate() = %v, want nil", err)
			}
		})
	}
}

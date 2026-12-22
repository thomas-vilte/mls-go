package mls

import (
	"testing"

	memorystore "github.com/thomas-vilte/mls-go/storage/memory"
)

// valueStore is a store with value receivers whose type cannot be compared, because of the slice.
type valueStore struct {
	*memorystore.Store
	closed *int
	tags   []string
}

// oddStore is a store whose type can be compared, with a field that holds a value that cannot be,
// inside a zero-length array.
type oddStore struct {
	*memorystore.Store
	closed *int
	field  any
}

func (s oddStore) Close() error {
	*s.closed++
	return nil
}

func (s valueStore) Close() error {
	*s.closed++
	return nil
}

// TestCombinedStoreCloseNonComparableStore checks that closing the stores given to WithStorage does not
// panic when they are values of a type that cannot be compared, and that a store given as both the
// GroupStorage and the KeyStore is closed once.
func TestCombinedStoreCloseNonComparableStore(t *testing.T) {
	// Two values of a type that can be compared, equal up to a field whose value cannot be: == only
	// panics when it gets to that field, and reflect's Comparable reports it as comparable. They count
	// as different stores, so each is closed.
	var oddClosed int
	base := memorystore.NewStore()
	o1 := oddStore{Store: base, closed: &oddClosed, field: [0]struct{ b []byte }{}}
	o2 := oddStore{Store: base, closed: &oddClosed, field: [0]struct{ b []byte }{}}
	if err := (combinedStore{GroupStorage: o1, KeyStore: o2}).Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if oddClosed != 2 {
		t.Fatalf("closed %d times, want each store once", oddClosed)
	}

	var gsClosed, ksClosed int
	gs := valueStore{Store: memorystore.NewStore(), closed: &gsClosed, tags: []string{"group"}}
	ks := valueStore{Store: memorystore.NewStore(), closed: &ksClosed, tags: []string{"keys"}}
	if err := (combinedStore{GroupStorage: gs, KeyStore: ks}).Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if gsClosed != 1 || ksClosed != 1 {
		t.Fatalf("closed GroupStorage %d times and KeyStore %d times, want once each", gsClosed, ksClosed)
	}

	var sharedClosed int
	shared := &valueStore{Store: memorystore.NewStore(), closed: &sharedClosed}
	if err := (combinedStore{GroupStorage: shared, KeyStore: shared}).Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if sharedClosed != 1 {
		t.Fatalf("a store given as both GroupStorage and KeyStore was closed %d times, want once", sharedClosed)
	}
}

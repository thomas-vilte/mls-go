package main

import (
	"maps"
	"sync"
	"testing"
)

func TestLockedMap(t *testing.T) {
	var m lockedMap[uint32, string] // the zero value is ready to use
	if m.Clone() != nil {
		t.Fatal("Clone of an empty map is not nil")
	}
	if _, ok := m.Load(1); ok {
		t.Fatal("Load found a key in an empty map")
	}
	if compareAndSwap(&m, 1, "", "a") {
		t.Fatal("compareAndSwap stored a key that was not there")
	}
	if _, ok := m.Load(1); ok {
		t.Fatal("compareAndSwap added a key")
	}
	if v, loaded := m.LoadOrStore(1, "a"); loaded || v != "a" {
		t.Fatalf("LoadOrStore on a new key = %q, %v; want a, false", v, loaded)
	}
	if v, loaded := m.LoadOrStore(1, "b"); !loaded || v != "a" {
		t.Fatalf("LoadOrStore on a stored key = %q, %v; want a, true", v, loaded)
	}
	if compareAndSwap(&m, 1, "b", "c") {
		t.Fatal("compareAndSwap replaced a value that was not the old one")
	}
	if !compareAndSwap(&m, 1, "a", "c") {
		t.Fatal("compareAndSwap did not replace the old value")
	}
	m.Store(2, "d")
	clone := m.Clone()
	if !maps.Equal(clone, map[uint32]string{1: "c", 2: "d"}) {
		t.Fatalf("Clone = %v", clone)
	}
	clone[3] = "e"
	if _, ok := m.Load(3); ok {
		t.Fatal("Clone shares its entries with the map")
	}
	if v, ok := m.LoadAndDelete(1); !ok || v != "c" {
		t.Fatalf("LoadAndDelete = %q, %v; want c, true", v, ok)
	}
	if _, ok := m.LoadAndDelete(1); ok {
		t.Fatal("LoadAndDelete found a deleted key")
	}
	m.Delete(2)
	if _, ok := m.Load(2); ok {
		t.Fatal("Delete left the key")
	}
}

// TestLockedMapConcurrent uses the map from several goroutines; the race detector checks the locking.
func TestLockedMapConcurrent(t *testing.T) {
	var m lockedMap[int, int]
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Go(func() {
			for j := range 100 {
				key := i*100 + j
				m.Store(key, j)
				m.LoadOrStore(-1, i)
				compareAndSwap(&m, -1, i, i+1)
				_ = m.Clone()
				if v, ok := m.Load(key); !ok || v != j {
					t.Errorf("Load(%d) = %d, %v; want %d, true", key, v, ok, j)
				}
			}
			m.LoadAndDelete(-1)
		})
	}
	wg.Wait()
	if n := len(m.Clone()); n != 800 {
		t.Fatalf("%d entries after the goroutines, want 800", n)
	}
}

package main

import (
	"maps"
	"sync"
)

// lockedMap is a map of K to V that is safe for concurrent use. Values come back with their type, so
// reading one needs no type assertion, unlike with a sync.Map. The zero value is empty and ready to use.
type lockedMap[K comparable, V any] struct {
	mu sync.RWMutex
	m  map[K]V
}

// Load returns the value stored under key, and whether there is one.
func (m *lockedMap[K, V]) Load(key K) (V, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	v, ok := m.m[key]
	return v, ok
}

// Store sets the value of key.
func (m *lockedMap[K, V]) Store(key K, value V) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.m == nil {
		m.m = make(map[K]V)
	}
	m.m[key] = value
}

// compareAndSwap sets the value of key in m to next if its value is old, and reports whether it did.
// It is a function rather than a method so that only it needs values that can be compared.
func compareAndSwap[K, V comparable](m *lockedMap[K, V], key K, old, next V) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if v, ok := m.m[key]; !ok || v != old {
		return false
	}
	m.m[key] = next
	return true
}

// LoadOrStore returns the value of key if it has one. Otherwise it stores value and returns it.
// loaded reports whether the value was already there.
func (m *lockedMap[K, V]) LoadOrStore(key K, value V) (actual V, loaded bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if v, ok := m.m[key]; ok {
		return v, true
	}
	if m.m == nil {
		m.m = make(map[K]V)
	}
	m.m[key] = value
	return value, false
}

// Delete removes key.
func (m *lockedMap[K, V]) Delete(key K) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.m, key)
}

// LoadAndDelete removes key and returns the value it had, and whether there was one.
func (m *lockedMap[K, V]) LoadAndDelete(key K) (V, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	v, ok := m.m[key]
	delete(m.m, key)
	return v, ok
}

// Clone returns a copy of the entries of the map, or nil if it never had any.
func (m *lockedMap[K, V]) Clone() map[K]V {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return maps.Clone(m.m)
}

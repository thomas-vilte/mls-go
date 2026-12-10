package file

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/thomas-vilte/mls-go/ciphersuite"
	"github.com/thomas-vilte/mls-go/group"
)

var (
	// ErrEmptyDir is returned when NewStore receives an empty directory.
	ErrEmptyDir = errors.New("file: directory is empty")
	// ErrNilGroupID is returned when a nil group ID is passed to any Store method.
	ErrNilGroupID = errors.New("file: group ID is nil")
	// ErrNilSignatureKey is returned when a nil signature key is passed to StoreSignatureKey.
	ErrNilSignatureKey = errors.New("file: signature key is nil")
	// ErrGroupStateNotFound is returned when LoadGroupState finds no entry for the given group.
	ErrGroupStateNotFound = fmt.Errorf("file: %w", group.ErrGroupStateNotFound)
	// ErrSignatureKeyNotFound is returned when LoadSignatureKey finds no entry for the given group.
	ErrSignatureKeyNotFound = errors.New("file: signature key not found")
	// ErrLeafKeyNotFound is returned when LoadLeafEncryptionKey finds no entry for the given group and leaf.
	ErrLeafKeyNotFound = errors.New("file: leaf key not found")
)

// Store persists MLS state and leaf keys under a directory on disk.
//
// Group state and leaf encryption keys are stored as files and synced to disk.
// Signature private keys remain in memory because the ciphersuite package does
// not expose a public marshal/unmarshal API for them yet.
type Store struct {
	mu      sync.RWMutex
	dir     string
	sigKeys map[string]*ciphersuite.SignaturePrivateKey
}

var (
	_ group.GroupStorage   = (*Store)(nil)
	_ group.KeyStore       = (*Store)(nil)
	_ group.LeafKeyDeleter = (*Store)(nil)
)

// NewStore returns a file-backed Store rooted at dir.
func NewStore(dir string) (*Store, error) {
	if dir == "" {
		return nil, ErrEmptyDir
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("creating store directory: %w", err)
	}
	return &Store{
		dir:     dir,
		sigKeys: make(map[string]*ciphersuite.SignaturePrivateKey),
	}, nil
}

// SaveGroupState persists serialized group state for the given group ID.
func (s *Store) SaveGroupState(ctx context.Context, groupID *group.ID, state []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	path, err := s.groupStatePath(groupID)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return writeFileAtomic(path, state)
}

// LoadGroupState retrieves serialized group state for the given group ID.
func (s *Store) LoadGroupState(ctx context.Context, groupID *group.ID) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	path, err := s.groupStatePath(groupID)
	if err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	data, err := readWithLegacy(path, s.legacyPath(groupID, ".bin"))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, ErrGroupStateNotFound
		}
		return nil, fmt.Errorf("reading group state: %w", err)
	}
	return append([]byte(nil), data...), nil
}

// DeleteGroupState removes the persisted group state for the given group ID.
func (s *Store) DeleteGroupState(ctx context.Context, groupID *group.ID) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	path, err := s.groupStatePath(groupID)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, p := range []string{path, s.legacyPath(groupID, ".bin")} {
		if p == "" {
			continue
		}
		if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("deleting group state: %w", err)
		}
	}
	return syncDir(filepath.Dir(path))
}

// StoreSignatureKey keeps the signature private key in memory for the given group.
func (s *Store) StoreSignatureKey(ctx context.Context, groupID *group.ID, key *ciphersuite.SignaturePrivateKey) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if key == nil {
		return ErrNilSignatureKey
	}
	groupKeyValue, err := groupKey(groupID)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sigKeys[groupKeyValue] = key
	return nil
}

// LoadSignatureKey retrieves the signature private key for the given group.
func (s *Store) LoadSignatureKey(ctx context.Context, groupID *group.ID) (*ciphersuite.SignaturePrivateKey, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	groupKeyValue, err := groupKey(groupID)
	if err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	key, ok := s.sigKeys[groupKeyValue]
	if !ok {
		return nil, ErrSignatureKeyNotFound
	}
	return key, nil
}

// StoreLeafEncryptionKey persists the leaf HPKE encryption private key for the given group and leaf index.
func (s *Store) StoreLeafEncryptionKey(ctx context.Context, groupID *group.ID, leafIndex group.LeafNodeIndex, key []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	path, err := s.leafKeyPath(groupID, leafIndex)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return writeFileAtomic(path, key)
}

// LoadLeafEncryptionKey retrieves the leaf HPKE encryption private key for the given group and leaf index.
func (s *Store) LoadLeafEncryptionKey(ctx context.Context, groupID *group.ID, leafIndex group.LeafNodeIndex) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	path, err := s.leafKeyPath(groupID, leafIndex)
	if err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	data, err := readWithLegacy(path, s.legacyPath(groupID, fmt.Sprintf(".leaf.%d.bin", uint32(leafIndex))))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, ErrLeafKeyNotFound
		}
		return nil, fmt.Errorf("reading leaf key: %w", err)
	}
	return append([]byte(nil), data...), nil
}

// DeleteLeafEncryptionKeys removes every leaf key file of the given group, including temporary
// files left by an interrupted write, and drops the signature key kept in memory for it.
// Files of other groups are not touched.
func (s *Store) DeleteLeafEncryptionKeys(ctx context.Context, groupID *group.ID) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	key, err := groupKey(groupID)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.sigKeys, key)
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return fmt.Errorf("listing store directory: %w", err)
	}
	prefixes := []string{key + ".leaf."}
	if legacy := legacyGroupKey(groupID); legacy != "" {
		prefixes = append(prefixes, legacy+".leaf.")
	}
	for _, entry := range entries {
		if !hasAnyPrefix(entry.Name(), prefixes) {
			continue
		}
		if err := os.Remove(filepath.Join(s.dir, entry.Name())); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("deleting leaf key: %w", err)
		}
	}
	return syncDir(s.dir)
}

func (s *Store) groupStatePath(groupID *group.ID) (string, error) {
	key, err := groupKey(groupID)
	if err != nil {
		return "", err
	}
	return filepath.Join(s.dir, key+".bin"), nil
}

func (s *Store) leafKeyPath(groupID *group.ID, leafIndex group.LeafNodeIndex) (string, error) {
	key, err := groupKey(groupID)
	if err != nil {
		return "", err
	}
	return filepath.Join(s.dir, fmt.Sprintf("%s.leaf.%d.bin", key, uint32(leafIndex))), nil
}

// maxHexGroupIDLen is the longest group ID whose file names use its hex encoding. The longest name is a
// temporary leaf key file, hex(id) + ".leaf.4294967295.bin.tmp-" + 10 digits, which must fit in the 255
// bytes of a file name. group_id is opaque<V> (RFC 9420 §8.1), so longer IDs use a hash.
const maxHexGroupIDLen = 110

// groupKey returns the file name prefix of a group: hex(group_id), or "h-" + hex(SHA-256(group_id)) for a
// group ID longer than maxHexGroupIDLen. The "h-" prefix is not hex, so the two forms never collide.
func groupKey(groupID *group.ID) (string, error) {
	if groupID == nil {
		return "", ErrNilGroupID
	}
	id := groupID.AsSlice()
	if len(id) > maxHexGroupIDLen {
		sum := sha256.Sum256(id)
		return "h-" + hex.EncodeToString(sum[:]), nil
	}
	return hex.EncodeToString(id), nil
}

// legacyGroupKey returns the hex prefix that earlier versions used for a group ID longer than
// maxHexGroupIDLen, whose files may still be on disk, or "" when groupKey already returns it.
func legacyGroupKey(groupID *group.ID) string {
	if groupID == nil || len(groupID.AsSlice()) <= maxHexGroupIDLen {
		return ""
	}
	return hex.EncodeToString(groupID.AsSlice())
}

// legacyPath returns the path that earlier versions used for the file with suffix of a long group ID, or ""
// when there is none. Earlier versions wrote the file through a temporary name, name + ".tmp-" + a random
// number of 1 to 10 digits, so the file can exist whenever that name fits in 255 bytes with one digit.
func (s *Store) legacyPath(groupID *group.ID, suffix string) string {
	key := legacyGroupKey(groupID)
	if key == "" || len(key)+len(suffix)+len(".tmp-")+1 > 255 {
		return ""
	}
	return filepath.Join(s.dir, key+suffix)
}

// readWithLegacy reads path or, when it does not exist, legacy (if not "").
func readWithLegacy(path, legacy string) ([]byte, error) {
	data, err := os.ReadFile(path) //nolint:gosec // path is constructed from the library's own directory, not user input
	if err != nil && legacy != "" && errors.Is(err, os.ErrNotExist) {
		data, err = os.ReadFile(legacy) //nolint:gosec // path is constructed from the library's own directory, not user input
	}
	return data, err
}

func hasAnyPrefix(name string, prefixes []string) bool {
	for _, p := range prefixes {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

func writeFileAtomic(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("creating parent directory: %w", err)
	}
	tmpFile, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".tmp-*")
	if err != nil {
		return fmt.Errorf("creating temp file: %w", err)
	}
	tmpPath := tmpFile.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := tmpFile.Write(data); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("writing temp file: %w", err)
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("syncing temp file: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		return fmt.Errorf("closing temp file: %w", err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("renaming temp file: %w", err)
	}
	cleanup = false
	return syncDir(filepath.Dir(path))
}

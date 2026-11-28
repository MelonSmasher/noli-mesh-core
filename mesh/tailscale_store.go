package mesh

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"

	"tailscale.com/ipn"
)

// sealedTailscaleStore is tsnet's Server.Store in protected mode. It replaces
// the plaintext FileStore at Dir/tailscaled.state, which holds the machine and
// node private keys, with one sealed file in the same directory, so reset still
// deletes it with the rest of tsnet's directory.
type sealedTailscaleStore struct {
	mu     sync.RWMutex
	dir    string
	key    *dataKey
	sync   func(*os.File) error
	failed func() // reports a persistence failure; called without mu held.
	values map[ipn.StateKey][]byte
}

var _ ipn.StateStore = (*sealedTailscaleStore)(nil)

func openSealedTailscaleStore(dir string, key *dataKey, sync func(*os.File) error, failed func()) (*sealedTailscaleStore, error) {
	store := &sealedTailscaleStore{dir: dir, key: key, sync: sync, failed: failed, values: map[ipn.StateKey][]byte{}}
	data, found, err := readPrivateFile(filepath.Join(dir, sealedTSName), maxSealedBytes)
	if err != nil {
		return nil, err
	}
	if !found {
		return store, nil
	}
	envelope, err := parseEnvelope(data)
	if err != nil {
		return nil, err
	}
	plain, err := key.open(purposeTS, envelope)
	if err != nil {
		return nil, err
	}
	defer clear(plain)
	if json.Unmarshal(plain, &store.values) != nil || store.values == nil {
		return nil, ErrStateUnreadable
	}
	return store, nil
}

func (s *sealedTailscaleStore) ReadState(id ipn.StateKey) ([]byte, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	value, ok := s.values[id]
	if !ok {
		return nil, ipn.ErrStateNotExist
	}
	return bytes.Clone(value), nil
}

// WriteState commits the whole map atomically. Memory changes only once the
// sealed file is visible, matching the Noli state commit point.
func (s *sealedTailscaleStore) WriteState(id ipn.StateKey, value []byte) error {
	err := s.write(id, value)
	if err != nil && s.failed != nil {
		s.failed()
	}
	return err
}

func (s *sealedTailscaleStore) write(id ipn.StateKey, value []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if current, ok := s.values[id]; ok == (value != nil) && bytes.Equal(current, value) {
		return nil
	}
	next := make(map[ipn.StateKey][]byte, len(s.values)+1)
	for k, v := range s.values {
		next[k] = v
	}
	if value == nil {
		delete(next, id)
	} else {
		next[id] = bytes.Clone(value)
	}
	plain, err := json.Marshal(next)
	if err != nil || len(plain) > maxStateBytes {
		return errors.New("Tailscale state exceeds storage limit")
	}
	data, err := s.key.seal(purposeTS, plain)
	clear(plain)
	if err != nil {
		return &stateSaveError{cause: err}
	}
	err = writePrivateFile(s.dir, sealedTSName, data, s.sync)
	if err == nil || stateSaveCommitted(err) {
		s.values = next
	}
	return err
}

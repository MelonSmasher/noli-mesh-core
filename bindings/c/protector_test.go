package main

import (
	"bytes"
	"crypto/rand"
	"sync"

	"github.com/MelonSmasher/noli-mesh-core/mesh"
)

// memoryProtector is a test keystore for Go-level handle tests. It models the
// keystore contract, not its cryptography: wrapped bytes are a random token
// mapped back to the data key. The C harness exercises the real callbacks.
type memoryProtector struct {
	mu   sync.Mutex
	keys map[string][2][]byte // generation -> token, data key
}

func newMemoryProtector() *memoryProtector {
	return &memoryProtector{keys: map[string][2][]byte{}}
}

func (p *memoryProtector) Wrap(generation string, dataKey []byte) ([]byte, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	token := make([]byte, 16)
	rand.Read(token)
	p.keys[generation] = [2][]byte{token, bytes.Clone(dataKey)}
	return token, nil
}

func (p *memoryProtector) Unwrap(generation string, wrapped []byte) ([]byte, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	entry, ok := p.keys[generation]
	if !ok || !bytes.Equal(entry[0], wrapped) {
		return nil, mesh.ErrKeyMissing
	}
	return bytes.Clone(entry[1]), nil
}

func (p *memoryProtector) Count(except string) (int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	count := 0
	for generation := range p.keys {
		if generation != except {
			count++
		}
	}
	return count, nil
}

func (p *memoryProtector) Prune(keep string) (int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	removed := 0
	for generation := range p.keys {
		if generation != keep {
			delete(p.keys, generation)
			removed++
		}
	}
	return removed, nil
}

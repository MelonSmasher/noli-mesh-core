package mesh

import (
	"crypto/cipher"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"

	"golang.org/x/crypto/chacha20poly1305"
)

// KeyProtector is the platform half of protected state. It holds wrapping keys
// in the platform keystore (iOS Keychain/Secure Enclave, Android Keystore) and
// never returns them; the core only sees the 32-byte data keys it asked to wrap.
//
// The core generates data keys, encrypts all state with XChaCha20-Poly1305 and
// owns atomicity, generations, reset and recovery. Data keys and the plaintext
// application identity and tsnet state live in this process's memory while a
// node is open: hardware wrapping does not make the Ed25519 or Tailscale keys
// hardware-resident, and it does not protect them from code in this process.
//
// A generation names one platform wrapping key. One protector namespace backs
// exactly one state directory; Prune removes every other generation. The core
// prunes only after the state that needs the kept generation is durable, so
// surviving keys stay as evidence (Count) or recovery keys until then.
// Implementations must be safe for use from any goroutine, must not call back
// into the core, and must report failures with the sentinel errors below.
type KeyProtector interface {
	// Wrap encrypts dataKey under the wrapping key of generation, creating that
	// key first if it does not exist.
	Wrap(generation string, dataKey []byte) ([]byte, error)
	// Unwrap returns the data key. It returns ErrKeyMissing only when the
	// wrapping key of generation definitively does not exist or rejects
	// wrapped (deleted, invalidated, orphaned by a signing-team change).
	Unwrap(generation string, wrapped []byte) ([]byte, error)
	// Count reports how many wrapping keys exist other than except (all keys
	// when except is empty) without changing any of them.
	Count(except string) (int, error)
	// Prune deletes every wrapping key except keep (all keys when keep is
	// empty) and reports how many it deleted. Absent keys are not an error.
	Prune(keep string) (int, error)
}

// Protected-state failures. Platform protectors return these (optionally
// wrapped); the core reports them with static text and never parses messages.
var (
	// ErrKeyLocked means the key exists but cannot be used until the device is
	// unlocked or the user authenticates. State is left untouched.
	ErrKeyLocked = errors.New("protected storage key is locked; unlock the device and retry")
	// ErrKeyMissing means the wrapping key for existing state no longer exists.
	ErrKeyMissing = errors.New("protected storage key is missing")
	// ErrKeyUnavailable is any other keystore failure. State is left untouched.
	ErrKeyUnavailable = errors.New("protected storage is unavailable; retry later")
	// ErrResetIncomplete means a reset committed the new identity, removed
	// every pairing and closed every stream, but could not finish (for
	// example the keystore locked before the old key was deleted). The old
	// identity is gone; networking stays refused until a retried reset or
	// the next Open completes it.
	ErrResetIncomplete = errors.New("reset replaced this identity but could not finish; retry Log out and reset")
	// ErrStateUnreadable means stored state exists but fails authentication or
	// validation. It is never repaired silently; ResetProtectedState discards it.
	ErrStateUnreadable = errors.New("cannot read mesh state")
)

// Conditions reported once in Status.StateReset after protected state was
// discarded and replaced with a new identity. The phone must re-pair; servers
// keep the old controller grant until it is revoked there.
const (
	// Wrapping keys existed without state in the app container, for example
	// after reinstall when iOS kept Keychain items.
	StateResetKeyWithoutState = "protected_key_without_state"
	// State existed but its wrapping key did not, for example after a signing
	// team or app ID prefix change, a restore onto another device, or keystore
	// invalidation.
	StateResetKeyMissing = "protected_key_missing"
	// Plaintext state from an unprotected build was found and deleted.
	StateResetUnprotected = "unprotected_state_discarded"
)

type protectedError struct {
	kind  error
	cause error
}

// resetIncompleteError reports a failure after a reset's commit point. It
// matches ErrResetIncomplete; the keystore cause stays reachable by unwrapping.
type resetIncompleteError struct{ cause error }

func (e *resetIncompleteError) Error() string        { return ErrResetIncomplete.Error() }
func (e *resetIncompleteError) Is(target error) bool { return target == ErrResetIncomplete }
func (e *resetIncompleteError) Unwrap() error        { return e.cause }

func (e *protectedError) Error() string        { return e.kind.Error() }
func (e *protectedError) Is(target error) bool { return target == e.kind }
func (e *protectedError) Unwrap() error        { return e.cause }

// keyFailure maps a protector error to a static sentinel. Only an explicit
// ErrKeyMissing may lead to discarding state.
func keyFailure(err error) error {
	for _, kind := range []error{ErrKeyLocked, ErrKeyMissing, ErrKeyUnavailable} {
		if errors.Is(err, kind) {
			return &protectedError{kind: kind, cause: err}
		}
	}
	return &protectedError{kind: ErrKeyUnavailable, cause: err}
}

const (
	sealedVersion   = 1
	dataKeySize     = chacha20poly1305.KeySize
	sealedStateName = "state.sealed"
	sealedTSName    = "tailscaled.state.sealed"
	purposeState    = "state"
	purposeTS       = "tailscale"
	// Base64 and the envelope roughly add a third to the plaintext limit.
	maxSealedBytes = 2 * maxStateBytes
)

type dataKey struct {
	generation string
	wrapped    []byte
	aead       cipher.AEAD
}

type sealedEnvelope struct {
	Version    int    `json:"version"`
	Generation string `json:"generation"`
	WrappedKey []byte `json:"wrapped_key,omitempty"`
	Nonce      []byte `json:"nonce"`
	Ciphertext []byte `json:"ciphertext"`
}

func newDataKey(keys KeyProtector) (*dataKey, error) {
	var id [16]byte
	raw := make([]byte, dataKeySize)
	if _, err := rand.Read(id[:]); err != nil {
		return nil, err
	}
	if _, err := rand.Read(raw); err != nil {
		return nil, err
	}
	defer clear(raw)
	generation := hex.EncodeToString(id[:])
	wrapped, err := keys.Wrap(generation, raw)
	if err != nil {
		return nil, keyFailure(err)
	}
	if len(wrapped) == 0 {
		return nil, &protectedError{kind: ErrKeyUnavailable, cause: errors.New("empty wrapped key")}
	}
	return makeDataKey(generation, wrapped, raw)
}

func unwrapDataKey(keys KeyProtector, generation string, wrapped []byte) (*dataKey, error) {
	raw, err := keys.Unwrap(generation, wrapped)
	if err != nil {
		return nil, keyFailure(err)
	}
	defer clear(raw)
	if len(raw) != dataKeySize {
		return nil, &protectedError{kind: ErrKeyUnavailable, cause: errors.New("unwrapped key has the wrong size")}
	}
	return makeDataKey(generation, wrapped, raw)
}

func makeDataKey(generation string, wrapped, raw []byte) (*dataKey, error) {
	aead, err := chacha20poly1305.NewX(raw)
	if err != nil {
		return nil, err
	}
	return &dataKey{generation: generation, wrapped: append([]byte(nil), wrapped...), aead: aead}, nil
}

func sealedAAD(purpose, generation string) []byte {
	return []byte("noli-mesh sealed v1\x00" + purpose + "\x00" + generation)
}

// seal encrypts plain for purpose. The state file also carries the wrapped key
// so that one rename commits both the key generation and the state it opens.
func (k *dataKey) seal(purpose string, plain []byte) ([]byte, error) {
	nonce := make([]byte, k.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	envelope := sealedEnvelope{Version: sealedVersion, Generation: k.generation, Nonce: nonce,
		Ciphertext: k.aead.Seal(nil, nonce, plain, sealedAAD(purpose, k.generation))}
	if purpose == purposeState {
		envelope.WrappedKey = k.wrapped
	}
	return json.Marshal(envelope)
}

func parseEnvelope(data []byte) (sealedEnvelope, error) {
	var envelope sealedEnvelope
	if json.Unmarshal(data, &envelope) != nil || envelope.Version != sealedVersion ||
		len(envelope.Generation) != 32 || len(envelope.Nonce) != chacha20poly1305.NonceSizeX {
		return envelope, ErrStateUnreadable
	}
	if _, err := hex.DecodeString(envelope.Generation); err != nil {
		return envelope, ErrStateUnreadable
	}
	return envelope, nil
}

// open authenticates an envelope written by seal under this key generation.
func (k *dataKey) open(purpose string, envelope sealedEnvelope) ([]byte, error) {
	if envelope.Generation != k.generation {
		return nil, ErrStateUnreadable
	}
	plain, err := k.aead.Open(nil, envelope.Nonce, envelope.Ciphertext, sealedAAD(purpose, k.generation))
	if err != nil {
		return nil, ErrStateUnreadable
	}
	return plain, nil
}

// DiscardProtectedState is the explicit recovery for protected state that Open
// refuses with ErrStateUnreadable. It takes the same exclusive lock as Open, so
// it fails while a node is open, destroys every wrapping key of protector and
// then deletes the state files. The next Open creates a new identity; servers
// keep the old controller grant until it is revoked there.
func DiscardProtectedState(dir string, protector KeyProtector) error {
	if protector == nil {
		return &protectedError{kind: ErrKeyUnavailable, cause: errors.New("nil key protector")}
	}
	store, err := lockStore(dir)
	if err != nil {
		return err
	}
	defer store.close()
	// Keys first: if deleting files is interrupted, nothing left can be opened.
	if _, err := protector.Prune(""); err != nil {
		return keyFailure(err)
	}
	for _, name := range []string{sealedStateName, "state.json"} {
		if err := os.Remove(filepath.Join(dir, name)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return errors.New("cannot delete mesh state")
		}
	}
	if err := store.clearTailscale(); err != nil {
		return err
	}
	return store.syncDir()
}

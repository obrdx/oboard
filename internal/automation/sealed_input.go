package automation

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"

	"github.com/OboardProject/oboard/internal/security"
)

// Sealed input keeps a write-only operation value, such as a plugin instance
// secret, out of every persisted changeset. The value is encrypted with the
// Controller session secret before the operation is stored and decrypted only
// when it is handed to the capability's validator or handler. The stored form
// is "sealed:v1:<fingerprint>:<ciphertext>"; the fingerprint is a keyed HMAC so
// idempotent replays compare equal without decrypting, and it never reveals
// the value.
const (
	sealedInputPrefix  = "sealed:v1:"
	sealedInputPurpose = "automation-sealed-input"
	redactedInputValue = "[REDACTED]"
)

var errSealedInputUnavailable = errors.New("sealed input is unavailable in this Controller build")

// SetInputSealKey enables sealed input. Without a key, capabilities that
// declare sealed fields are refused instead of storing the value in clear.
func (s *Service) SetInputSealKey(key string) {
	s.mu.Lock()
	s.sealKey = key
	s.mu.Unlock()
}

func (s *Service) inputSealKey() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.sealKey
}

func (s *Service) sealInput(input json.RawMessage, fields []string) (json.RawMessage, error) {
	if len(fields) == 0 {
		return input, nil
	}
	key := s.inputSealKey()
	if key == "" {
		return nil, errSealedInputUnavailable
	}
	var object map[string]json.RawMessage
	if err := json.Unmarshal(input, &object); err != nil {
		return nil, err
	}
	for _, field := range fields {
		if err := sealFieldPath(object, field, strings.Split(field, "."), key); err != nil {
			return nil, err
		}
	}
	sealed, err := json.Marshal(object)
	if err != nil {
		return nil, err
	}
	return canonicalObject(sealed)
}

func sealFieldPath(object map[string]json.RawMessage, fullPath string, segments []string, key string) error {
	if len(segments) == 0 {
		return nil
	}
	raw, ok := object[segments[0]]
	if !ok || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return nil
	}
	if len(segments) > 1 {
		var nested map[string]json.RawMessage
		if err := json.Unmarshal(raw, &nested); err != nil || nested == nil {
			return nil
		}
		if err := sealFieldPath(nested, fullPath, segments[1:], key); err != nil {
			return err
		}
		encoded, err := json.Marshal(nested)
		if err != nil {
			return err
		}
		object[segments[0]] = encoded
		return nil
	}
	var value string
	if err := json.Unmarshal(raw, &value); err != nil {
		return errors.New(fullPath + " must be a string")
	}
	if strings.HasPrefix(value, sealedInputPrefix) {
		return errors.New(fullPath + " must not be a sealed value")
	}
	mac := hmac.New(sha256.New, []byte(key))
	mac.Write([]byte(sealedInputPurpose + "\x00" + fullPath + "\x00" + value))
	ciphertext, err := security.EncryptSecret(key, sealedInputPurpose, value)
	if err != nil {
		return err
	}
	encoded, err := json.Marshal(sealedInputPrefix + hex.EncodeToString(mac.Sum(nil)) + ":" + ciphertext)
	if err != nil {
		return err
	}
	object[segments[0]] = encoded
	return nil
}

// openInput returns the operation input with sealed fields decrypted. It is
// used only on the way into a validator or handler; the result is never
// stored.
func (s *Service) openInput(capabilityName string, input json.RawMessage) (json.RawMessage, error) {
	descriptor, ok := s.catalog.Get(capabilityName)
	if !ok || len(descriptor.SealedInput) == 0 {
		return input, nil
	}
	key := s.inputSealKey()
	if key == "" {
		return nil, errSealedInputUnavailable
	}
	return openInputFields(input, descriptor.SealedInput, key)
}

func openInputFields(input json.RawMessage, fields []string, key string) (json.RawMessage, error) {
	var object map[string]json.RawMessage
	if err := json.Unmarshal(input, &object); err != nil {
		return nil, err
	}
	for _, field := range fields {
		if err := openFieldPath(object, field, strings.Split(field, "."), key); err != nil {
			return nil, err
		}
	}
	return json.Marshal(object)
}

func openFieldPath(object map[string]json.RawMessage, fullPath string, segments []string, key string) error {
	if len(segments) == 0 {
		return nil
	}
	raw, ok := object[segments[0]]
	if !ok || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return nil
	}
	if len(segments) > 1 {
		var nested map[string]json.RawMessage
		if err := json.Unmarshal(raw, &nested); err != nil || nested == nil {
			return nil
		}
		if err := openFieldPath(nested, fullPath, segments[1:], key); err != nil {
			return err
		}
		encoded, err := json.Marshal(nested)
		if err != nil {
			return err
		}
		object[segments[0]] = encoded
		return nil
	}
	var value string
	if err := json.Unmarshal(raw, &value); err != nil {
		return errors.New(fullPath + " must be a string")
	}
	if !strings.HasPrefix(value, sealedInputPrefix) {
		// A draft that is validated without being stored still carries
		// the caller's value; only stored operations are sealed.
		return nil
	}
	rest := strings.TrimPrefix(value, sealedInputPrefix)
	separator := strings.IndexByte(rest, ':')
	if separator < 0 {
		return errors.New(fullPath + " is not sealed")
	}
	plain, err := security.DecryptSecret(key, sealedInputPurpose, rest[separator+1:])
	if err != nil {
		return errors.New(fullPath + " cannot be unsealed")
	}
	encoded, err := json.Marshal(plain)
	if err != nil {
		return err
	}
	object[segments[0]] = encoded
	return nil
}

// sealedDigestForm drops the ciphertext from sealed values so two seals of
// the same value compare equal in the request digest.
func sealedDigestForm(input json.RawMessage) json.RawMessage {
	if !strings.Contains(string(input), sealedInputPrefix) {
		return input
	}
	var object map[string]json.RawMessage
	if err := json.Unmarshal(input, &object); err != nil {
		return input
	}
	normalizeSealedDigestObject(object)
	out, err := json.Marshal(object)
	if err != nil {
		return input
	}
	return out
}

func normalizeSealedDigestObject(object map[string]json.RawMessage) {
	for field, raw := range object {
		var value string
		if json.Unmarshal(raw, &value) == nil {
			if strings.HasPrefix(value, sealedInputPrefix) {
				rest := strings.TrimPrefix(value, sealedInputPrefix)
				if separator := strings.IndexByte(rest, ':'); separator >= 0 {
					rest = rest[:separator]
				}
				if encoded, err := json.Marshal(sealedInputPrefix + rest); err == nil {
					object[field] = encoded
				}
			}
			continue
		}
		var nested map[string]json.RawMessage
		if json.Unmarshal(raw, &nested) == nil && nested != nil {
			normalizeSealedDigestObject(nested)
			if encoded, err := json.Marshal(nested); err == nil {
				object[field] = encoded
			}
		}
	}
}

// RedactOperationInput returns a presentation-safe copy of an operation's JSON
// input with declared sensitive/sealed fields and sealed ciphertexts replaced
// by "[REDACTED]". It is intended for read views (MCP changesets and REST API).
func (s *Service) RedactOperationInput(capabilityName string, input json.RawMessage) json.RawMessage {
	var fields []string
	if descriptor, ok := s.catalog.Get(capabilityName); ok {
		fields = make([]string, 0, len(descriptor.SensitiveInput)+len(descriptor.SealedInput))
		fields = append(fields, descriptor.SensitiveInput...)
		fields = append(fields, descriptor.SealedInput...)
	}
	return RedactInput(fields, input)
}

// RedactInput replaces any field matching sensitiveFields (by exact dotted path
// or matching object key name) and any sealed ciphertext string with
// "[REDACTED]".
func RedactInput(sensitiveFields []string, input json.RawMessage) json.RawMessage {
	trimmed := bytes.TrimSpace(input)
	if len(trimmed) == 0 {
		return json.RawMessage(`{}`)
	}
	var root any
	decoder := json.NewDecoder(bytes.NewReader(trimmed))
	decoder.UseNumber()
	if err := decoder.Decode(&root); err != nil {
		return input
	}
	exactPaths := map[string]bool{}
	keyNames := map[string]bool{}
	for _, field := range sensitiveFields {
		field = strings.TrimSpace(field)
		if field == "" {
			continue
		}
		exactPaths[field] = true
		if !strings.Contains(field, ".") {
			keyNames[field] = true
		}
	}
	redacted := redactInputValue(root, "", exactPaths, keyNames)
	out, err := json.Marshal(redacted)
	if err != nil {
		return input
	}
	return out
}

func redactInputValue(value any, path string, exactPaths, keyNames map[string]bool) any {
	switch typed := value.(type) {
	case map[string]any:
		out := make(map[string]any, len(typed))
		for key, item := range typed {
			nextPath := key
			if path != "" {
				nextPath = path + "." + key
			}
			if exactPaths[nextPath] || keyNames[key] {
				if item != nil {
					out[key] = redactedInputValue
					continue
				}
			}
			out[key] = redactInputValue(item, nextPath, exactPaths, keyNames)
		}
		return out
	case []any:
		out := make([]any, len(typed))
		for i, item := range typed {
			out[i] = redactInputValue(item, path, exactPaths, keyNames)
		}
		return out
	case string:
		if strings.HasPrefix(typed, sealedInputPrefix) {
			return redactedInputValue
		}
		return typed
	default:
		return value
	}
}

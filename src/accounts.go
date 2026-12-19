package main

import (
	"crypto/subtle"
	"fmt"
	"os"
	"strings"

	"github.com/smlx/hashy/pkg/pwhash/sha512crypt"
)

var sha512cryptFn = sha512crypt.Function{}

// storedPrefix is what DMS/dovecot put before the raw $6$ hash in
// postfix-accounts.cf field 2: "{SHA512-CRYPT}$6$...".
const storedPrefix = "{SHA512-CRYPT}"

// makeHash returns the accounts.cf field-2 value for plaintext: a fresh
// random 16-char salt, 5000 rounds (glibc default), dovecot-compatible
// encoding.
func makeHash(plaintext string) (string, error) {
	salt, err := sha512cryptFn.GenerateSalt()
	if err != nil {
		return "", fmt.Errorf("salt: %w", err)
	}
	digest, err := sha512cryptFn.Hash([]byte(plaintext), salt, sha512cryptFn.DefaultCost())
	if err != nil {
		return "", fmt.Errorf("hash: %w", err)
	}
	return storedPrefix + formatGlibc(digest, salt, sha512cryptFn.DefaultCost()), nil
}

// formatGlibc renders the canonical crypt(3) string. hashy's Format always
// emits rounds=; glibc (and therefore doveadm pw output) omits it when the
// cost is the default, so we normalize to the same shape.
func formatGlibc(digest, salt []byte, cost uint) string {
	full := sha512cryptFn.Format(digest, salt, cost)
	if cost == sha512cryptFn.DefaultCost() {
		return strings.Replace(full, "rounds=5000$", "", 1)
	}
	return full
}

// verifyPlaintext reports whether stored ("{SHA512-CRYPT}$6$...") matches
// plaintext. Both encoding styles seen in the wild are accepted: rounds
// omitted (glibc default form) and rounds=5000 explicit.
func verifyPlaintext(stored, plaintext string) bool {
	encoded := strings.TrimPrefix(stored, storedPrefix)
	_, salt, cost, err := sha512cryptFn.Parse([]byte(encoded))
	if err != nil {
		return false
	}
	recomputed, err := sha512cryptFn.Hash([]byte(plaintext), salt, cost)
	if err != nil {
		return false
	}
	encodedRecomputed := sha512cryptFn.Format(recomputed, salt, cost)
	candidates := []string{encodedRecomputed, formatGlibc(recomputed, salt, cost)}
	for _, c := range candidates {
		if subtle.ConstantTimeCompare([]byte(c), []byte(encoded)) == 1 {
			return true
		}
	}
	return false
}

// replacePassword returns lines with field 2 replaced for user. Unknown
// logins yield an unchanged slice (caller detects via compare). Comments,
// blank lines, attribute fields and line order are preserved.
func replacePassword(lines []string, user, newHash string) []string {
	out := make([]string, len(lines))
	target := strings.ToLower(user)
	changed := false
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			out[i] = line
			continue
		}
		fields := strings.Split(strings.TrimSuffix(line, "\n"), "|")
		if strings.ToLower(strings.TrimSpace(fields[0])) == target {
			fields[1] = newHash
			nl := "\n"
			if !strings.HasSuffix(line, "\n") {
				nl = ""
			}
			line = strings.Join(fields, "|") + nl
			changed = true
		}
		out[i] = line
	}
	if !changed {
		return lines
	}
	return out
}

// readLines returns the file's lines with terminators preserved.
func readLines(path string) ([]string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if len(data) == 0 {
		return nil, nil
	}
	lines := strings.SplitAfter(string(data), "\n")
	// SplitAfter leaves a trailing empty element for content ending in \n
	if lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	return lines, nil
}

// writeAtomic replaces path with text via a same-directory temp file,
// matching what the DMS change detector expects to observe.
func writeAtomic(path, text string) error {
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	if _, err := f.WriteString(text); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, path)
}

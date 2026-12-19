package main

import (
	"crypto/rand"
	"crypto/subtle"
	"fmt"
	"os"
	"strings"

	gehirn "github.com/GehirnInc/crypt"
	_ "github.com/GehirnInc/crypt/sha512_crypt"
)

// sha512Crypter implements SHA512-crypt ($6$) in pure Go, a port of Ulrich
// Drepper's published algorithm — the same one glibc crypt(3) and therefore
// dovecot's SHA512-CRYPT scheme run. (An earlier revision used
// github.com/smlx/hashy; it emitted invalid digests for roughly 4% of
// password/salt pairs — dovecot rejected them at login — so it is banned
// here on correctness grounds, not taste.)
var sha512Crypter = gehirn.SHA512.New()

// storedPrefix is what DMS/dovecot put before the raw $6$ hash in
// postfix-accounts.cf field 2: "{SHA512-CRYPT}$6$...".
const storedPrefix = "{SHA512-CRYPT}"

// saltAlphabet is the crypt(3) salt charset [./A-Za-z0-9]; its 64 characters
// divide a byte's 256 values evenly, so the reduction is unbiased.
const saltAlphabet = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

func generateSalt(n int) (string, error) {
	raw := make([]byte, n)
	if _, err := rand.Read(raw); err != nil {
		return "", fmt.Errorf("salt: %w", err)
	}
	salt := make([]byte, n)
	for i, b := range raw {
		salt[i] = saltAlphabet[b%byte(len(saltAlphabet))]
	}
	return string(salt), nil
}

// hashWithSalt renders the glibc form for plaintext; spec is what goes
// between the "$6$" marker and the digest: "salt" or "rounds=N$salt".
// The trailing "$" must NOT be included — the underlying library parses it
// as part of the salt whenever a rounds= field is present.
func hashWithSalt(plaintext, spec string) (string, error) {
	enc, err := sha512Crypter.Generate([]byte(plaintext), []byte("$6$"+spec))
	if err != nil {
		return "", fmt.Errorf("hash: %w", err)
	}
	return string(enc), nil
}

// makeHash returns the accounts.cf field-2 value for plaintext: a fresh
// random 16-char salt, default rounds and no rounds= marker — the exact
// shape of doveadm pw -s SHA512-CRYPT output.
func makeHash(plaintext string) (string, error) {
	salt, err := generateSalt(16)
	if err != nil {
		return "", err
	}
	enc, err := hashWithSalt(plaintext, salt)
	if err != nil {
		return "", err
	}
	return storedPrefix + enc, nil
}

// verifyPlaintext reports whether stored ("{SHA512-CRYPT}$6$...") matches
// plaintext. Both encoding styles seen in the wild are accepted: rounds
// omitted (glibc default form) and rounds=5000 explicit.
func verifyPlaintext(stored, plaintext string) bool {
	encoded := strings.TrimPrefix(stored, storedPrefix)
	spec, ok := cryptSpec(encoded)
	if !ok {
		return false
	}
	recomputed, err := hashWithSalt(plaintext, spec)
	if err != nil {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(recomputed), []byte(encoded)) == 1
}

// cryptSpec re-derives the hashWithSalt spec from a stored $6$ encoding.
// Verification goes through our own parse because the library's Verify
// misparses round-specified hashes.
func cryptSpec(encoded string) (string, bool) {
	rest, ok := strings.CutPrefix(encoded, "$6$")
	if !ok {
		return "", false
	}
	if after, isRounds := strings.TrimPrefix(rest, "rounds="), strings.HasPrefix(rest, "rounds="); isRounds {
		rounds, afterSalt, ok := strings.Cut(after, "$")
		if !ok || rounds == "" {
			return "", false
		}
		salt, _, ok := strings.Cut(afterSalt, "$")
		if !ok || salt == "" {
			return "", false
		}
		return "rounds=" + rounds + "$" + salt, true
	}
	salt, _, _ := strings.Cut(rest, "$")
	if salt == "" {
		return "", false
	}
	return salt, true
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
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644) //nolint:gosec // mode matches how DMS itself provisions postfix-accounts.cf
	if err != nil {
		return err
	}
	if _, err := f.WriteString(text); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, path)
}

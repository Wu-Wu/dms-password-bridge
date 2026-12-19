package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func hashOf(t *testing.T, pw string) string {
	t.Helper()
	h, err := makeHash(pw)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func writeAccountsPair(t *testing.T, dir string, hashA, hashB string) (string, string) {
	t.Helper()
	fA := filepath.Join(dir, "cf-m15")
	fB := filepath.Join(dir, "cf-m16")
	// Identical seed except for the user's domain, per DMS FILE layout.
	if err := os.WriteFile(fA, []byte("user@m15.test|"+hashA+"\nuser@m16.test|"+hashA+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fB, []byte("user@m15.test|"+hashA+"\nuser@m16.test|"+hashB+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return fA, fB
}

// hashFor returns the stored scheme hash for login, or "" when absent. A fresh
// makeHash can never be string-compared to a written one (random salt), so
// replacement is proven by "present and different" plus a live fake-IMAP login.
func hashFor(t *testing.T, path, login string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(string(data), "\n") {
		l, h, ok := strings.Cut(line, "|")
		if ok && l == login {
			return h
		}
	}
	return ""
}

// Fan-out: one change must land in every accounts file.
func TestChangeFansOutToAllFiles(t *testing.T) {
	dir := t.TempDir()
	oldHash := hashOf(t, "oldpass")
	fA, fB := writeAccountsPair(t, dir, oldHash, oldHash)

	fakeAddr := startFakeIMAP(t, fA) // fake verifies against fA
	host, portStr, _ := strings.Cut(fakeAddr, ":")
	cfg := config{
		token: "tok", accountsFiles: []string{fA, fB},
		imap:        endpoint{host: host, port: toPort(t, portStr)},
		imapTimeout: 5 * time.Second, minLength: 8,
	}
	b := newBridge(cfg)

	if code, body := b.change("user@m15.test", "oldpass", "newpassword"); code != 200 || body != "ok" {
		t.Fatalf("change: %d %s", code, body)
	}
	for _, f := range []string{fA, fB} {
		if h := hashFor(t, f, "user@m15.test"); h == "" || h == oldHash {
			t.Fatalf("%s: hash not replaced (%q)", f, h)
		}
	}
	// The fake IMAP keeps reading fA: the new password must authenticate there,
	// proving the fanned-out hash is the effective credential.
	checker := imapChecker{host: host, port: toPort(t, portStr), timeout: 5 * time.Second}
	if !checker.loginOK("user@m15.test", "newpassword") {
		t.Fatal("new password rejected by fake IMAP after fan-out")
	}
	// Unknown-user check applies across files too.
	if code, body := b.change("ghost@m15.test", "oldpass", "newpassword"); code != 404 || body != "user unknown" {
		t.Fatalf("ghost: %d %s", code, body)
	}
}

// Domain routing: verification must hit the mapped server, not the fallback.
func TestChangeVerifiesOnDomainServer(t *testing.T) {
	dir := t.TempDir()
	oldHash, otherHash := hashOf(t, "oldpass"), hashOf(t, "otherpass")
	// fB stores user@m16.test with otherHash, so only the m16 fake can verify it.
	fA, fB := writeAccountsPair(t, dir, oldHash, otherHash)

	addrA := startFakeIMAP(t, fA) // accepts "oldpass" for both users
	addrB := startFakeIMAP(t, fB) // accepts oldpass@m15, otherpass@m16
	hostA, portA, _ := strings.Cut(addrA, ":")
	hostB, portB, _ := strings.Cut(addrB, ":")

	cfg := config{
		token: "tok", accountsFiles: []string{fA, fB},
		imap:         endpoint{host: hostA, port: toPort(t, portA)},
		imapByDomain: map[string]endpoint{"m16.test": {host: hostB, port: toPort(t, portB)}},
		imapTimeout:  5 * time.Second, minLength: 8,
	}
	b := newBridge(cfg)

	// Wrong current password against the mapped server: proves m16 went to B
	// (the fallback A would have accepted "oldpass" for that user).
	if code, body := b.change("user@m16.test", "oldpass", "newpassword"); code != 403 || body != "authentication failed" {
		t.Fatalf("routed change: %d %s", code, body)
	}
	// Correct password for the mapped server succeeds and fans out.
	if code, body := b.change("user@m16.test", "otherpass", "newpassword"); code != 200 || body != "ok" {
		t.Fatalf("mapped change: %d %s", code, body)
	}
	for _, f := range []string{fA, fB} {
		if h := hashFor(t, f, "user@m16.test"); h == "" || h == oldHash || h == otherHash {
			t.Fatalf("%s: fan-out after mapped change missing (%q)", f, h)
		}
	}
	// m15 keeps using the fallback server.
	if code, body := b.change("user@m15.test", "oldpass", "newpassword"); code != 200 || body != "ok" {
		t.Fatalf("fallback change: %d %s", code, body)
	}
}

func TestParseAccountsFilesAndDomainEndpoints(t *testing.T) {
	files, err := parseAccountsFiles(" /a/cf , /b/cf , /a/cf ")
	if err != nil || len(files) != 2 || files[0] != "/a/cf" || files[1] != "/b/cf" {
		t.Fatalf("files: %v %v", files, err)
	}
	if _, err := parseAccountsFiles("/a,,/b"); err == nil {
		t.Fatal("empty list entry accepted")
	}

	ep, err := parseDomainEndpoints("m15.test=tls://mail15:143;M16.TEST=ssl://mail16")
	if err != nil || len(ep) != 2 {
		t.Fatalf("endpoints: %v %v", ep, err)
	}
	if e := ep["m15.test"]; e.host != "mail15" || e.port != 143 || !e.startTLS {
		t.Fatalf("m15 endpoint: %+v", e)
	}
	if e := ep["m16.test"]; e.host != "mail16" || e.port != 993 || !e.sslMode {
		t.Fatalf("m16 endpoint (domain lowercased, scheme default port): %+v", e)
	}
	if _, err := parseDomainEndpoints("broken-entry"); err == nil {
		t.Fatal("pairless entry accepted")
	}
}

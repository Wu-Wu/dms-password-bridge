package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestE2E runs the real handler stack against
// a fake IMAP that validates against the live accounts file, so the new hash
// is proven to be the effective credential end to end.
func TestE2E(t *testing.T) {
	dir := t.TempDir()
	accounts := filepath.Join(dir, "postfix-accounts.cf")
	oldHash, err := makeHash("oldpass")
	if err != nil {
		t.Fatal(err)
	}
	initial := "user@example.com|" + oldHash + "|userdb_quota_rule=*\n# a comment\n"
	if err := os.WriteFile(accounts, []byte(initial), 0o644); err != nil {
		t.Fatal(err)
	}

	imapAddr := startFakeIMAP(t, accounts)
	host, portStr, _ := strings.Cut(imapAddr, ":")

	cfg := config{
		token: "test-token", accountsFiles: []string{accounts},
		imap:        endpoint{host: host, port: toPort(t, portStr)},
		imapTimeout: 5 * time.Second, minLength: 8,
	}
	srv := httptest.NewServer(newMux(newBridge(cfg)))
	t.Cleanup(srv.Close)
	base := srv.URL

	do := func(method, url string, body string) (int, string) {
		t.Helper()
		var rd io.Reader
		if body != "" {
			rd = strings.NewReader(body)
		}
		req, err := http.NewRequest(method, url, rd)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		resp, err := srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}

	if code, body := do("GET", base+"/healthz", ""); code != 200 || body != "ok" {
		t.Fatalf("healthz: %d %s", code, body)
	}
	if code, _ := do("GET", base+"/change/"+cfg.token, ""); code != 405 {
		t.Errorf("GET on change path: want 405, got %d", code)
	}
	if code, _ := do("POST", base+"/nope", "user=u"); code != 404 {
		t.Errorf("unknown path: want 404, got %d", code)
	}

	const form = "user=user@example.com&curpass=oldpass&newpass=brand-new-pass"
	if code, body := do("POST", base+"/change/wrong-token", form); code != 403 || body != "forbidden" {
		t.Errorf("bad token: %d %s", code, body)
	}
	if code, body := do("POST", base+"/change/"+cfg.token,
		"user=user@example.com&curpass=bad&newpass=brand-new-pass"); code != 403 || body != "authentication failed" {
		t.Errorf("wrong curpass: %d %s", code, body)
	}
	if code, body := do("POST", base+"/change/"+cfg.token,
		"user=user@example.com&curpass=oldpass&newpass=short"); code != 400 || body != "password too short" {
		t.Errorf("short password: %d %s", code, body)
	}
	if code, body := do("POST", base+"/change/"+cfg.token,
		"user=ghost@example.com&curpass=oldpass&newpass=brand-new-pass"); code != 404 || body != "user unknown" {
		t.Errorf("unknown user: %d %s", code, body)
	}

	if code, body := do("POST", base+"/change/"+cfg.token, form); code != 200 || body != "ok" {
		t.Fatalf("happy path: %d %s", code, body)
	}
	data, err := os.ReadFile(accounts)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	if len(lines) != 2 || lines[1] != "# a comment" {
		t.Fatalf("comment line lost: %q", data)
	}
	fields := strings.Split(lines[0], "|")
	if fields[0] != "user@example.com" || fields[2] != "userdb_quota_rule=*" {
		t.Errorf("line layout broken: %q", lines[0])
	}
	if !strings.HasPrefix(fields[1], storedPrefix+"$6$") {
		t.Errorf("stored hash shape: %q", fields[1])
	}
	if !verifyPlaintext(fields[1], "brand-new-pass") {
		t.Error("stored hash does not verify new password")
	}
	if _, err := os.Stat(accounts + ".tmp"); !os.IsNotExist(err) {
		t.Error("tmp file left behind")
	}

	// the new hash is the effective credential now: old password replay must
	// fail and a second change authenticating with the new one must pass
	if code, _ := do("POST", base+"/change/"+cfg.token, form); code != 403 {
		t.Errorf("old password replay: want 403, got %d", code)
	}
	if code, body := do("POST", base+"/change/"+cfg.token,
		"user=user@example.com&curpass=brand-new-pass&newpass=another-pass"); code != 200 || body != "ok" {
		t.Errorf("second change with new password: %d %s", code, body)
	}

	// healthz must report an unwritable accounts file (meaningless as root)
	if os.Geteuid() != 0 {
		if err := os.Chmod(accounts, 0o444); err != nil {
			t.Fatal(err)
		}
		if code, body := do("GET", base+"/healthz", ""); code != 503 || body != "unavailable" {
			t.Errorf("healthz on read-only file: %d %s", code, body)
		}
		if err := os.Chmod(accounts, 0o644); err != nil {
			t.Fatal(err)
		}
	} else {
		t.Log("running as root: read-only healthz case skipped")
	}
}

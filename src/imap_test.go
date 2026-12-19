package main

import (
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestIMAPLoginOK(t *testing.T) {
	dir := t.TempDir()
	accounts := filepath.Join(dir, "postfix-accounts.cf")
	hash, err := makeHash("oldpass")
	if err != nil {
		t.Fatal(err)
	}
	err = os.WriteFile(accounts, []byte("user@example.com|"+hash+"|userdb_quota_rule=*\n"), 0o644)
	if err != nil {
		t.Fatal(err)
	}
	addr := startFakeIMAP(t, accounts)
	host, port, _ := net.SplitHostPort(addr)
	c := imapChecker{host: host, port: toPort(t, port), timeout: 5 * time.Second}
	if !c.loginOK("user@example.com", "oldpass") {
		t.Error("valid credentials rejected")
	}
	if c.loginOK("user@example.com", "wrongpass") {
		t.Error("wrong password accepted")
	}
	if c.loginOK("ghost@example.com", "oldpass") {
		t.Error("unknown user accepted")
	}
	if c.loginOK("user@example.com", `qu"ote\d`) {
		t.Error("quote attack password accepted")
	}
}

func toPort(t *testing.T, port string) int {
	t.Helper()
	p, err := net.LookupPort("tcp", port)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestIMAPDeadServerIsFalse(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	host, port, _ := net.SplitHostPort(addr)
	c := imapChecker{host: host, port: toPort(t, port), timeout: time.Second}
	if c.loginOK("u@example.com", "p") {
		t.Error("dead server reported valid login")
	}
}

// A server that accepts but never greets must time out, not hang.
func TestIMAPSilentServerTimesOut(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			// hold the connection open, say nothing
			go func() { time.Sleep(2 * time.Second); conn.Close() }()
		}
	}()
	host, port, _ := net.SplitHostPort(ln.Addr().String())
	c := imapChecker{host: host, port: toPort(t, port), timeout: 300 * time.Millisecond}
	start := time.Now()
	if c.loginOK("u@example.com", "p") {
		t.Error("silent server reported valid login")
	}
	if time.Since(start) > 2*time.Second {
		t.Error("timeout not honored")
	}
}

func TestQuoteIMAP(t *testing.T) {
	if got := quoteIMAP(`a"b\c`); got != `"a\"b\\c"` {
		t.Errorf("quoteIMAP = %s", got)
	}
}

// writeTestAccounts seeds one account (password oldpass) and returns the path.
func writeTestAccounts(t *testing.T) string {
	t.Helper()
	accounts := filepath.Join(t.TempDir(), "postfix-accounts.cf")
	hash, err := makeHash("oldpass")
	if err != nil {
		t.Fatal(err)
	}
	err = os.WriteFile(accounts, []byte("user@example.com|"+hash+"|userdb_quota_rule=*\n"), 0o644)
	if err != nil {
		t.Fatal(err)
	}
	return accounts
}

// Implicit TLS (imaps, ssl:// in PWAPI_IMAP_URL) works via the scheme or the
// explicit sslMode — and stays correct even if STARTTLS were requested too:
// no STARTTLS command is ever sent inside an already-encrypted
// session.
func TestIMAPLoginOKImplicitTLS(t *testing.T) {
	accounts := writeTestAccounts(t)
	addr := startFakeIMAPS(t, accounts)
	host, port, _ := net.SplitHostPort(addr)
	c := imapChecker{host: host, port: toPort(t, port), startTLS: true, sslMode: true, timeout: 5 * time.Second}
	if !c.loginOK("user@example.com", "oldpass") {
		t.Error("valid credentials rejected over implicit TLS")
	}
	if c.loginOK("user@example.com", "wrongpass") {
		t.Error("wrong password accepted over implicit TLS")
	}
}

// With verification on, an untrusted self-signed cert must fail closed.
func TestIMAPVerifyRejectsUntrustedCert(t *testing.T) {
	accounts := writeTestAccounts(t)
	addr := startFakeIMAPS(t, accounts)
	_, port, _ := net.SplitHostPort(addr)
	c := imapChecker{host: "localhost", port: toPort(t, port), sslMode: true, sslVerify: true, timeout: 5 * time.Second}
	if c.loginOK("user@example.com", "oldpass") {
		t.Error("untrusted certificate accepted with verification on")
	}
}

// The classic opportunistic path stays intact: plaintext greeting, STARTTLS,
// LOGIN inside TLS.
func TestIMAPLoginOKStartTLS(t *testing.T) {
	accounts := writeTestAccounts(t)
	addr := startFakeIMAPStartTLS(t, accounts)
	host, port, _ := net.SplitHostPort(addr)
	c := imapChecker{host: host, port: toPort(t, port), startTLS: true, timeout: 5 * time.Second}
	if !c.loginOK("user@example.com", "oldpass") {
		t.Error("valid credentials rejected over STARTTLS")
	}
	if c.loginOK("user@example.com", "wrongpass") {
		t.Error("wrong password accepted over STARTTLS")
	}
}

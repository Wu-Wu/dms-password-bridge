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

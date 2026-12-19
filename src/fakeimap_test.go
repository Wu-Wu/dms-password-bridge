package main

import (
	"bufio"
	"net"
	"strings"
	"testing"
)

// startFakeIMAP runs a minimal IMAP server that validates LOGIN against the
// live accounts file at accountsPath, mirroring what dovecot effectively
// does. Returns its address. Shut down via t.Cleanup.
func startFakeIMAP(t *testing.T, accountsPath string) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return // listener closed
			}
			go serveFakeIMAP(conn, accountsPath)
		}
	}()
	return ln.Addr().String()
}

func serveFakeIMAP(conn net.Conn, accountsPath string) {
	defer conn.Close()
	w := bufio.NewWriter(conn)
	r := bufio.NewReader(conn)
	w.WriteString("* OK fake ready\r\n")
	w.Flush()
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		fields := splitIMAPLine(strings.TrimRight(line, "\r\n"))
		if len(fields) < 2 {
			continue
		}
		tag, cmd := fields[0], strings.ToUpper(fields[1])
		switch cmd {
		case "CAPABILITY":
			w.WriteString("* CAPABILITY IMAP4rev1\r\n")
			w.WriteString(tag + " OK CAPABILITY completed\r\n")
		case "LOGIN":
			ok := len(fields) == 4 && accountPasswordMatches(accountsPath, fields[2], fields[3])
			if ok {
				w.WriteString(tag + " OK LOGIN completed\r\n")
			} else {
				w.WriteString(tag + " BAD Login failed\r\n")
			}
		case "LOGOUT":
			w.WriteString("* BYE\r\n")
			w.WriteString(tag + " OK LOGOUT completed\r\n")
			w.Flush()
			return
		default:
			w.WriteString(tag + " BAD unsupported\r\n")
		}
		w.Flush()
	}
}

// accountPasswordMatches reads the current file content on every attempt —
// that is the whole point: after the bridge rewrites the file, the fake
// server's acceptance changes accordingly.
func accountPasswordMatches(accountsPath, user, password string) bool {
	lines, err := readLines(accountsPath)
	if err != nil {
		return false
	}
	for _, line := range lines {
		fields := strings.Split(strings.TrimSpace(line), "|")
		if len(fields) >= 2 && strings.EqualFold(fields[0], user) {
			return verifyPlaintext(fields[1], password)
		}
	}
	return false
}

// splitIMAPLine splits on spaces honoring quoted strings.
func splitIMAPLine(line string) []string {
	var fields []string
	var cur strings.Builder
	inQuote, escaped := false, false
	for _, ch := range line {
		switch {
		case escaped:
			cur.WriteRune(ch)
			escaped = false
		case ch == '\\' && inQuote:
			escaped = true
		case ch == '"':
			inQuote = !inQuote
		case ch == ' ' && !inQuote:
			if cur.Len() > 0 {
				fields = append(fields, cur.String())
				cur.Reset()
			}
		default:
			cur.WriteRune(ch)
		}
	}
	if cur.Len() > 0 {
		fields = append(fields, cur.String())
	}
	return fields
}

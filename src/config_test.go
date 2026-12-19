package main

import (
	"strings"
	"testing"
)

func TestParseImapURL(t *testing.T) {
	cases := []struct {
		raw      string
		host     string
		port     int
		startTLS bool
		sslMode  bool
	}{
		{"imap://mail:143", "mail", 143, false, false},
		{"imap://mail", "mail", 143, false, false},
		{"tls://mail:143", "mail", 143, true, false},
		{"tls://mail", "mail", 143, true, false},
		{"ssl://mail:993", "mail", 993, false, true},
		{"ssl://mail", "mail", 993, false, true},
		{"ssl://dovecot.internal:1993", "dovecot.internal", 1993, false, true},
		{"tls://127.0.0.1:1143", "127.0.0.1", 1143, true, false},
	}
	for _, tc := range cases {
		host, port, startTLS, sslMode, err := parseImapURL(tc.raw)
		if err != nil {
			t.Errorf("parseImapURL(%q) error: %v", tc.raw, err)
			continue
		}
		if host != tc.host || port != tc.port || startTLS != tc.startTLS || sslMode != tc.sslMode {
			t.Errorf("parseImapURL(%q) = %s:%d startTLS=%v ssl=%v", tc.raw, host, port, startTLS, sslMode)
		}
	}
}

func TestParseImapURLRejectsGarbage(t *testing.T) {
	for _, raw := range []string{
		"",
		"mail:143",                         // no scheme
		"http://mail:80",                   // unknown scheme
		"ssl://",                           // no host
		"ssl://user:pw@mail",               // userinfo smuggles nothing
		"tls://mail:143/",                  // path
		"tls://mail?starttls=1",            // query
		"tls://mail:0", "tls://mail:99999", // port range
		"tls://mail:notaport",
	} {
		if _, _, _, _, err := parseImapURL(raw); err == nil {
			t.Errorf("parseImapURL(%q) accepted", raw)
		} else if !strings.Contains(err.Error(), "PWAPI_IMAP_URL") {
			t.Errorf("parseImapURL(%q) error not tagged: %v", raw, err)
		}
	}
}

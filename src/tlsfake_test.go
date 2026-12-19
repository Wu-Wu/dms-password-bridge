package main

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"
)

// testTLSConfig mints a throwaway self-signed cert valid for localhost and
// 127.0.0.1, returning a server tls.Config.
func testTLSConfig(t *testing.T) *tls.Config {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		IsCA:         true, BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
}

// startFakeIMAPS is the implicit-TLS (imaps, dovecot :993 style) variant of
// startFakeIMAP: the raw listener is wrapped in TLS before any IMAP bytes
// are exchanged.
func startFakeIMAPS(t *testing.T, accountsPath string) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tlsLn := tls.NewListener(ln, testTLSConfig(t))
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := tlsLn.Accept()
			if err != nil {
				return
			}
			go serveFakeIMAP(conn, accountsPath)
		}
	}()
	return ln.Addr().String()
}

// startFakeIMAPStartTLS is the opportunistic-TLS (:143) variant: plaintext
// greeting, then upgrade on a tagged STARTTLS, then serve LOGIN over TLS.
func startFakeIMAPStartTLS(t *testing.T, accountsPath string) string {
	t.Helper()
	tlsCfg := testTLSConfig(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go serveFakeIMAPStartTLS(conn, accountsPath, tlsCfg)
		}
	}()
	return ln.Addr().String()
}

func serveFakeIMAPStartTLS(conn net.Conn, accountsPath string, tlsCfg *tls.Config) {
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
		case "STARTTLS":
			w.WriteString(tag + " OK Begin TLS negotiation now\r\n")
			w.Flush()
			if r.Buffered() != 0 {
				return // fake clients must not pipeline across the boundary
			}
			tc := tls.Server(conn, tlsCfg)
			if err := tc.Handshake(); err != nil {
				return
			}
			defer tc.Close()
			serveFakeIMAP(tc, accountsPath)
			return
		default:
			w.WriteString(tag + " BAD unsupported\r\n")
		}
		w.Flush()
	}
}

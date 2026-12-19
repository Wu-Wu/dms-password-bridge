package main

import (
	"strings"
	"testing"
)

// glibcVectors are ground-truth outputs of glibc crypt(3) ($6$, generated
// with python:3.12-slim, the same libc dovecot's SHA512-CRYPT scheme calls).
// A zero-length salt vector was deliberately dropped: crypt(3) tolerates it,
// hashy's parser rejects it, and dovecot never emits it.
var glibcVectors = []struct {
	pw, salt string
	cost     uint
	hash     string
}{
	{
		pw:   "correct horse battery staple",
		salt: "saltyDev16",
		cost: 5000,
		hash: "$6$saltyDev16$Kx9zZpL9hs3GEe8DiuArWj0hG61ZB2DKcpXlL0CXG8HsdyKlpvjoE.6EV9u5mux9a02iNXM7z1zCxrl8amY0P0",
	},
	{
		pw:   "p",
		salt: "x",
		cost: 5000,
		hash: "$6$x$r39k5JD7gq4TL1cbIvXhiANv3.KUJxnTZfrlpZGUTcMqtXY1OU00ux2BzFw.1q8FUFoF4EvGK382pcmMfVQG01",
	},
	{
		pw:   "Über-паоль",
		salt: "0Aa.-/",
		cost: 5000,
		hash: "$6$0Aa.-/$hZXbVEUAdHzyO5SETy6qg2KJs540ZHPiMcefIrUBTITN9lP3Ihd61XNZr32Y6aP62wxsJ9V3Nqj/gea4/3xMt1",
	},
	{
		pw:   "hello world",
		salt: "abcdefghijklmnop",
		cost: 5000,
		hash: "$6$abcdefghijklmnop$dyjnFJu9Pkd1ApapGt4vpRhVPNC0rsMxMKD.u85UP3gYS.PwqhKDfqyjj/vee1iGwy05mxfbOmg4bDg1hwZeh/",
	},
	{
		pw:   "test",
		salt: "saltsalt",
		cost: 1000,
		hash: "$6$rounds=1000$saltsalt$Te1vwTltwwzaPWfs3cfy/X4FqERvA.6otOfZ17oeoO4EtybQ/TDjqSkN7ryyM2zfP19AF5pdFzZZ63gIt38sZ/",
	},
}

func TestGlibcVectorsHash(t *testing.T) {
	for _, v := range glibcVectors {
		digest, err := sha512cryptFn.Hash([]byte(v.pw), []byte(v.salt), v.cost)
		if err != nil {
			t.Fatalf("hash %q: %v", v.pw, err)
		}
		if got := formatGlibc(digest, []byte(v.salt), v.cost); got != v.hash {
			t.Errorf("hash mismatch for %q/salt %q:\n got %s\nwant %s", v.pw, v.salt, got, v.hash)
		}
	}
}

func TestGlibcVectorsVerify(t *testing.T) {
	for _, v := range glibcVectors {
		if !verifyPlaintext(storedPrefix+v.hash, v.pw) {
			t.Errorf("verify rejected glibc hash for %q", v.pw)
		}
		if verifyPlaintext(storedPrefix+v.hash, v.pw+"x") {
			t.Errorf("verify accepted wrong password for %q", v.pw)
		}
	}
}

// doveadm may emit the explicit rounds=5000 form; both shapes must verify.
func TestVerifyAcceptsBothRoundsShapes(t *testing.T) {
	v := glibcVectors[0]
	explicit := strings.Replace(v.hash, "$6$", "$6$rounds=5000$", 1)
	if !verifyPlaintext(storedPrefix+explicit, v.pw) {
		t.Errorf("verify rejected explicit rounds=5000 form")
	}
}

func TestMakeHashRoundTrip(t *testing.T) {
	stored, err := makeHash("s3cret-pass")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(stored, storedPrefix+"$6$") {
		t.Fatalf("unexpected stored shape: %s", stored)
	}
	if !verifyPlaintext(stored, "s3cret-pass") {
		t.Error("own hash did not verify")
	}
	if verifyPlaintext(stored, "wrong") {
		t.Error("wrong password verified")
	}
}

func TestReplacePassword(t *testing.T) {
	lines := []string{
		"# comment line\n",
		"user@example.com|{SHA512-CRYPT}$6$old$oldhash|userdb_quota_rule=*\n",
		"other@example.com|{SHA512-CRYPT}$6$x$y|\n",
		"\n",
		"trailing@example.com|{SHA512-CRYPT}$6$a$b|\n",
	}
	out := replacePassword(lines, "USER@example.com", "NEWHASH")
	if out[0] != lines[0] || out[2] != lines[2] || out[3] != lines[3] || out[4] != lines[4] {
		t.Error("unrelated lines were touched")
	}
	if out[1] != "user@example.com|NEWHASH|userdb_quota_rule=*\n" {
		t.Errorf("wrong replacement result: %q", out[1])
	}
	if got := replacePassword(lines, "missing@example.com", "X"); len(got) != len(lines) || got[1] != lines[1] {
		t.Error("unknown user must leave lines unchanged")
	}
}

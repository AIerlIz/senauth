package main

import (
	"crypto/sha256"
	"encoding/hex"
	"testing"
)

func TestPBKDF2Vector(t *testing.T) {
	got := pbkdf2SHA256([]byte("password"), []byte("salt"), 1, 32)
	want := "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"
	if hex.EncodeToString(got) != want {
		t.Fatalf("pbkdf2 mismatch: %x", got)
	}
}

func TestGCMRoundTrip(t *testing.T) {
	key := sha256.Sum256([]byte("k"))
	nonce := make([]byte, 12)
	ct, tag, err := gcmEncrypt(key[:], nonce, []byte("hello"))
	if err != nil { t.Fatal(err) }
	pt, err := gcmDecrypt(key[:], nonce, ct, tag)
	if err != nil || string(pt) != "hello" { t.Fatal("roundtrip failed", err) }
}

func TestDeriveAndCanonical(t *testing.T) {
	enc1, sig1 := derive("k", []byte("ENC"), []byte("SIG"))
	enc2, sig2 := derive("k", []byte("ENC"), []byte("SIG"))
	if hex.EncodeToString(enc1) != hex.EncodeToString(enc2) || hex.EncodeToString(sig1) != hex.EncodeToString(sig2) {
		t.Fatal("derive not deterministic")
	}
	got := string(canonical(map[string]any{"ts": 1, "ct": "a"}))
	if got != `{"ct":"a","ts":1}` { t.Fatalf("canonical: %s", got) }
}

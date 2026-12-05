package rsa2p

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"testing"
)

// The two parts make the signature rsa.SignPKCS1v15 makes, byte for byte;
// one share twice, or a part of another digest, makes none.
func TestSplitSign(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	a, b, err := Split(priv)
	if err != nil {
		t.Fatal(err)
	}
	if a.D.Cmp(priv.D) == 0 || b.D.Cmp(priv.D) == 0 {
		t.Fatal("a share is the key")
	}
	digest := sha256.Sum256([]byte(`{"alg":"RS256","typ":"JWT"}.{"iss":"x@y.iam.gserviceaccount.com"}`))
	pa, err := a.Partial(digest[:])
	if err != nil {
		t.Fatal(err)
	}
	pb, err := b.Partial(digest[:])
	if err != nil {
		t.Fatal(err)
	}
	sig, err := Combine(a.Public(), digest[:], pa, pb)
	if err != nil {
		t.Fatal(err)
	}
	want, _ := rsa.SignPKCS1v15(nil, priv, crypto.SHA256, digest[:])
	if string(sig) != string(want) {
		t.Fatal("not the key's own signature")
	}
	if _, err := Combine(a.Public(), digest[:], pa, pa); err == nil {
		t.Fatal("one share signed alone")
	}
	other := sha256.Sum256([]byte("something else"))
	po, _ := b.Partial(other[:])
	if _, err := Combine(a.Public(), digest[:], pa, po); err == nil {
		t.Fatal("parts of two digests made a signature")
	}
}

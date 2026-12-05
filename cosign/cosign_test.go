package cosign

import (
	"context"
	"crypto"
	stdecdsa "crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/svanichkin/keyvault"
	"github.com/svanichkin/keyvault/ecdsa2p"
	"github.com/svanichkin/keyvault/rsa2p"
)

func parties(t *testing.T) (relay, say *keyvault.Party, ec *stdecdsa.PrivateKey, rk *rsa.PrivateKey) {
	t.Helper()
	ec, _ = stdecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	rk, _ = rsa.GenerateKey(rand.Reader, 2048)
	rs, ss, err := ecdsa2p.DealFromKey(ec, 1024, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ga, gb, err := rsa2p.Split(rk)
	if err != nil {
		t.Fatal(err)
	}
	mk := func(role string) *keyvault.Party {
		return &keyvault.Party{Role: role,
			APNs:   &keyvault.APNs{KeyID: "ABC123DEFG", TeamID: "TEAM123456"},
			Google: &keyvault.Google{ClientEmail: "push@p.iam.gserviceaccount.com", PrivateKeyID: "k1", ProjectID: "p", TokenURI: "https://oauth2.googleapis.com/token"}}
	}
	relay, say = mk("relay"), mk("say")
	if err := relay.APNs.SetShard(rs); err != nil {
		t.Fatal(err)
	}
	if err := say.APNs.SetShard(ss); err != nil {
		t.Fatal(err)
	}
	relay.Google.SetShare(ga)
	say.Google.SetShare(gb)
	return relay, say, ec, rk
}

// The relay and Say make an APNs token and a Google JWT over one
// connection, each checked by Go's own verifiers with the whole keys'
// public halves.
func TestTokens(t *testing.T) {
	relay, say, ec, rk := parties(t)
	ca, cb := tcpPair(t)
	a, b := NewConn(ca), NewConn(cb)
	now := time.Now()
	errc := make(chan error, 2)
	go func() {
		for range 2 {
			m, err := b.ReadControl(context.Background())
			if err != nil {
				errc <- err
				continue
			}
			req, ok := ParseRequest(m)
			if !ok {
				errc <- errors.New("not a signing request")
				continue
			}
			errc <- SayServe(context.Background(), b, say, req, now)
		}
	}()

	tok, err := RelayAPNs(context.Background(), a, relay.APNs, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := <-errc; err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(tok, ".")
	sig, _ := b64.DecodeString(parts[2])
	h := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if len(sig) != 64 || !stdecdsa.Verify(&ec.PublicKey, h[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
		t.Fatal("the APNs token's signature is not the key's")
	}

	jwt, err := RelayGoogle(context.Background(), a, relay.Google, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := <-errc; err != nil {
		t.Fatal(err)
	}
	parts = strings.Split(jwt, ".")
	sig, _ = b64.DecodeString(parts[2])
	h = sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(&rk.PublicKey, crypto.SHA256, h[:], sig); err != nil {
		t.Fatal("the Google JWT's signature is not the key's:", err)
	}
}

// Say refuses what is not a fresh, plain token of its key: another team,
// an old one, a long-lived one, more claims, another scope.
func TestSayRefuses(t *testing.T) {
	_, say, _, _ := parties(t)
	now := time.Now()
	enc := func(h, c any) string {
		hb, _ := json.Marshal(h)
		cb, _ := json.Marshal(c)
		return b64.EncodeToString(hb) + "." + b64.EncodeToString(cb)
	}
	apns := map[string]string{"alg": "ES256", "kid": "ABC123DEFG"}
	goog := map[string]string{"alg": "RS256", "typ": "JWT", "kid": "k1"}
	gc := func(mod func(map[string]any)) map[string]any {
		c := map[string]any{"iss": "push@p.iam.gserviceaccount.com", "scope": fcmScope, "aud": "https://oauth2.googleapis.com/token",
			"iat": now.Unix(), "exp": now.Add(time.Hour).Unix()}
		mod(c)
		return c
	}
	bad := map[string]error{
		"other team":   CheckAPNs(say.APNs, enc(apns, map[string]any{"iss": "OTHERTEAM1", "iat": now.Unix()}), now),
		"old":          CheckAPNs(say.APNs, enc(apns, map[string]any{"iss": "TEAM123456", "iat": now.Add(-time.Hour).Unix()}), now),
		"more claims":  CheckAPNs(say.APNs, enc(apns, map[string]any{"iss": "TEAM123456", "iat": now.Unix(), "sub": "x"}), now),
		"other key":    CheckAPNs(say.APNs, enc(map[string]string{"alg": "ES256", "kid": "OTHERKEY12"}, map[string]any{"iss": "TEAM123456", "iat": now.Unix()}), now),
		"long-lived":   CheckGoogle(say.Google, enc(goog, gc(func(c map[string]any) { c["exp"] = now.Add(48 * time.Hour).Unix() })), now),
		"other scope":  CheckGoogle(say.Google, enc(goog, gc(func(c map[string]any) { c["scope"] = "https://www.googleapis.com/auth/cloud-platform" })), now),
		"other aud":    CheckGoogle(say.Google, enc(goog, gc(func(c map[string]any) { c["aud"] = "https://evil.example/token" })), now),
		"google extra": CheckGoogle(say.Google, enc(goog, gc(func(c map[string]any) { c["sub"] = "admin@x" })), now),
	}
	for name, err := range bad {
		if err == nil {
			t.Errorf("%s: signed", name)
		}
	}
	if err := CheckAPNs(say.APNs, APNsInput(say.APNs, now), now); err != nil {
		t.Fatal("a good APNs token refused:", err)
	}
	if err := CheckGoogle(say.Google, GoogleInput(say.Google, now), now); err != nil {
		t.Fatal("a good Google token refused:", err)
	}
}

// tcpPair is a TCP connection over the loopback, as a Yggdrasil stream is
// one (net.Pipe has no buffer at all).
func tcpPair(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	acc := make(chan net.Conn, 1)
	go func() {
		c, _ := l.Accept()
		acc <- c
	}()
	a, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	b := <-acc
	t.Cleanup(func() { a.Close(); b.Close() })
	return a, b
}

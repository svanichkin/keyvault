package cosign

import (
	"context"
	"crypto"
	stdecdsa "crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/bronlabs/bron-crypto/pkg/mpc/signatures/ecdsa/lindell17/signing"
	"github.com/bronlabs/bron-crypto/pkg/network"
	"github.com/bronlabs/bron-crypto/pkg/proofs/sigma/compiler/fischlin"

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

// pipeFrames copies frames from src to dst, each control frame through
// change; ends when src does, closing dst.
func pipeFrames(src, dst net.Conn, change func([]byte) []byte) {
	defer dst.Close()
	for {
		var h [9]byte
		if _, err := io.ReadFull(src, h[:]); err != nil {
			return
		}
		body := make([]byte, binary.BigEndian.Uint32(h[5:]))
		if _, err := io.ReadFull(src, body); err != nil {
			return
		}
		if h[0] == kindControl && change != nil {
			if body = change(body); body == nil { // dropped, and the connection with it
				return
			}
			binary.BigEndian.PutUint32(h[5:], uint32(len(body)))
		}
		if _, err := dst.Write(append(h[:], body...)); err != nil {
			return
		}
	}
}

// The relay takes no signature that is not the key's, nor a message that
// is not Say's signature: a caller's Say may be anyone's.
func TestRelayChecksSignature(t *testing.T) {
	relay, say, _, _ := parties(t)
	now := time.Now()
	for name, change := range map[string]func(signed) any{
		"wrong signature": func(m signed) any {
			raw, _ := b64.DecodeString(m.Sig)
			raw[40] ^= 1
			m.Sig = b64.EncodeToString(raw)
			return m
		},
		"short signature": func(m signed) any { m.Sig = b64.EncodeToString([]byte("short")); return m },
		"not base64":      func(m signed) any { m.Sig = "!!"; return m },
		"another signing": func(m signed) any { m.ID++; return m },
		"another op":      func(m signed) any { m.Op = "ok"; return m },
		"not JSON":        func(signed) any { return json.RawMessage(`1`) },
		"unchanged":       nil, // the proxy itself: the token taken
	} {
		t.Run(name, func(t *testing.T) {
			ra, rb := tcpPair(t) // the relay's connection, its far end the proxy
			sa, sb := tcpPair(t) // the proxy's connection to Say
			go pipeFrames(rb, sa, nil)
			go pipeFrames(sa, rb, func(b []byte) []byte {
				var m signed
				if change == nil || json.Unmarshal(b, &m) != nil || m.Op != opSigned {
					return b
				}
				out, _ := json.Marshal(change(m))
				return out
			})
			sayConn := NewConn(sb)
			go func() {
				m, err := sayConn.ReadControl(context.Background())
				if err != nil {
					return
				}
				req, _ := ParseRequest(m)
				_ = SayServe(context.Background(), sayConn, say, req, now)
			}()
			_, err := RelayAPNs(context.Background(), NewConn(ra), relay.APNs, now)
			if change == nil && err != nil {
				t.Fatal("through the proxy unchanged:", err)
			}
			if change != nil && err == nil {
				t.Fatal("a token taken")
			}
		})
	}
}

// relayEnding is the relay's side before KindAPNsSay (it ended the
// signing): Say still helps such a relay until it is updated.
func relayEnding(ctx context.Context, x *Conn, a *keyvault.APNs, now time.Time) (string, error) {
	shard, err := a.LoadShard()
	if err != nil {
		return "", err
	}
	input := APNsInput(a, now)
	id := x.nextID()
	in, release := x.newSigning(id)
	defer release()
	if err := sendRequest(x, id, KindAPNs, input); err != nil {
		return "", err
	}
	rt := network.NewRouter(&delivery{x: x, id: id, in: in, me: ecdsa2p.RelayID, him: ecdsa2p.SayID})
	defer rt.Close()
	sctx, err := runSession(ctx, rt, ecdsa2p.RelayID)
	if err != nil {
		return "", err
	}
	st, _ := suite()
	r, err := signing.NewPrimaryRunner(sctx, st, ecdsa2p.SayID, shard, fischlin.Name, rand.Reader, []byte(input))
	if err != nil {
		return "", err
	}
	sig, err := r.Run(ctx, rt.Namespaced("sign"), nil)
	if err != nil {
		return "", err
	}
	return input + "." + b64.EncodeToString(append(pad32(sig.R().Bytes()), pad32(sig.S().Bytes())...)), nil
}

// Say helps a relay that ends the signing itself (one not updated yet).
func TestSayHelpsOldRelay(t *testing.T) {
	relay, say, ec, _ := parties(t)
	ca, cb := tcpPair(t)
	a, b := NewConn(ca), NewConn(cb)
	now := time.Now()
	errc := make(chan error, 1)
	go func() {
		m, err := b.ReadControl(context.Background())
		if err != nil {
			errc <- err
			return
		}
		req, _ := ParseRequest(m)
		errc <- SayServe(context.Background(), b, say, req, now)
	}()
	tok, err := relayEnding(context.Background(), a, relay.APNs, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := <-errc; err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(tok, ".")
	sig, _ := b64.DecodeString(parts[2])
	h := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if !stdecdsa.Verify(&ec.PublicKey, h[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
		t.Fatal("the APNs token's signature is not the key's")
	}
}

// Say gone at any step of an APNs signing: no token.
func TestRelayAPNsSayGone(t *testing.T) {
	relay, say, _, _ := parties(t)
	now := time.Now()
	ctx := context.Background()

	a, _ := tcpPair(t)
	a.Close()
	if _, err := RelayAPNs(ctx, NewConn(a), relay.APNs, now); err == nil {
		t.Fatal("a token with the request not sent")
	}
	if _, err := RelayAPNs(ctx, nil, &keyvault.APNs{}, now); err == nil {
		t.Fatal("a token with no shard")
	}

	steps := map[string]func(x *Conn, req Request){
		"after the request": func(x *Conn, req Request) {},
		"after the session": func(x *Conn, req Request) {
			in, release := x.newSigning(req.req.ID)
			defer release()
			rt := network.NewRouter(&delivery{x: x, id: req.req.ID, in: in, me: ecdsa2p.SayID, him: ecdsa2p.RelayID})
			defer rt.Close()
			runSession(ctx, rt, ecdsa2p.SayID)
		},
	}
	for name, step := range steps {
		t.Run(name, func(t *testing.T) {
			ra, rb := tcpPair(t)
			go func() {
				x := NewConn(rb)
				m, err := x.ReadControl(ctx)
				if err != nil {
					return
				}
				req, _ := ParseRequest(m)
				step(x, req)
				rb.Close()
			}()
			if _, err := RelayAPNs(ctx, NewConn(ra), relay.APNs, now); err == nil {
				t.Fatal("a token")
			}
		})
	}

	t.Run("signature not sent", func(t *testing.T) {
		ra, rb := tcpPair(t)
		sa, sb := tcpPair(t)
		go pipeFrames(rb, sa, nil)
		go pipeFrames(sa, rb, func(b []byte) []byte {
			var m signed
			if json.Unmarshal(b, &m) == nil && m.Op == opSigned {
				return nil
			}
			return b
		})
		sayConn := NewConn(sb)
		go func() {
			m, err := sayConn.ReadControl(ctx)
			if err != nil {
				return
			}
			req, _ := ParseRequest(m)
			SayServe(ctx, sayConn, say, req, now)
		}()
		if _, err := RelayAPNs(ctx, NewConn(ra), relay.APNs, now); err == nil {
			t.Fatal("a token")
		}
	})
}

// Say without its part, or asked what it does not sign, signs nothing.
func TestSayServeRefuses(t *testing.T) {
	_, say, _, _ := parties(t)
	now := time.Now()
	ctx := context.Background()
	none := &keyvault.Party{Role: "say"}
	in := APNsInput(say.APNs, now)
	for name, c := range map[string]struct {
		p   *keyvault.Party
		req request
	}{
		"no APNs shard":     {none, request{Kind: KindAPNsSay, Input: in}},
		"no Google share":   {none, request{Kind: KindGoogle, Input: GoogleInput(say.Google, now)}},
		"an old APNs one":   {say, request{Kind: KindAPNsSay, Input: APNsInput(say.APNs, now.Add(-time.Hour))}},
		"an old Google one": {say, request{Kind: KindGoogle, Input: GoogleInput(say.Google, now.Add(-time.Hour))}},
		"an unknown kind":   {say, request{Kind: "other", Input: in}},
		"a shard not read":  {&keyvault.Party{Role: "say", APNs: &keyvault.APNs{KeyID: "ABC123DEFG", TeamID: "TEAM123456"}}, request{Kind: KindAPNsSay, Input: in}},
	} {
		if err := SayServe(ctx, nil, c.p, Request{c.req}, now); err == nil {
			t.Errorf("%s: signed", name)
		}
	}
}

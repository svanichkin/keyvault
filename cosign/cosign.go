package cosign

import (
	"context"
	"crypto"
	stdecdsa "crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"time"

	"github.com/bronlabs/bron-crypto/pkg/base/curves/p256"
	"github.com/bronlabs/bron-crypto/pkg/base/datastructures/hashset"
	"github.com/bronlabs/bron-crypto/pkg/mpc/session"
	"github.com/bronlabs/bron-crypto/pkg/mpc/sharing"
	"github.com/bronlabs/bron-crypto/pkg/mpc/signatures/ecdsa/lindell17/signing"
	"github.com/bronlabs/bron-crypto/pkg/network"
	"github.com/bronlabs/bron-crypto/pkg/proofs/sigma/compiler/fischlin"
	"github.com/bronlabs/bron-crypto/pkg/signatures/ecdsa"

	"github.com/svanichkin/keyvault"
	"github.com/svanichkin/keyvault/ecdsa2p"
	"github.com/svanichkin/keyvault/rsa2p"
)

// What Say signs: a token made now (within skew), living no longer than an
// hour, of this key's team or account, for nothing but pushes.
const (
	skew         = 5 * time.Minute
	maxLife      = time.Hour
	fcmScope     = "https://www.googleapis.com/auth/firebase.messaging"
	KindAPNs     = "apns"     // the relay ends the signing: only relays before KindAPNsSay ask it
	KindAPNsSay  = "apns-say" // Say ends the signing (RelayAPNs)
	KindGoogle   = "google"
	protocolTime = 2 * time.Minute // a signing that takes longer is dropped
)

// request is the relay's proposal: the token's signing input, and the
// number its protocol's messages carry.
type request struct {
	Op    string `json:"op"` // opCosign
	ID    uint32 `json:"id"`
	Kind  string `json:"kind"`
	Input string `json:"input"` // base64url(header) "." base64url(claims)
}

const opCosign = "cosign"

var b64 = base64.RawURLEncoding

// APNsInput is the signing input of an APNs provider token made at now.
func APNsInput(a *keyvault.APNs, now time.Time) string {
	h, _ := json.Marshal(map[string]string{"alg": "ES256", "kid": a.KeyID})
	c, _ := json.Marshal(map[string]any{"iss": a.TeamID, "iat": now.Unix()})
	return b64.EncodeToString(h) + "." + b64.EncodeToString(c)
}

// GoogleInput is the signing input of the JWT exchanged for an FCM access
// token, made at now.
func GoogleInput(g *keyvault.Google, now time.Time) string {
	h, _ := json.Marshal(map[string]string{"alg": "RS256", "typ": "JWT", "kid": g.PrivateKeyID})
	c, _ := json.Marshal(map[string]any{"iss": g.ClientEmail, "scope": fcmScope, "aud": g.TokenURI,
		"iat": now.Unix(), "exp": now.Add(maxLife).Unix()})
	return b64.EncodeToString(h) + "." + b64.EncodeToString(c)
}

// decode splits an input into its header and claims, each strictly these
// fields.
func decode(input string, header, claims any) error {
	h, c, ok := strings.Cut(input, ".")
	if !ok {
		return errors.New("cosign: not a JWT's signing input")
	}
	for _, p := range []struct {
		s string
		v any
	}{{h, header}, {c, claims}} {
		raw, err := b64.DecodeString(p.s)
		if err != nil {
			return err
		}
		d := json.NewDecoder(strings.NewReader(string(raw)))
		d.DisallowUnknownFields()
		if err := d.Decode(p.v); err != nil {
			return fmt.Errorf("cosign: %w", err)
		}
	}
	return nil
}

func fresh(iat int64, now time.Time) bool {
	t := time.Unix(iat, 0)
	return t.After(now.Add(-skew)) && t.Before(now.Add(skew))
}

// CheckAPNs reports why Say must not sign input (nil: it may).
func CheckAPNs(a *keyvault.APNs, input string, now time.Time) error {
	var h struct{ Alg, Kid string }
	var c struct {
		Iss string `json:"iss"`
		Iat int64  `json:"iat"`
	}
	if err := decode(input, &h, &c); err != nil {
		return err
	}
	switch {
	case h.Alg != "ES256" || h.Kid != a.KeyID:
		return errors.New("cosign: not this APNs key's token")
	case c.Iss != a.TeamID:
		return errors.New("cosign: not this team's token")
	case !fresh(c.Iat, now):
		return errors.New("cosign: an APNs token not made now")
	}
	return nil
}

// CheckGoogle reports why Say must not sign input (nil: it may).
func CheckGoogle(g *keyvault.Google, input string, now time.Time) error {
	var h struct{ Alg, Typ, Kid string }
	var c struct {
		Iss   string `json:"iss"`
		Scope string `json:"scope"`
		Aud   string `json:"aud"`
		Iat   int64  `json:"iat"`
		Exp   int64  `json:"exp"`
	}
	if err := decode(input, &h, &c); err != nil {
		return err
	}
	switch {
	case h.Alg != "RS256" || h.Kid != g.PrivateKeyID:
		return errors.New("cosign: not this service account key's token")
	case c.Iss != g.ClientEmail || c.Aud != g.TokenURI:
		return errors.New("cosign: not this account's token")
	case c.Scope != fcmScope:
		return errors.New("cosign: a token for more than FCM")
	case !fresh(c.Iat, now) || c.Exp <= c.Iat || time.Duration(c.Exp-c.Iat)*time.Second > maxLife:
		return errors.New("cosign: a Google token not made now, or living too long")
	}
	return nil
}

func suite() (*ecdsa.Suite[*p256.Point, *p256.BaseFieldElement, *p256.Scalar], error) {
	return ecdsa.NewSuite(p256.NewCurve(), crypto.SHA256.New)
}

// RelayAPNs makes an APNs provider token with Say on x. Say ends with the
// signature (Lindell17's primary) and sends it; the relay helps (the
// secondary) and checks what comes back with the key's public half.
//
// Not the other way round: the party that ends a Lindell17 signing
// decrypts the other's last message (c3), which carries no proof; a
// malicious other party crafts it so that the signature comes out right
// or wrong by one bit of the ending party's share, and learns the bit from
// the outcome (the abort attack: Lindell's paper has the ending party
// never sign again after a failure). Any caller is the relay's other
// party, so the relay must not be the one that ends: as the secondary, its
// messages are made by it alone, and nothing it does depends on what the
// other party's are.
func RelayAPNs(ctx context.Context, x *Conn, a *keyvault.APNs, now time.Time) (string, error) {
	shard, err := a.LoadShard()
	if err != nil {
		return "", err
	}
	input := APNsInput(a, now)
	id := x.nextID()
	in, release := x.newSigning(id)
	defer release()
	if err := sendRequest(x, id, KindAPNsSay, input); err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(ctx, protocolTime)
	defer cancel()
	rt := network.NewRouter(&delivery{x: x, id: id, in: in, me: ecdsa2p.RelayID, him: ecdsa2p.SayID})
	defer rt.Close()
	sctx, err := runSession(ctx, rt, ecdsa2p.RelayID)
	if err != nil {
		return "", err
	}
	st, err := suite()
	if err != nil {
		return "", err
	}
	r, err := signing.NewSecondaryRunner(sctx, st, ecdsa2p.SayID, shard, fischlin.Name, rand.Reader, []byte(input))
	if err != nil {
		return "", err
	}
	if _, err := r.Run(ctx, rt.Namespaced("sign"), nil); err != nil {
		return "", err
	}
	b, err := x.ReadControl(ctx)
	if err != nil {
		return "", err
	}
	var m signed
	if json.Unmarshal(b, &m) != nil || m.Op != opSigned || m.ID != id {
		return "", errors.New("cosign: no signature")
	}
	raw, err := b64.DecodeString(m.Sig)
	if err != nil || len(raw) != 64 {
		return "", errors.New("cosign: no signature")
	}
	pub := shard.PublicKeyValue().ToUncompressed()
	px, py := elliptic.Unmarshal(elliptic.P256(), pub) //nolint:staticcheck // a P-256 point, checked on the curve
	digest := sha256.Sum256([]byte(input))
	if px == nil || !stdecdsa.Verify(&stdecdsa.PublicKey{Curve: elliptic.P256(), X: px, Y: py}, digest[:],
		new(big.Int).SetBytes(raw[:32]), new(big.Int).SetBytes(raw[32:])) {
		return "", errors.New("cosign: not the key's signature")
	}
	return input + "." + m.Sig, nil
}

// signed is Say's last message of an APNs signing it ends: the signature,
// JWS ES256 (r and s, 32 bytes each), base64url.
type signed struct {
	Op  string `json:"op"` // opSigned
	ID  uint32 `json:"id"`
	Sig string `json:"sig"`
}

const opSigned = "signed"

// RelayGoogle makes the JWT for an FCM access token with Say on x.
func RelayGoogle(ctx context.Context, x *Conn, g *keyvault.Google, now time.Time) (string, error) {
	input := GoogleInput(g, now)
	id := x.nextID()
	in, release := x.newSigning(id)
	defer release()
	if err := sendRequest(x, id, KindGoogle, input); err != nil {
		return "", err
	}
	var theirs []byte
	select {
	case theirs = <-in:
	case <-x.done:
		return "", ErrClosed
	case <-time.After(protocolTime):
		return "", errors.New("cosign: Say did not answer")
	case <-ctx.Done():
		return "", ctx.Err()
	}
	share := g.Share()
	digest := sha256.Sum256([]byte(input))
	mine, err := share.Partial(digest[:])
	if err != nil {
		return "", err
	}
	sig, err := rsa2p.Combine(share.Public(), digest[:], mine, new(big.Int).SetBytes(theirs))
	if err != nil {
		return "", err
	}
	return input + "." + b64.EncodeToString(sig), nil
}

// Request is a signing request read from the relay (ParseRequest).
type Request struct{ req request }

// ParseRequest takes a message of the relay's: a signing request, ok, or
// another message, not.
func ParseRequest(b []byte) (Request, bool) {
	var r request
	if json.Unmarshal(b, &r) != nil || r.Op != opCosign {
		return Request{}, false
	}
	return Request{r}, true
}

// SayServe answers a signing request on x with Say's part, if Say may sign
// what is asked.
func SayServe(ctx context.Context, x *Conn, p *keyvault.Party, req Request, now time.Time) error {
	r := req.req
	switch r.Kind {
	case KindGoogle:
		if p.Google == nil {
			return errors.New("cosign: no Google share")
		}
		if err := CheckGoogle(p.Google, r.Input, now); err != nil {
			return err
		}
		digest := sha256.Sum256([]byte(r.Input))
		part, err := p.Google.Share().Partial(digest[:])
		if err != nil {
			return err
		}
		return x.write(kindMPC, r.ID, part.Bytes())
	case KindAPNs, KindAPNsSay:
		if p.APNs == nil {
			return errors.New("cosign: no APNs shard")
		}
		if err := CheckAPNs(p.APNs, r.Input, now); err != nil {
			return err
		}
		shard, err := p.APNs.LoadShard()
		if err != nil {
			return err
		}
		in, release := x.newSigning(r.ID)
		defer release()
		ctx, cancel := context.WithTimeout(ctx, protocolTime)
		defer cancel()
		rt := network.NewRouter(&delivery{x: x, id: r.ID, in: in, me: ecdsa2p.SayID, him: ecdsa2p.RelayID})
		defer rt.Close()
		sctx, err := runSession(ctx, rt, ecdsa2p.SayID)
		if err != nil {
			return err
		}
		st, err := suite()
		if err != nil {
			return err
		}
		if r.Kind == KindAPNs { // a relay before KindAPNsSay: it ends
			run, err := signing.NewSecondaryRunner(sctx, st, ecdsa2p.RelayID, shard, fischlin.Name, rand.Reader, []byte(r.Input))
			if err != nil {
				return err
			}
			_, err = run.Run(ctx, rt.Namespaced("sign"), nil)
			return err
		}
		run, err := signing.NewPrimaryRunner(sctx, st, ecdsa2p.RelayID, shard, fischlin.Name, rand.Reader, []byte(r.Input))
		if err != nil {
			return err
		}
		sig, err := run.Run(ctx, rt.Namespaced("sign"), nil)
		if err != nil {
			return err
		}
		if sig == nil {
			return errors.New("cosign: no signature")
		}
		raw := append(pad32(sig.R().Bytes()), pad32(sig.S().Bytes())...)
		b, _ := json.Marshal(signed{Op: opSigned, ID: r.ID, Sig: b64.EncodeToString(raw)})
		return x.WriteControl(b)
	}
	return errors.New("cosign: an unknown kind of token")
}

func sendRequest(x *Conn, id uint32, kind, input string) error {
	b, _ := json.Marshal(request{Op: opCosign, ID: id, Kind: kind, Input: input})
	return x.WriteControl(b)
}

// runSession agrees the signing's session (its common and pairwise seeds)
// with the other party.
func runSession(ctx context.Context, rt *network.Router, me sharing.ID) (*session.Context, error) {
	r, err := session.NewSessionRunner(me, hashset.NewComparable(ecdsa2p.RelayID, ecdsa2p.SayID).Freeze(), rand.Reader)
	if err != nil {
		return nil, err
	}
	return r.Run(ctx, rt.Namespaced("session"), nil)
}

func pad32(b []byte) []byte {
	if len(b) >= 32 {
		return b[len(b)-32:]
	}
	return append(make([]byte, 32-len(b)), b...)
}

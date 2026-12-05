package ecdsa2p

import (
	"crypto"
	stdecdsa "crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"math/big"
	"testing"

	"github.com/bronlabs/bron-crypto/pkg/base/curves/p256"
	"github.com/bronlabs/bron-crypto/pkg/base/datastructures/hashset"
	session_testutils "github.com/bronlabs/bron-crypto/pkg/mpc/session/testutils"
	"github.com/bronlabs/bron-crypto/pkg/mpc/sharing"
	"github.com/bronlabs/bron-crypto/pkg/mpc/signatures/ecdsa/lindell17/signing"
	"github.com/bronlabs/bron-crypto/pkg/network"
	ntu "github.com/bronlabs/bron-crypto/pkg/network/testutils"
	"github.com/bronlabs/bron-crypto/pkg/proofs/sigma/compiler/fischlin"
	"github.com/bronlabs/bron-crypto/pkg/signatures/ecdsa"
)

// A key as Apple issues it, split; the relay and Say sign together, and
// Go's own ecdsa.Verify (as APNs checks an ES256 token) takes the
// signature with the key's public key.
func TestDealAndSign(t *testing.T) {
	priv, err := stdecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	relay, say, err := DealFromKey(priv, 1024, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	relay = ntu.CBORRoundTrip(t, relay) // as kept on disk
	say = ntu.CBORRoundTrip(t, say)

	suite, err := ecdsa.NewSuite(p256.NewCurve(), crypto.SHA256.New)
	if err != nil {
		t.Fatal(err)
	}
	ctxs := session_testutils.MakeRandomContexts(t, hashset.NewComparable(RelayID, SayID).Freeze(), rand.Reader)
	msg := []byte(`{"alg":"ES256","kid":"ABC123DEFG"}.{"iss":"TEAMID","iat":1765000000}`)
	r1, err := signing.NewPrimaryRunner(ctxs[RelayID], suite, SayID, relay, fischlin.Name, rand.Reader, msg)
	if err != nil {
		t.Fatal(err)
	}
	r2, err := signing.NewSecondaryRunner(ctxs[SayID], suite, RelayID, say, fischlin.Name, rand.Reader, msg)
	if err != nil {
		t.Fatal(err)
	}
	out, _ := ntu.TestExecuteRunners(t, map[sharing.ID]network.Runner[*ecdsa.Signature[*p256.Scalar]]{RelayID: r1, SayID: r2})
	sig := out[RelayID]
	if sig == nil {
		t.Fatal("no signature at the relay")
	}
	r := new(big.Int).SetBytes(sig.R().Bytes())
	s := new(big.Int).SetBytes(sig.S().Bytes())
	h := sha256.Sum256(msg)
	if !stdecdsa.Verify(&priv.PublicKey, h[:], r, s) {
		t.Fatal("Go's ecdsa does not take the joint signature")
	}
	other := sha256.Sum256([]byte("another token"))
	if stdecdsa.Verify(&priv.PublicKey, other[:], r, s) {
		t.Fatal("the signature fits another message")
	}
}

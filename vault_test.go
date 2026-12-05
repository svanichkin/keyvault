package keyvault

import (
	"crypto"
	stdecdsa "crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"math/big"
	"path/filepath"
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

	"github.com/svanichkin/keyvault/ecdsa2p"
	"github.com/svanichkin/keyvault/rsa2p"
)

// The parts, written and read back as the relay and Say keep them, sign for
// both keys together; a file is never written over.
func TestPartiesSign(t *testing.T) {
	ec, _ := stdecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	rk, _ := rsa.GenerateKey(rand.Reader, 2048)
	rs, ss, err := ecdsa2p.DealFromKey(ec, 1024, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ga, gb, err := rsa2p.Split(rk)
	if err != nil {
		t.Fatal(err)
	}
	relay := &Party{Role: "relay", APNs: &APNs{KeyID: "ABC123DEFG", TeamID: "TEAM123456"}, Google: &Google{ClientEmail: "x@y.iam.gserviceaccount.com"}}
	say := &Party{Role: "say", APNs: &APNs{KeyID: "ABC123DEFG", TeamID: "TEAM123456"}, Google: &Google{ClientEmail: "x@y.iam.gserviceaccount.com"}}
	if err := relay.APNs.SetShard(rs); err != nil {
		t.Fatal(err)
	}
	if err := say.APNs.SetShard(ss); err != nil {
		t.Fatal(err)
	}
	relay.Google.SetShare(ga)
	say.Google.SetShare(gb)
	dir := t.TempDir()
	for _, p := range []*Party{relay, say} {
		if err := p.Write(filepath.Join(dir, p.Role+".kv")); err != nil {
			t.Fatal(err)
		}
	}
	if err := relay.Write(filepath.Join(dir, "relay.kv")); err == nil {
		t.Fatal("a part written over")
	}
	relay, err = Read(filepath.Join(dir, "relay.kv"))
	if err != nil {
		t.Fatal(err)
	}
	say, err = Read(filepath.Join(dir, "say.kv"))
	if err != nil {
		t.Fatal(err)
	}

	// Google: the two shares' parts make the key's signature.
	h := sha256.Sum256([]byte("a JWT"))
	pa, _ := relay.Google.Share().Partial(h[:])
	pb, _ := say.Google.Share().Partial(h[:])
	if _, err := rsa2p.Combine(&rk.PublicKey, h[:], pa, pb); err != nil {
		t.Fatal(err)
	}

	// APNs: the shards read back sign together.
	r, err := relay.APNs.LoadShard()
	if err != nil {
		t.Fatal(err)
	}
	s, err := say.APNs.LoadShard()
	if err != nil {
		t.Fatal(err)
	}
	suite, _ := ecdsa.NewSuite(p256.NewCurve(), crypto.SHA256.New)
	ctxs := session_testutils.MakeRandomContexts(t, hashset.NewComparable(ecdsa2p.RelayID, ecdsa2p.SayID).Freeze(), rand.Reader)
	msg := []byte("an APNs token")
	r1, err := signing.NewPrimaryRunner(ctxs[ecdsa2p.RelayID], suite, ecdsa2p.SayID, r, fischlin.Name, rand.Reader, msg)
	if err != nil {
		t.Fatal(err)
	}
	r2, err := signing.NewSecondaryRunner(ctxs[ecdsa2p.SayID], suite, ecdsa2p.RelayID, s, fischlin.Name, rand.Reader, msg)
	if err != nil {
		t.Fatal(err)
	}
	out, _ := ntu.TestExecuteRunners(t, map[sharing.ID]network.Runner[*ecdsa.Signature[*p256.Scalar]]{ecdsa2p.RelayID: r1, ecdsa2p.SayID: r2})
	sig := out[ecdsa2p.RelayID]
	hm := sha256.Sum256(msg)
	if sig == nil || !stdecdsa.Verify(&ec.PublicKey, hm[:], new(big.Int).SetBytes(sig.R().Bytes()), new(big.Int).SetBytes(sig.S().Bytes())) {
		t.Fatal("the shards read back do not sign for the key")
	}
}

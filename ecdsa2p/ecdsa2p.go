// Package ecdsa2p splits an existing P-256 key (APNs' .p8, ES256) between
// two parties for Lindell17 two-party ECDSA (bron-crypto): the relay and
// Say. Each shard has its own Paillier key and the other's share encrypted
// under the other's, so either may end a signing (the primary); Say does
// (cosign.RelayAPNs tells why). Neither shard alone signs, and the key is
// never put together again: not in signing, not in memory.
//
// The shards are dealt once, where the whole key is (a trusted dealer: the
// one splitting the key Apple issued), and the key is put away after.
package ecdsa2p

import (
	stdecdsa "crypto/ecdsa"
	"crypto/elliptic"
	"errors"
	"io"
	"slices"
	"testing"

	"github.com/bronlabs/bron-crypto/pkg/base"
	"github.com/bronlabs/bron-crypto/pkg/base/curves/p256"
	"github.com/bronlabs/bron-crypto/pkg/base/datastructures/hashmap"
	"github.com/bronlabs/bron-crypto/pkg/base/nt/num"
	"github.com/bronlabs/bron-crypto/pkg/encryption/paillier"
	"github.com/bronlabs/bron-crypto/pkg/mpc"
	"github.com/bronlabs/bron-crypto/pkg/mpc/sharing"
	"github.com/bronlabs/bron-crypto/pkg/mpc/sharing/accessstructures/threshold"
	"github.com/bronlabs/bron-crypto/pkg/mpc/sharing/scheme/kw"
	"github.com/bronlabs/bron-crypto/pkg/mpc/sharing/vss/feldman"
	"github.com/bronlabs/bron-crypto/pkg/mpc/signatures/ecdsa/lindell17"
)

// Shard is one party's part of the key (CBOR-serialisable).
type Shard = lindell17.Shard[*p256.Point, *p256.BaseFieldElement, *p256.Scalar]

// The two parties.
const (
	RelayID = sharing.ID(1)
	SayID   = sharing.ID(2)
)

// DealFromKey splits priv into the relay's and Say's shards. paillierBits
// is the Paillier modulus each party gets (base.IFCKeyLength, 3072, at
// least outside tests).
func DealFromKey(priv *stdecdsa.PrivateKey, paillierBits uint, prng io.Reader) (relay, say *Shard, err error) {
	if priv == nil || priv.Curve != elliptic.P256() {
		return nil, nil, errors.New("ecdsa2p: a P-256 key is needed")
	}
	if paillierBits < base.IFCKeyLength && !testing.Testing() {
		return nil, nil, errors.New("ecdsa2p: Paillier modulus too short")
	}
	curve := p256.NewCurve()
	holders := sharing.NewOrdinalShareholderSet(2)
	access, err := threshold.NewThresholdAccessStructure(2, holders)
	if err != nil {
		return nil, nil, err
	}
	scheme, err := feldman.NewScheme(curve, access)
	if err != nil {
		return nil, nil, err
	}
	x, err := curve.ScalarField().FromBytesBEReduce(priv.D.FillBytes(make([]byte, 32)))
	if err != nil {
		return nil, nil, err
	}
	dealt, err := scheme.Deal(kw.NewSecret(x), prng)
	if err != nil {
		return nil, nil, err
	}

	// As bron-crypto's trusted_dealer.DealRandom, with our secret: each
	// party's share components encrypted under its own Paillier key and
	// given to the other.
	base := map[sharing.ID]*mpc.BaseShard[*p256.Point, *p256.Scalar]{}
	for id, share := range dealt.Shares().Iter() {
		b, err := mpc.NewBaseShard(share, dealt.VerificationMaterial(), scheme.MSP())
		if err != nil {
			return nil, nil, err
		}
		base[id] = b
	}
	ids := []sharing.ID{RelayID, SayID}
	sk := map[sharing.ID]*paillier.SecretKey{}
	enc := map[sharing.ID][]*paillier.Ciphertext{}
	for _, id := range ids {
		if sk[id], err = paillier.SampleSecretKey(paillierBits, prng); err != nil {
			return nil, nil, err
		}
		for _, v := range base[id].Share().Value() {
			c, err := encryptScalar(v, sk[id].Public(), prng)
			if err != nil {
				return nil, nil, err
			}
			enc[id] = append(enc[id], c)
		}
	}
	shards := map[sharing.ID]*Shard{}
	for _, id := range ids {
		pubs := hashmap.NewComparable[sharing.ID, *paillier.PublicKey]()
		encs := hashmap.NewComparable[sharing.ID, []*paillier.Ciphertext]()
		for _, other := range ids {
			if other != id {
				pubs.Put(other, sk[other].Public())
				encs.Put(other, slices.Clone(enc[other]))
			}
		}
		aux, err := lindell17.NewAuxiliaryInfo(sk[id], pubs.Freeze(), encs.Freeze())
		if err != nil {
			return nil, nil, err
		}
		if shards[id], err = lindell17.NewShard(base[id], aux); err != nil {
			return nil, nil, err
		}
	}
	// The shards are of priv: their public key is priv's.
	want, err := curve.FromBytes(elliptic.MarshalCompressed(elliptic.P256(), priv.X, priv.Y))
	if err != nil {
		return nil, nil, err
	}
	if !shards[RelayID].PublicKeyValue().Equal(want) {
		return nil, nil, errors.New("ecdsa2p: the shards are not of this key")
	}
	return shards[RelayID], shards[SayID], nil
}

// encryptScalar is bron-crypto's trusted_dealer.encryptScalar (unexported).
func encryptScalar(v *p256.Scalar, pk *paillier.PublicKey, prng io.Reader) (*paillier.Ciphertext, error) {
	n, err := num.N().FromBytes(v.Bytes())
	if err != nil {
		return nil, err
	}
	pt, err := paillier.NewPlaintextFromNat(n, pk.PlaintextGroup().Modulus())
	if err != nil {
		return nil, err
	}
	nonce, err := pk.SampleNonce(prng)
	if err != nil {
		return nil, err
	}
	return pk.EncryptWithNonce(pt, nonce)
}

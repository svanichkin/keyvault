// Package rsa2p signs with an RSA key split between two parties: the
// private exponent is two shares, d = d1 + d2 (mod φ(n)), each party raises
// the padded digest to its own share, and the two results multiplied are
// the ordinary RSASSA-PKCS1-v1_5 signature (RS256, as Google's service
// accounts sign their JWTs). Neither share alone signs anything, and no
// party ever holds d.
package rsa2p

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"fmt"
	"math/big"
)

// Share is one party's half of the private key: the modulus and the public
// exponent (both public) and its share of the private exponent.
type Share struct {
	N *big.Int
	E int
	D *big.Int // the share of d
}

// Public is the public key the shares sign for.
func (s *Share) Public() *rsa.PublicKey { return &rsa.PublicKey{N: s.N, E: s.E} }

// Split cuts priv into two shares: d1 random, d2 = d - d1 mod φ(n). It is
// done once, where the whole key is (and the key is put away after).
func Split(priv *rsa.PrivateKey) (a, b *Share, err error) {
	if len(priv.Primes) != 2 {
		return nil, nil, errors.New("rsa2p: only two-prime keys")
	}
	one := big.NewInt(1)
	p1 := new(big.Int).Sub(priv.Primes[0], one)
	q1 := new(big.Int).Sub(priv.Primes[1], one)
	phi := new(big.Int).Mul(p1, q1)
	d1, err := rand.Int(rand.Reader, phi)
	if err != nil {
		return nil, nil, err
	}
	d2 := new(big.Int).Sub(priv.D, d1)
	d2.Mod(d2, phi)
	n := new(big.Int).Set(priv.N)
	return &Share{N: n, E: priv.E, D: d1}, &Share{N: new(big.Int).Set(n), E: priv.E, D: d2}, nil
}

// sha256Prefix is the DER of SHA-256's DigestInfo before the digest
// (RFC 8017, 9.2 note 1).
var sha256Prefix = []byte{0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20}

// encode is EMSA-PKCS1-v1_5 of a SHA-256 digest for a modulus of k bytes.
func encode(digest []byte, k int) ([]byte, error) {
	if len(digest) != crypto.SHA256.Size() {
		return nil, fmt.Errorf("rsa2p: digest of %d bytes, want SHA-256's 32", len(digest))
	}
	t := append(append([]byte(nil), sha256Prefix...), digest...)
	if k < len(t)+11 {
		return nil, errors.New("rsa2p: modulus too short")
	}
	em := make([]byte, k)
	em[1] = 0x01
	for i := 2; i < k-len(t)-1; i++ {
		em[i] = 0xff
	}
	copy(em[k-len(t):], t)
	return em, nil
}

// Partial is this share's part of the signature of a SHA-256 digest:
// EM^share mod n.
func (s *Share) Partial(digest []byte) (*big.Int, error) {
	em, err := encode(digest, (s.N.BitLen()+7)/8)
	if err != nil {
		return nil, err
	}
	m := new(big.Int).SetBytes(em)
	return new(big.Int).Exp(m, s.D, s.N), nil
}

// Combine multiplies the two parts into the signature and checks it with
// the public key: a wrong part (a cheat, a share of another key) fails here.
func Combine(pub *rsa.PublicKey, digest []byte, a, b *big.Int) ([]byte, error) {
	s := new(big.Int).Mul(a, b)
	s.Mod(s, pub.N)
	sig := s.FillBytes(make([]byte, (pub.N.BitLen()+7)/8))
	if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest, sig); err != nil {
		return nil, fmt.Errorf("rsa2p: the parts do not make a valid signature: %w", err)
	}
	return sig, nil
}

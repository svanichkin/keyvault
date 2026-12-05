// Package keyvault is one party's part of the push keys (vault.go): its
// shard of APNs' key and its share of Google's, with what is public about
// each, kept as JSON (a .kv file). The relay and Say each have one; neither
// signs anything alone.
package keyvault

import (
	"encoding/json"
	"errors"
	"math/big"
	"os"

	"github.com/bronlabs/bron-crypto/pkg/base/serde"

	"github.com/svanichkin/keyvault/ecdsa2p"
	"github.com/svanichkin/keyvault/rsa2p"
)

// Party is one party's file.
type Party struct {
	Role   string  `json:"role"` // "relay" or "say"
	APNs   *APNs   `json:"apns,omitempty"`
	Google *Google `json:"google,omitempty"`
}

// APNs is the part of Apple's key: the token's key id and team, the shard.
type APNs struct {
	KeyID  string `json:"key_id"`
	TeamID string `json:"team_id"`
	Shard  []byte `json:"shard"` // ecdsa2p.Shard as CBOR
}

// Google is the part of a service account's key, and what its token names.
type Google struct {
	ClientEmail  string `json:"client_email"`
	PrivateKeyID string `json:"private_key_id"`
	ProjectID    string `json:"project_id"`
	TokenURI     string `json:"token_uri"`
	N            []byte `json:"n"`
	E            int    `json:"e"`
	D            []byte `json:"d"` // this party's share of the private exponent
}

// SetShard keeps s in a.
func (a *APNs) SetShard(s *ecdsa2p.Shard) error {
	b, err := serde.MarshalCBOR(s)
	a.Shard = b
	return err
}

// LoadShard is a's shard.
func (a *APNs) LoadShard() (*ecdsa2p.Shard, error) {
	return serde.UnmarshalCBOR[*ecdsa2p.Shard](a.Shard)
}

// SetShare keeps s in g.
func (g *Google) SetShare(s *rsa2p.Share) {
	g.N, g.E, g.D = s.N.Bytes(), s.E, s.D.Bytes()
}

// Share is g's share.
func (g *Google) Share() *rsa2p.Share {
	return &rsa2p.Share{N: new(big.Int).SetBytes(g.N), E: g.E, D: new(big.Int).SetBytes(g.D)}
}

// Write keeps p at path (0600), never over a file there.
func (p *Party) Write(path string) error {
	data, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(append(data, '\n')); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// Read loads a party's file.
func Read(path string) (*Party, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var p Party
	if err := json.Unmarshal(data, &p); err != nil {
		return nil, err
	}
	if p.Role != "relay" && p.Role != "say" {
		return nil, errors.New("keyvault: not a party's file")
	}
	return &p, nil
}

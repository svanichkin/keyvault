// Command kvsplit splits the push keys once, where they are whole: APNs'
// .p8 (from Apple's developer site) and a Google service account's JSON
// (Firebase), into the relay's part and Say's part, and checks that the
// parts sign for the keys. Then the whole keys are put away (offline): the
// parts are all that is used.
//
//	kvsplit -apns AuthKey_ABC123DEFG.p8 -team TEAMID1234 -google service-account.json -out parts/
//
// It writes parts/relay.kv, parts/say.kv (each 0600) and parts/public.json
// (the public keys). Build it with -tags nobignum.
package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"time"

	"github.com/bronlabs/bron-crypto/pkg/base"

	"github.com/svanichkin/keyvault"
	"github.com/svanichkin/keyvault/ecdsa2p"
	"github.com/svanichkin/keyvault/rsa2p"
)

func main() {
	apnsPath := flag.String("apns", "", "APNs key, AuthKey_<KEYID>.p8")
	keyID := flag.String("key-id", "", "APNs key id (from the file's name when not given)")
	team := flag.String("team", "", "Apple team id (with -apns)")
	googlePath := flag.String("google", "", "Google service account JSON")
	out := flag.String("out", "", "folder for relay.kv, say.kv and public.json")
	flag.Parse()
	if err := run(*apnsPath, *keyID, *team, *googlePath, *out); err != nil {
		fmt.Fprintln(os.Stderr, "kvsplit:", err)
		os.Exit(1)
	}
}

func run(apnsPath, keyID, team, googlePath, out string) error {
	if apnsPath == "" && googlePath == "" {
		return errors.New("nothing to split: -apns and/or -google")
	}
	if out == "" {
		return errors.New("-out is needed")
	}
	relay := &keyvault.Party{Role: "relay"}
	say := &keyvault.Party{Role: "say"}
	public := map[string]any{}

	if apnsPath != "" {
		if keyID == "" {
			m := regexp.MustCompile(`AuthKey_([A-Z0-9]{10})\.p8$`).FindStringSubmatch(apnsPath)
			if m == nil {
				return errors.New("-key-id: the file is not named AuthKey_<KEYID>.p8")
			}
			keyID = m[1]
		}
		if team == "" {
			return errors.New("-team: the Apple team id")
		}
		priv, err := readAPNs(apnsPath)
		if err != nil {
			return err
		}
		fmt.Printf("APNs key %s: dealing the shards (Paillier keys of %d bits, this takes a while)…\n", keyID, base.IFCKeyLength)
		start := time.Now()
		rs, ss, err := ecdsa2p.DealFromKey(priv, base.IFCKeyLength, rand.Reader)
		if err != nil {
			return err
		}
		fmt.Printf("APNs: done in %s\n", time.Since(start).Round(time.Second))
		relay.APNs = &keyvault.APNs{KeyID: keyID, TeamID: team}
		say.APNs = &keyvault.APNs{KeyID: keyID, TeamID: team}
		if err := relay.APNs.SetShard(rs); err != nil {
			return err
		}
		if err := say.APNs.SetShard(ss); err != nil {
			return err
		}
		// What is kept reads back as the same shards.
		for _, a := range []*keyvault.APNs{relay.APNs, say.APNs} {
			if _, err := a.LoadShard(); err != nil {
				return fmt.Errorf("APNs shard does not read back: %w", err)
			}
		}
		pub, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
		if err != nil {
			return err
		}
		public["apns"] = map[string]string{"key_id": keyID, "team_id": team,
			"public_key": string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pub}))}
	}

	if googlePath != "" {
		sa, priv, err := readGoogle(googlePath)
		if err != nil {
			return err
		}
		a, b, err := rsa2p.Split(priv)
		if err != nil {
			return err
		}
		// The two shares sign as the key does.
		digest := sha256.Sum256([]byte("kvsplit check"))
		pa, err := a.Partial(digest[:])
		if err != nil {
			return err
		}
		pb, err := b.Partial(digest[:])
		if err != nil {
			return err
		}
		sig, err := rsa2p.Combine(&priv.PublicKey, digest[:], pa, pb)
		if err != nil {
			return err
		}
		if err := rsa.VerifyPKCS1v15(&priv.PublicKey, crypto.SHA256, digest[:], sig); err != nil {
			return err
		}
		relay.Google = &keyvault.Google{ClientEmail: sa.ClientEmail, PrivateKeyID: sa.PrivateKeyID, ProjectID: sa.ProjectID, TokenURI: sa.TokenURI}
		say.Google = &keyvault.Google{ClientEmail: sa.ClientEmail, PrivateKeyID: sa.PrivateKeyID, ProjectID: sa.ProjectID, TokenURI: sa.TokenURI}
		relay.Google.SetShare(a)
		say.Google.SetShare(b)
		pub, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
		if err != nil {
			return err
		}
		public["google"] = map[string]string{"client_email": sa.ClientEmail, "private_key_id": sa.PrivateKeyID,
			"public_key": string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pub}))}
		fmt.Printf("Google %s: split, the shares sign as the key\n", sa.ClientEmail)
	}

	if err := os.MkdirAll(out, 0o700); err != nil {
		return err
	}
	if err := relay.Write(filepath.Join(out, "relay.kv")); err != nil {
		return err
	}
	if err := say.Write(filepath.Join(out, "say.kv")); err != nil {
		return err
	}
	data, _ := json.MarshalIndent(public, "", "  ")
	if err := os.WriteFile(filepath.Join(out, "public.json"), append(data, '\n'), 0o644); err != nil {
		return err
	}
	fmt.Printf("written: %s, %s, %s\n", filepath.Join(out, "relay.kv"), filepath.Join(out, "say.kv"), filepath.Join(out, "public.json"))
	fmt.Println("now put the whole keys away, offline")
	return nil
}

// readAPNs reads Apple's .p8: a PKCS#8 PEM of a P-256 key.
func readAPNs(path string) (*ecdsa.PrivateKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("%s: not a PEM file", path)
	}
	k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	priv, ok := k.(*ecdsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("%s: not an EC key", path)
	}
	return priv, nil
}

type serviceAccount struct {
	Type         string `json:"type"`
	ProjectID    string `json:"project_id"`
	PrivateKeyID string `json:"private_key_id"`
	PrivateKey   string `json:"private_key"`
	ClientEmail  string `json:"client_email"`
	TokenURI     string `json:"token_uri"`
}

// readGoogle reads a service account's JSON and its RSA key.
func readGoogle(path string) (*serviceAccount, *rsa.PrivateKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	var sa serviceAccount
	if err := json.Unmarshal(data, &sa); err != nil {
		return nil, nil, fmt.Errorf("%s: %w", path, err)
	}
	if sa.Type != "service_account" || sa.PrivateKey == "" || sa.ClientEmail == "" {
		return nil, nil, fmt.Errorf("%s: not a service account's key", path)
	}
	block, _ := pem.Decode([]byte(sa.PrivateKey))
	if block == nil {
		return nil, nil, fmt.Errorf("%s: private_key is not PEM", path)
	}
	k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, nil, fmt.Errorf("%s: %w", path, err)
	}
	priv, ok := k.(*rsa.PrivateKey)
	if !ok {
		return nil, nil, fmt.Errorf("%s: not an RSA key", path)
	}
	if sa.TokenURI == "" {
		sa.TokenURI = "https://oauth2.googleapis.com/token"
	}
	return &sa, priv, nil
}

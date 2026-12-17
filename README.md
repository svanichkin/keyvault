# keyvault

Push keys (Apple's APNs and Google's FCM) split between two parties, so that
no single machine ever holds one: the relay (on Flux) and Say sign a push
token together, and the key is never put together again.

- `ecdsa2p`: APNs' `.p8` (P-256, ES256) as two Lindell17 shards
  ([bron-crypto](https://github.com/bronlabs/bron-crypto)); Say ends the
  signature and sends it, the relay checks it with the public key.
- `rsa2p`: a Google service account's RSA key (RS256) as two shares of its
  private exponent: d = d1 + d2; the two partial signatures multiplied are
  the ordinary one.

Build and test with `-tags nobignum` (bron-crypto otherwise wants BoringSSL
through cgo):

```sh
go test -tags nobignum ./...
```

Split the real keys once, where they are whole, then put them away offline:

```sh
go run -tags nobignum ./cmd/kvsplit -apns AuthKey_<KEYID>.p8 -team <TEAMID> \
    -google service-account.json -out parts/
```

It writes `parts/relay.kv` (for the relay), `parts/say.kv` (for Say), both
0600 and never over a file there, and `parts/public.json` (the public keys).
It checks the Google shares sign as the key and that the APNs shards are of
the key. `.gitignore` keeps keys and parts out of git.

Signing between the relay and Say is package `cosign`: the relay proposes a
token's signing input over the stream it shares with Say, and Say signs only
an APNs or Google token made now (within 5 minutes), living at most an hour,
of its key's team or account, for pushes alone. Say keeps its share sealed in
its binary (AES-GCM, sealed at build time), never in the clear.

Who ends an APNs signing matters. The party that ends a Lindell17 signing
decrypts the other's last message, which comes with no proof: a malicious
other party can craft it so that the signature comes out right or wrong
by one bit of the ending party's share, and read the bit from the outcome
(the abort attack; Lindell's paper has the ending party stop signing for
good after a failure). The relay signs with whichever Say calls, so it
must not end: since `apns-say`, Say ends and sends the signature, and the
relay only helps (its messages depend on nothing the other party sends
that could leak its share) and checks the result. Say still helps a relay
that ends (`apns`, relays built before), as the secondary it is safe.

Say's share is in every build. Sealed, but with the key that unseals it in
the same binary: whoever takes a build apart has it. The split keeps the
key from whoever has the relay's disk alone; the relay's part is the one
to keep secret.

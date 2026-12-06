# keyvault

Push keys (Apple's APNs and Google's FCM) split between two parties, so that
no single machine ever holds one: the relay (on Flux) and Say sign a push
token together, and the key is never put together again.

- `ecdsa2p`: APNs' `.p8` (P-256, ES256) as two Lindell17 shards
  ([bron-crypto](https://github.com/bronlabs/bron-crypto)); the relay ends
  with the signature.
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

# xns-onion

`xns-onion` converts between XNS Ed25519 owner keys and Tor v3 onion
addresses. It can also turn an OpenSSL Ed25519 PKCS#8 private key into the
native files used by a Tor onion service.

## Build

```sh
go build -o xns-onion ./cmd/xns-onion
```

## Public key and onion address

Convert an XNS owner key to its onion address:

```sh
xns-onion address 20a16b378779e6f6cd8c7d694e22577a1abf03867a9b8b990a8b5720ebeb511d
```

Extract the XNS owner key from a Tor v3 onion address:

```sh
xns-onion owner ecqwwn4hphtpntmmpvuu4isxpinl6a4gpknyxgikrnlsb27lkeosjuqd.onion
```

Both commands validate the Ed25519 public key, onion version, and onion
checksum.

## OpenSSL private key to Tor service

Generate an Ed25519 private key:

```sh
openssl genpkey -algorithm Ed25519 -out service.pem
```

Create the Tor service directory:

```sh
xns-onion service service.pem service
```

The directory contains:

```text
hostname
hs_ed25519_public_key
hs_ed25519_secret_key
```

Existing files are never overwritten. The directory is mode `0700` and each
file is mode `0600`.

Move the directory to its permanent location, make it owned by the account
running Tor, and configure it in `torrc`:

```text
HiddenServiceDir /var/lib/tor/xns-service/
HiddenServicePort 80 127.0.0.1:8080
```

The application listening on `127.0.0.1:8080` should accept the claimed XNS
hostname, such as `example.xns`, in its HTTP `Host` header when it is reached
through XNS Resolver.

Inspect and verify a service directory:

```sh
xns-onion inspect service
```

This derives the public key from `hs_ed25519_secret_key`, verifies it against
`hs_ed25519_public_key`, verifies `hostname` when present, and prints the XNS
owner key and onion address.

## Private key formats

OpenSSL stores the original 32-byte Ed25519 seed in PKCS#8. Tor stores the
64-byte expanded Ed25519 secret derived from that seed. The conversion from
OpenSSL to Tor is deterministic, but the original seed cannot be recovered
from Tor's expanded secret. The XNS owner public key and onion address can
always be recovered.

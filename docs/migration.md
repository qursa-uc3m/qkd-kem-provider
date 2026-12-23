# Migration from v1

Version 2 replaces the oqsprovider fork with a provider-to-provider design.

Release summary: **delegate PQ KEM operations to another OpenSSL provider via
EVP, retaining the QKD protocol and the 0.1.x TLS wire layout.**

- PQ key generation and KEM operations are delegated through EVP.
- `OQSX_KEY`, component pointer arrays, internal length headers, liboqs calls,
  encoders, decoders, OIDs, and signature support were removed.
- The build now depends on OpenSSL and the QKD ETSI wrapper, not liboqs.
- TLS capabilities are dynamic: a `qkd_*` group is advertised only when its
  inner KEM is available from an active peer provider.
- Existing v1 group names, assigned experimental code points, public-share
  ordering, ciphertext ordering, and secret ordering are preserved.
- The historical `OQS_CODEPOINT_QKD_*` overrides continue to work; new builds
  should use `QKDKEM_CODEPOINT_*`.
- eFrodoKEM groups are new and use code points `0x3006` through `0x300b`.
- ETSI 004 now rejects `QKD_KEY_ID_CH=OFF` at configure time. That combination
  cannot complete its two-party stream setup before synchronous encapsulation;
  ETSI 014 continues to support both layouts.

The provider no longer serializes ephemeral KEM keys. Applications that used
the removed PEM/DER surface must keep those keys in the peer PQ provider or use
a separate persistence format.

## 0.2.0 to 0.3.0

The eFrodoKEM TLS groups moved from 0xfe00–0xfe05 to 0x3006–0x300b to
avoid collisions with oqsprovider. Coordinate both TLS peers or configure
matching overrides. The ML-KEM key format and strongSwan method IDs are
unchanged.

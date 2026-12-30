---
title: Signature and encryption algorithms
---

# Signature and encryption algorithms

## Which library does the work

Every algorithm has one row in `src/cryptotable.rs`, naming its provider:

- **josekit** 0.11.1 (MIT OR Apache-2.0, on its RustCrypto backends, never OpenSSL) parses and serializes every compact JWS and JWE, and does the cryptography of the classical rows: verifying and signing `RS256`/`384`/`512`, `PS256`/`384`/`512`, `ES256`/`384`/`512`, `ES256K`, `EdDSA` (Ed25519 and Ed448); verifying `HS256`/`384`/`512`; decrypting `RSA-OAEP-256`, `ECDH-ES` and `ECDH-ES+A128KW`/`A192KW`/`A256KW`; and the content encryption of every JWE (`A128GCM`/`A192GCM`/`A256GCM`, `A128CBC-HS256`/`A192CBC-HS384`/`A256CBC-HS512`).
- **This crate's own code** (`src/sigalg.rs`, `src/sigsign.rs`, `src/jwe.rs`, `src/hpke_kems.rs`), behind josekit's `JwsVerifier`, `JwsSigner` and `JweDecrypter` traits (`src/joseprovider.rs`), does what josekit does not have yet: `Ed25519` by that name (RFC 9864; josekit knows only `EdDSA`), ML-DSA, SLH-DSA, the composite ML-DSA algorithms, ML-KEM and its key-wrap variants (the content key; josekit then decrypts the content), HPKE key encryption (likewise), and Integrated HPKE (no `enc`, opened by this crate alone).

josekit also checks the registered header members of every token it reads: one of the wrong type (a numeric `kid`, a `typ` or `cty` that is not a string, a `jwk` that is not a JWK, an `x5t`, `nonce`, `apu` or `apv` that is not base64url) is refused as an invalid signature or with the one decryption error, whichever provider holds the algorithm; Integrated HPKE, which josekit does not open, is held to the same check. Every base64url segment and key member is decoded strictly: a last character with nonzero unused bits is refused.

When josekit gains one of the second group, its row moves and nothing else changes. The policy (which algorithms are accepted, which keys may be tried, RSA of 2048 bits or more, the HMAC secret floor, the refusals, CBC only with `allowCbcJwe`, the one decryption error, the `at_hash` table) is applied above both providers and is the same for either.

## Signature algorithms

What the crate verifies, then what it signs itself. What it encrypts is under [Encryption algorithms](#encryption-algorithms).

### Verified

`JWS_ALGORITHMS` lists every asymmetric algorithm the crate verifies, and `ID_TOKEN_HMAC_ALGORITHMS` the HMAC ones. Shared Signals SETs accept every asymmetric algorithm. ID Tokens and signed UserInfo accept those that `idTokenSigningAlgs` names and the provider advertises (default `RS256` only).

| Algorithm | Kind | Verified on | Notes |
|---|---|---|---|
| `RS256` | RSA PKCS#1 v1.5, SHA-256 | SETs, ID Tokens, signed UserInfo | RSA key of 2048 bits or more |
| `RS384` | RSA PKCS#1 v1.5, SHA-384 | SETs, ID Tokens, signed UserInfo | RSA key of 2048 bits or more |
| `RS512` | RSA PKCS#1 v1.5, SHA-512 | SETs, ID Tokens, signed UserInfo | RSA key of 2048 bits or more |
| `PS256` | RSA-PSS, SHA-256 | SETs, ID Tokens, signed UserInfo | salt the hash length; 2048 bits or more |
| `PS384` | RSA-PSS, SHA-384 | SETs, ID Tokens, signed UserInfo | salt the hash length; 2048 bits or more |
| `PS512` | RSA-PSS, SHA-512 | SETs, ID Tokens, signed UserInfo | salt the hash length; 2048 bits or more |
| `ES256` | ECDSA P-256, SHA-256 | SETs, ID Tokens, signed UserInfo | `r \|\| s`; key `crv` `P-256` |
| `ES384` | ECDSA P-384, SHA-384 | SETs, ID Tokens, signed UserInfo | key `crv` `P-384` |
| `ES512` | ECDSA P-521, SHA-512 | SETs, ID Tokens, signed UserInfo | key `crv` `P-521` |
| `ES256K` | ECDSA secp256k1, SHA-256 (RFC 8812) | SETs, ID Tokens, signed UserInfo | key `crv` `secp256k1`; a high `s` is accepted |
| `EdDSA` | Ed25519 or Ed448 (RFC 8037) | SETs, ID Tokens, signed UserInfo | the key's `crv` decides the curve |
| `Ed25519` | Ed25519 (RFC 9864) | SETs, ID Tokens, signed UserInfo | an `OKP` key with `crv` `Ed25519` only |
| `ML-DSA-44` | ML-DSA (FIPS 204) | SETs, ID Tokens, signed UserInfo | `AKP` key whose `alg` is `ML-DSA-44`; pure, empty context |
| `ML-DSA-65` | ML-DSA (FIPS 204) | SETs, ID Tokens, signed UserInfo | `AKP` key whose `alg` is `ML-DSA-65` |
| `ML-DSA-87` | ML-DSA (FIPS 204) | SETs, ID Tokens, signed UserInfo | `AKP` key whose `alg` is `ML-DSA-87` |
| `SLH-DSA-SHA2-128s` | SLH-DSA (FIPS 205) | SETs, ID Tokens, signed UserInfo | `AKP` key bound to the `alg`; pure, empty context |
| `SLH-DSA-SHAKE-128s` | SLH-DSA (FIPS 205) | SETs, ID Tokens, signed UserInfo | `AKP` key bound to the `alg` |
| `ML-DSA-44-ES256` | composite ML-DSA + ECDSA | SETs, ID Tokens, signed UserInfo | draft name; -07 and -03 encodings |
| `ML-DSA-65-ES256` | composite ML-DSA + ECDSA | SETs, ID Tokens, signed UserInfo | draft name; -07 and -03 encodings |
| `ML-DSA-65-ES384` | composite ML-DSA + ECDSA | SETs, ID Tokens, signed UserInfo | draft name; -07 and -03 encodings |
| `ML-DSA-87-ES384` | composite ML-DSA + ECDSA | SETs, ID Tokens, signed UserInfo | draft name; -07 and -03 encodings |
| `ML-DSA-44-Ed25519` | composite ML-DSA + EdDSA | SETs, ID Tokens, signed UserInfo | draft name |
| `ML-DSA-65-Ed25519` | composite ML-DSA + EdDSA | SETs, ID Tokens, signed UserInfo | draft -03 name |
| `ML-DSA-87-Ed448` | composite ML-DSA + EdDSA | SETs, ID Tokens, signed UserInfo | draft -03 name |
| `HS256` | HMAC SHA-256 | ID Tokens only | only when named; client secret at least 32 octets |
| `HS384` | HMAC SHA-384 | ID Tokens only | only when named; client secret at least 48 octets |
| `HS512` | HMAC SHA-512 | ID Tokens only | only when named; client secret at least 64 octets |

- **Composites** (draft-ietf-jose-pq-composite-sigs): both halves must verify. The ECDSA half takes either draft's encoding: draft -07's `0x04 || x || y` key and DER signature, or draft -03's `x || y` key and `r || s` signature. `ML-DSA-65-Ed25519` and `ML-DSA-87-Ed448` are draft -03 names. `ML-DSA-44`, `ML-DSA-65` and `ML-DSA-87` are registered (RFC 9964); the composite names are draft names.
- **Keys:** chosen from the JWKS by `kid` (any key when the token has none), with `use` `sig` or absent and a matching `alg` if the key names one. The key must fit the algorithm: the EC curve, the `OKP` `crv`, the `AKP` key's `alg`. RSA keys under 2048 bits are refused.
- **Refused:** `alg` `none`; the RFC 9864 names `Ed448` and `ESP256` (iya-sts uses them only in COSE); `HS256`/`HS384`/`HS512` on SETs, and on ID Tokens unless `idTokenSigningAlgs` names them.
- **HMAC client secret:** the key is the client secret's UTF-8 octets, which must be at least as long as the hash output (RFC 7518 section 3.2): 32 octets for `HS256`, 48 for `HS384`, 64 for `HS512`. A shorter secret fails the ID Token with a `signature` error naming the minimum, before any MAC is computed. A client registered with a shorter secret needs a new one from the provider.
- **`at_hash`, `c_hash` and `s_hash`** use the hash iya-sts uses for each `alg` (the left half of the digest is the claim):
  - SHA-256: `RS256`, `PS256`, `ES256`, `HS256`, `ES256K`, `ML-DSA-44`, `SLH-DSA-SHA2-128s`, `SLH-DSA-SHAKE-128s`, `ML-DSA-44-ES256`, `ML-DSA-65-ES256`.
  - SHA-384: `RS384`, `PS384`, `ES384`, `HS384`, `ML-DSA-65`, `ML-DSA-65-ES384`, `ML-DSA-87-ES384`.
  - SHA-512: `RS512`, `PS512`, `ES512`, `HS512`, `EdDSA` (either curve), `Ed25519`, `ML-DSA-87`, `ML-DSA-44-Ed25519`, `ML-DSA-65-Ed25519`.
  - SHAKE256 with a 114-octet output: `ML-DSA-87-Ed448`.
- **Runtime:** pure Rust: josekit 0.11.1 (MIT OR Apache-2.0) for the rows above, and RustCrypto crates (MIT OR Apache-2.0) as locked in `Cargo.lock`: `rsa` 0.10.0, `p256`/`p384`/`p521`/`k256` 0.14.0, `ed448-goldilocks` 0.14.0-pre.15 (a pre-release, the only Ed448 crate on the `signature` 3 generation), `ml-dsa` 0.1.3, `slh-dsa` 0.2.0, `hmac` 0.13.0, `sha2` 0.11.3, `shake` 0.1.0; and `ed25519-dalek` 3.0.0 (BSD-3-Clause); for decryption `ml-kem` 0.3.8, `x-wing` 0.1.1, `hpke` 0.15.3 (rust-hpke), `aes` 0.9.4, `aes-gcm` 0.11.1, `aes-kw` 0.3.1, `cbc` 0.2.1, `chacha20poly1305` 0.11.0, `cshake` 0.2.1 (KMAC256), `hkdf` 0.13.0, `x448` 0.14.0-pre.12 (pinned, a pre-release like `ed448-goldilocks`) and `x25519-dalek` 3.0.0 (BSD-3-Clause), `subtle` 2.6.1 (BSD-3-Clause). `ml-kem`, `x-wing` and `hpke` say they have never been independently audited. No system crypto library. Rust edition 2021. The minimum supported Rust version is 1.88 (`rust-version` in `Cargo.toml`): `sha2` 0.11 and the `icu_*` 2.4 crates under `url` need it. Built and tested on current stable Rust (`rust:1`).
- **Interop:** every algorithm is checked against vectors produced by iya-sts's own signer (`src/tests/sig_interop/`, data only) in `src/sig_interop_test.rs`, through the SET verifier and the ID Token signature check: every valid vector must verify and every altered one must fail. `every_listed_algorithm_has_a_vector_that_verifies` fails if an algorithm on `JWS_ALGORITHMS` or `ID_TOKEN_HMAC_ALGORITHMS` has no passing vector.

### Signed by the library

The crate signs two things: the `private_key_jwt` client assertion and the DPoP proof (serialized by josekit and signed by josekit for the classical algorithms, by `src/sigsign.rs` for the others, the same signer as gnap-caep-risc-rust and saml2-sp-rust). It builds no request object (JAR): with PAR it pushes the plain authorization parameters as a form, and the authorization request carries `client_id` and `request_uri` only. It signs nothing for Shared Signals. No Cargo feature changes this list; the algorithms below are in every build. The wire formats are the ones the crate verifies: ECDSA `r || s`; ML-DSA and SLH-DSA pure, empty context, hedged (randomized); composites over M' with the Label as the ML-DSA context, both halves, the four ECDSA composites in the draft -07 encoding (`0x04 || x || y` public key, DER signature half).

| What is signed | Algorithms offered | Default | Key types / sizes | How it is chosen (config option) |
|---|---|---|---|---|
| `private_key_jwt` client assertion (RFC 7523: header `alg`, `typ` `JWT`, `kid` when the key is a JWK with one; `iss` = `sub` = the client ID, `aud` = the provider's `issuer`, a random UUID v4 `jti`, `iat`, `exp` 60 s later). Sent to the token endpoint (code, refresh, client credentials) and the PAR endpoint. | `RS256`, `RS384`, `RS512`, `PS256`, `PS384`, `PS512`, `ES256`, `ES384`, `ES512`, `ES256K`, `EdDSA` (Ed25519 or Ed448, the key decides), `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`, `SLH-DSA-SHA2-128s`, `SLH-DSA-SHAKE-128s`, `ML-DSA-44-ES256`, `ML-DSA-65-ES256`, `ML-DSA-65-ES384`, `ML-DSA-87-ES384`, `ML-DSA-44-Ed25519`, `ML-DSA-65-Ed25519`, `ML-DSA-87-Ed448` | the key's: `RS256` for RSA, `ES256`/`ES384`/`ES512`/`ES256K` by the EC curve, `EdDSA`, the AKP key's `alg` | RSA 2048 bits or more (3072 recommended: iya-sts's product floor); EC P-256, P-384, P-521, secp256k1 (by the curve OID or `crv`; brainpool and other curves refused); Ed25519, Ed448; ML-DSA (the 32-octet seed; an expanded-only PKCS#8 key is refused), SLH-DSA (the 64-octet key, or the 48-octet seeds), composite (the ML-DSA seed then the traditional key). X25519 and X448 keys are refused as signing keys. PEM PKCS#8 (RFC 9881, RFC 9909 and the RFC 10073 composite OIDs included), SEC 1 `EC PRIVATE KEY`, PKCS#1 `RSA PRIVATE KEY`, or a private JWK (`RSA`, `EC`, `OKP`, `AKP` with `alg` and `priv`). | `tokenEndpointAuthMethod: "private_key_jwt"`, `privateKey`, `privateKeyAlg` (must fit the key, and be on the provider's `token_endpoint_auth_signing_alg_values_supported` when listed; creation fails otherwise). `RelyingParty::client_jwks()` gives the public JWK Set to register. |
| DPoP proof (RFC 9449: `typ` `dpop+jwt`, `jwk` (public members only; AKP with its `alg`), `jti`, `htm`, `htu`, `iat`, the origin's latest `nonce`, and `ath` on resource requests). The key is bound by its RFC 7638 thumbprint (`alg`, `kty`, `pub` for AKP). | the same list, except `EdDSA` on Ed448: iya-sts refuses an Ed448 DPoP key until rcbj/iya-sts#2708, so the crate refuses one at creation with an error naming that issue (`DPOP_ED448_REFUSED`). | `ES256` (`DPOP_ALG`) for a generated key; the key's own for `dpopKey` | as above (Ed448 excepted) | `dpop` (`auto`: only when the provider lists the algorithm in `dpop_signing_alg_values_supported`; `always`: creation fails otherwise; `never`), `dpopKey`, `dpopAlg`. |
| The embedded PEP's RFC 7523 assertion and its DPoP proofs (feature `pep`; signed by the `iya-pep` crate, not by this crate's code) | `ES256` for an EC P-256 key, `RS256` for an RSA key | follows the key | EC P-256, or RSA of 2048 bits or more | `pep.assertionKey`. `RelyingParty::create` refuses the `private_key_jwt` key or the DPoP key here (JWK thumbprint). [docs/remote-pep.md](docs/remote-pep.md) has the detail. |

Every offered algorithm is tested: `src/outbound_test.rs` signs a DPoP proof and a client assertion with each and verifies it with the crate's own verifier, and `src/sigsign.rs`'s tests round-trip each key through JWK and PKCS#8. Those artifacts were also checked by iya-sts's own verifiers (sig-interop-vectors' `outbound/tools/sts-verify.mjs`, image `iya-sts:outbound-5a5d6aa`): all accepted in development and product mode (ES256K is refused in product unless the realm lists it, as iya-sts documents).

### Request size with post-quantum DPoP

A request bound with DPoP carries the access token and the proof in its headers, and post-quantum signatures make both large: about 18,200 characters when both are signed with ML-DSA-87, and about 13,500 with ML-DSA-65. This library sends such a request whole. The API or proxy that receives it must accept at least 32 KB of request headers; many stop at 8 or 16 KB by default and answer 431 (`userinfo` then returns an `OidcError` that names the status). Until yours accepts that much, `dpopAlg` can stay classical (`ES256`, the default).

## Encryption algorithms

The crate encrypts nothing. It decrypts JWE ID Tokens and UserInfo responses (`src/jwe.rs`, with josekit as `src/cryptotable.rs` says) when `decryptionKeys` is set: a five-part token is opened, and what is inside must be a signed JWT (nested, `cty` `JWT`), which then goes through the ordinary ID Token or UserInfo validation (an unsigned, encrypted-only token is refused). Without `decryptionKeys` an encrypted token is refused, never read. Tokens kept in the session cache are held in memory as they arrived. TLS is rustls with the aws-lc-rs provider (X25519MLKEM768 preferred, X25519 still offered), trusting the operating system's store plus `tlsCa`.

| Direction | What | Key management (`alg`) | Content encryption (`enc`) | Refused | Config |
|---|---|---|---|---|---|
| Encrypt | nothing | — | — | — | — |
| Decrypt | ID Token (token and refresh responses), UserInfo (`application/jwt`) | `RSA-OAEP-256` (RSA 2048 bits or more); `ECDH-ES`, `ECDH-ES+A128KW`, `ECDH-ES+A192KW`, `ECDH-ES+A256KW` (EC P-256, P-384, P-521; Concat KDF, `apu`/`apv`); `ML-KEM-512`, `ML-KEM-768`, `ML-KEM-1024` (direct) and `ML-KEM-512+A128KW`, `ML-KEM-768+A192KW`, `ML-KEM-1024+A256KW` (draft-ietf-jose-pqc-kem-05 as iya-sts reads it: the ciphertext in the `ek` header, KMAC256 with AlgorithmID = `enc` (direct) or `alg` (key wrap) and no PartyU/PartyV, the private key the 64-octet `d || z` seed); HPKE Integrated `HPKE-0` to `HPKE-16` and Key Encryption `HPKE-0-KE`, `HPKE-1-KE`, `HPKE-2-KE`, `HPKE-3-KE`, `HPKE-5-KE`, `HPKE-7-KE` to `HPKE-16-KE` (draft-ietf-jose-hpke-encrypt-22, base mode): DHKEM P-256/P-384/P-521/X25519/X448, X-Wing (`HPKE-10`, `HPKE-11`), MLKEM768-P256 and MLKEM1024-P384 (`HPKE-8`, `-9`, `-12`, `-13`), ML-KEM-512/768/1024 (`HPKE-14`, `-15`, `-16`) | `A128GCM`, `A192GCM`, `A256GCM`; `A128CBC-HS256`, `A192CBC-HS384`, `A256CBC-HS512` only with `allowCbcJwe` (MAC checked before decryption); none for Integrated HPKE | `RSA1_5`, `RSA-OAEP` (SHA-1), `dir`, `A*KW`, `A*GCMKW`, `PBES2-*`, ECDH-ES on X25519/X448 keys; `zip`; `crit`; CBC without `allowCbcJwe`; an HPKE `psk_id` (only base mode is opened); `HPKE-4-KE`, `HPKE-6-KE` (not defined by draft -22) | `decryptionKeys`, `allowCbcJwe` |

- **HPKE suites not supported:** none of the 31 `HPKE-*` names iya-sts offers is missing. `HPKE-5`/`-6` (X448) and `HPKE-14` (ML-KEM-512) are this crate's own KEMs on the `hpke` crate's key schedule (`src/hpke_kems.rs`); the others are the `hpke` crate's. The hybrid suites (`HPKE-8` to `-13`) follow individual drafts and are checked only against iya-sts's own vectors (OpenSSL has no X-Wing).
- **Keys:** chosen by the header's `kid` when one of `decryptionKeys` has it, else every key that fits the `alg` is tried. A key fits when `use` is `enc` or absent and: RSA for `RSA-OAEP-256`; EC on the `epk`'s curve for ECDH-ES; for ML-KEM and the post-quantum HPKE suites an `AKP` key whose `alg` is exactly the JWE's (an `ML-KEM-768` key does not open `ML-KEM-768+A192KW` or `HPKE-15`); for the classical HPKE suites an EC or OKP key on the suite's curve, whose `alg`, if any, is the suite's. iya-sts picks the first fitting key and ignores `kid`, so register one key per `alg`.
- **One error:** every failure after the header is read (wrong key, bad tag, bad padding, bad KEM ciphertext) is the same `validation` error, `DECRYPT_FAILED` ("the encrypted token could not be decrypted"), so the answer says nothing about which step failed.
- **Making and registering keys:** `generate_encryption_key(alg, kid)` returns a new private JWK for any `alg` above (RSA 3072, EC P-256 for ECDH-ES); `public_encryption_jwk` strips its private members, and `RelyingParty::encryption_jwks()` returns the public JWK Set of the configured keys. Register that set as the client's `jwks` (or serve it at its `jwks_uri`) and set `id_token_encrypted_response_alg`/`_enc` and `userinfo_encrypted_response_alg`/`_enc` on the client at iya-sts. iya-sts encrypts with ML-KEM or HPKE only while the realm's `keys.offerKemEncryption` is on (off by default); with it off only `RSA-OAEP-256`, `RSA-OAEP` and the ECDH-ES algorithms are offered, and a client registered for a KEM algorithm then gets no response, never a clear one.
- **Tested:** `src/outbound_test.rs` opens every JWE in `src/tests/outbound/jwe/` (made by iya-sts's own encryption code; 66 valid, 66 wrong-key twins) and requires the uniform error for each wrong key, the CBC ones also refused without `allowCbcJwe`, the nested ML-DSA-65 ID Token verified after decryption; and `every_accepted_alg_and_enc_has_a_vector_that_decrypts` fails if an accepted `alg` or `enc` has no vector that decrypts.

**Other cryptography:** PKCE `S256` only (`pkce::code_challenge_s256`; the provider must list `S256` if it lists any method); DPoP `ath` = base64url(SHA-256(access token)); the DPoP key's JWK thumbprint (RFC 7638, SHA-256), sent as `dpop_jkt`; `state`, `nonce`, the PKCE verifier and a generated session id are 32 octets from the OS CSPRNG (`rand::rng()`), base64url; the assertion's `jti` is a random UUID v4 and the DPoP `jti` 32 random octets; authorization codes already redeemed are remembered for 600 s by their SHA-256 (hex), not in clear; `state` and the ID Token's `nonce` are compared in constant time; HMAC ID Tokens are checked with `hmac` 0.13 (see [Verified](#verified)). The crate sets no cookie: the demo's session cookie is the demo's.

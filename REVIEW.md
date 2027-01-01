# Review guide

## Scope and provenance

The root and leaf implementation, detached proof transport, two Swift helpers, packet codec and Unix framing match the corresponding implementation files byte for byte at extraction. [SHA256SUMS](SHA256SUMS) lists those seven files. Run `shasum -a 256 -c SHA256SUMS` on macOS or `sha256sum -c SHA256SUMS` on Linux to check this snapshot. The manifest identifies the reviewed bytes. It cannot independently attest the application build.

The [profile adapter](src/agent/mod.rs) retains file and key handling for a reduced configuration. The stream and TLV helpers omit synchronization state. The vault module omits migration and administrative controls. The socket fixture substitutes a single authenticated echo for application dispatch and uses a local listener in place of a forwarder. It excludes policy, persistence of application actions, routing, TLS, credential distribution and confidential search. Tests run with fresh temporary profiles.

## Trust assumptions

- An operator provisions both the Ed25519 identity and the ML-DSA root pin through an authenticated channel. Each endpoint checks its own policy. A configured root requires the full signed exchange. An absent root selects a separate legacy client path. The fixture's server refuses unauthenticated echo requests.
- The profile directory, operator, OS, process, clock and random source are trusted. Forwarders carry visible names and lengths. Authentication alone provides no confidentiality for the echo or other public Data.
- The design assumes an application can safely handle duplicate requests. A 30-second timestamp tolerance and a random challenge do not provide exactly-once execution. A caller that loses the proof can have an uncertain result.

## What is signed

Integers below are unsigned, big-endian. Times are seconds since the Unix epoch. Arrays in the signing prefixes are compact JSON encoded as UTF-8. Concatenation uses the binary bytes directly. The root pin uses the prefix `ml-dsa-87:` and standard Base64 of the raw 2,592-byte public key. The identity string is lowercase hex of the 32-byte Ed25519 public key.

| Exchange | Request | Response |
| --- | --- | --- |
| `pq-cert` | Ed25519 Data with caller certificate, named under the caller's auth prefix with a fresh random component | Responder certificate in Ed25519 Data matching the Interest |
| `pq-call` | 4,627-byte ML-DSA signature followed by the call body | Ed25519 Data containing the exact inner application reply |
| `pq-proof/<digest>` | Exact Interest with the lowercase SHA-384 hex digest of the signed call | Ed25519 Data containing responder generation and detached ML-DSA signature |

The first two Interests carry ApplicationParameters with a ParametersSha256DigestComponent. Both clients and servers use this experimental application convention. It introduces no new NDN signature type.

**Certificate.** The 2,616-byte body contains generation, issuance and exclusive expiry as three 64-bit integers followed by the leaf public key. The root signs `["ndn-agent/ml-dsa-87/cert/v1",ownerPrefix,ed25519Hex]` followed by the body. Appending its 4,627-byte signature gives 7,243 bytes.

**Call.** The body contains a one-byte caller alias length, alias bytes, 64-bit generation, 64-bit timestamp, 32 random bytes and the inner Interest. The leaf signs `["ndn-agent/ml-dsa-87/call/v1",targetPrefix]` followed by the body. The proof digest covers both signature and body.

**Reply.** The responder signs the literal ASCII bytes `ndn-agent/ml-dsa-87/reply/v1`, then the 48-byte call digest, its 64-bit generation and the complete inner reply. The proof cache holds at most 128 entries for up to 30 seconds. A client checks the detached proof before returning the reply. The fixture then verifies the inner Data name, key locator and Ed25519 signature.

## Rotation and storage

- The configured lifetime defaults to 86,400 seconds and ranges from five seconds for tests to 30 days. First use at or after expiry creates a new leaf. A forced rotation can advance earlier. Idle profiles do no background work.
- Each peer retains the highest accepted certificate for the configured alias and root. A newer certificate supersedes the previous leaf immediately at that peer. A peer that has yet to learn the change can still accept an unexpired older certificate. Concurrent rotation may interrupt an in-flight call.
- The local vault wraps the signing material with AES-256-GCM. The software fixture stores its vault key locally. With hardware enrollment, a Secure Enclave ML-KEM key wraps the vault and a separate Secure Enclave ML-DSA key certifies the software leaf. Unwrapped vault and leaf material exist in process memory. The Ed25519 seed is a separate owner-only file.
- File locks and replacement coordinate local writers. Restoring an older directory can also restore older state. The experiment provides no hardware rollback counter, remote attestation, root recovery service or automatic rotation of the root, recipient, storage and packet keys.
- The separate envelope uses `NDN-KEM2`, a 1,568-byte ML-KEM-1024 encapsulation and a 12-byte nonce followed by AES-256-GCM ciphertext and its 16-byte tag. Each message uses a fresh encapsulation. Purpose labels are authenticated. Static recipient keys provide no forward secrecy.

## Evidence and questions

The default tests cover expiry, reopening, generation changes, credential integrity, recipient and purpose binding, bounded framing and two signed socket round trips. The opt-in suite adds CryptoKit interoperability and hardware enrollment. These are functional checks. Independent review remains open.

- Can another NDN implementation reproduce each transcript and validate both the inner and outer Data without application-specific state?
- Which rotation overlap and clock policies make independent devices usable through disconnections while keeping authorization decisions explicit?
- Which retry semantics should a caller require before submitting an operation with side effects?
- What evidence should operators retain to distinguish expired material, a missing detached proof and a changed trust decision without logging private payloads?

The algorithm references are [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) and [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final). The [RustCrypto ML-DSA release](https://docs.rs/crate/ml-dsa/0.1.3) includes its own security warning. Standards for individual primitives do not validate this protocol or its implementations.

# NDN agent authentication review

This Rust fixture shows how two agents authenticate a request and its reply while rotating their signing keys. Three NDN exchanges keep each packet within 8,800 bytes. The agents check both ML-DSA-87 proofs and Ed25519 Data signatures. A separate envelope test covers ML-KEM-1024 and AES-256-GCM.

**Open for independent review.** The protocol is experimental. No independent audit, FIPS validation, NSA certification or NDN project endorsement is claimed. Use disposable synthetic data.

We welcome a second implementation of the [certificate, call and reply transcripts](REVIEW.md#what-is-signed). Start with one exchange. Include the commit and the exact bytes you checked, using synthetic inputs. [Report an interoperability result](https://github.com/mstits/ndn-agent-security-review/issues/new?template=interop.md) or [send a sensitive finding privately](SECURITY.md).

## Run locally

Use a current stable Rust toolchain on macOS or Linux. The five portable tests passed on macOS and in an ARM64 Linux container on the same Mac with Rust 1.95. Three additional Mac tests passed with CryptoKit. Cargo fetches public dependencies on first build. The tests need no external forwarder, credentials, model, service account or live network.

```sh
git clone https://github.com/mstits/ndn-agent-security-review.git
cd ndn-agent-security-review
cargo test --locked
cargo clippy --locked --all-targets -- -D warnings
```

The [round trip](src/agent/tests.rs) creates two temporary profiles, pins both identities, sends a signed request through a local Unix socket and verifies the returned packet. It reopens both profiles, rotates both leaves and repeats. The only operation returns the fixed word `review`. A second test advances the clock across the expiry boundary and checks the persisted signing generation after restart.

On a compatible Mac with Apple developer tools and Secure Enclave support for both algorithms, also run the three opt-in tests. They create disposable keys, check Rust and CryptoKit in both directions and reopen a hardware-backed signing root.

```sh
cargo test --locked cryptokit -- --ignored
```

## Review the design

1. Read the [wire format, assumptions and open questions](REVIEW.md).
2. Start with [enrollment and rotation](src/agent/auth.rs), [request and reply binding](src/agent/auth/transport.rs), or [key storage and envelopes](src/agent/protection.rs).
3. Share non-sensitive interoperability results in an [issue](https://github.com/mstits/ndn-agent-security-review/issues) or contribute a small reproducible test. Include the commit, OS, toolchain, expected behavior and observed result. Follow the [private reporting policy](SECURITY.md) for sensitive findings.

This repository contains a review fixture. It omits the application, agent authorization policies, retrieval indexes, model integrations and operational profiles. The fixture has no deployment entry point. An application must separately authorize each operation and handle duplicate delivery.

## License and dependencies

The original code and documentation are under the [MIT License](LICENSE). External dependencies retain their own licenses. Cargo resolves the [NDN TLV codec](https://github.com/Quarmire/ndn-rs/tree/00b46023f1c380904c43bc1d2be5a43f523dcfcb/crates/core/ndn-tlv) at a pinned revision. Inspect [Cargo.lock](Cargo.lock) or run `cargo tree --locked` for exact resolutions.

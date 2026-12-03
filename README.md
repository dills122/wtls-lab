# wtls-lab

A standalone Rust implementation of **WAP-199 Wireless Transport Layer Security**. Build and inspect WTLS exchanges, then compare them with period WAP clients and gateways in an isolated lab.

[Project site](https://dills122.github.io/wtls-lab/) · [Handbook](docs/README.md) · [Support and evidence](docs/WAP_199_EVIDENCE_MATRIX.md)

## Try it locally

Use a recent stable Rust toolchain, OpenSSL 3.2+ development libraries, and pkg-config.

```sh
cargo test --locked --workspace
cargo run --locked --bin wtls-inspect -- --timeline fixtures/blackberry-7290-kwtls-key-refresh.trace
```

The tests and capture inspector run on the host. A Windows XP guest is needed for live historical-client testing.

## Find what you need

| Task | Start here |
| --- | --- |
| Set up the isolated Windows XP guest | [XP lab setup](docs/lab/XP_SETUP.md) |
| Choose a modern tool or a period peer | [Tooling and peer matrix](docs/lab/TOOLS.md) |
| Run a test, capture traffic, or continue a slice | [Testing and evidence](docs/lab/TESTING.md) |
| Integrate the Rust library or inspect a trace | [Protocol and tooling reference](docs/REFERENCE.md) |
| See the support promise and open work | [Discovery queue](docs/WTLS_DISCOVERY_QUEUE.md) |

**Pre-alpha.** The authenticated RSA / 3DES-CBC-EDE / full SHA UDP profile covers full and resumed handshakes, protected records, key refresh, and close handling. The BlackBerry 7290 has verified the Rust gateway live. Independent gateway evidence for the Rust client on that exact suite remains open.

Part of [WAP Labs](https://github.com/dills122/wap-labs). The library and lab tools build independently of Waves.

## License

The Rust library is licensed under either the [MIT License](LICENSE-MIT) or the
[Apache License, Version 2.0](LICENSE-APACHE), at your option.

Unless you explicitly state otherwise, any contribution intentionally submitted
for inclusion in the library by you, as defined in the Apache-2.0 license, shall
be dual licensed as above, without any additional terms or conditions.

## Third-party

Rust dependencies use permissive licenses. The library links the system OpenSSL
(Apache-2.0 from version 3.0) and does not bundle it.

Lab interoperability evidence names third-party peers: Kannel 1.4.5, WinWAP,
the BlackBerry JDE simulator, and a privately patched historical KWTLS 1.0.3.
Their software is not distributed here. The KWTLS patches and binaries are private;
KWTLS source and raw logs also stay outside this repository. Third-party peer
captures in `fixtures/` are evidence, not relicensed third-party software.

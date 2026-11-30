# Run and verify WTLS tests

[Handbook](../README.md) · [XP setup](XP_SETUP.md) · [Tooling](TOOLS.md)

## Run the host checks

These are the normal starting gates for a fresh clone. Use a recent stable Rust toolchain, OpenSSL 3.2+ development libraries, and pkg-config.

```sh
cargo test --locked --workspace
cargo clippy --locked --offline --all-targets -- -D warnings
cargo fmt --all --check
python3 -B -m unittest discover -s scripts/ruflo -p '*_test.py'
```

The first Cargo command fills the dependency cache. Add `--offline` to the test command once the cache is populated. The Python command checks the Ruflo runner locally without launching a reviewer.

| What you changed | Start with |
| --- | --- |
| Record framing | `cargo test --locked --test record_codec` |
| Trace output | `cargo test --locked --test inspector` |
| Live UDP abstraction | `cargo test --locked --test udp_adapter` |
| Final flight with application data | `cargo test --locked dq08_` |

## CI

GitHub Actions runs the four host checks above on every pull request and push to `main`, using stable Rust and Python 3.11. Formatting and runner unit tests use Ubuntu; Clippy and Rust tests use macOS with Homebrew `openssl@3` and pkg-config. The server requires OpenSSL 3.2+ for RSA implicit rejection, so Ubuntu's system OpenSSL 3.0 is insufficient. Cargo dependencies and build outputs are cached; Clippy fetches locked dependencies before running offline.

To reproduce CI locally, run the four commands above. On macOS, first select Homebrew OpenSSL:

```sh
export OPENSSL_DIR="$(brew --prefix openssl@3)"
export PKG_CONFIG_PATH="$OPENSSL_DIR/lib/pkgconfig"
```

## Strict runner host tests and operator check

These checks generate disposable CA/leaf identities in temporary directories.
They use only the host and library client; they do not launch a VM or handset.
The binary suite uses fixed certificate clocks and ephemeral loopback UDP ports;
its lifecycle checks full → resumed → full with both close scopes and a protected
echo on every connection. It also checks wrong-CA and expired-leaf typed errors,
public-only enrollment bytes, native identity loading, permissions, overwrite
refusal and the original no-option defaults/page response. The executable test
checks CLI generation, fingerprints, enrollment without the CA private key,
stdin closure and echo without a gateway duration limit, then explicitly kills
and reaps the child. A separate test checks automatic one-second expiry with
a generous deadline. Both tests kill and reap children on panic. Directory
regressions cover symlink suffixes and replacement of the output path after
validation; child files stay attached to the originally opened directory.
Both fixed-clock UDP and executable lifecycle tests cover an explicitly
selected 1024-bit leaf with a provisioned CA. Executable tests assert that
no size options still generate 2048-bit CA/leaf keys and print no weak-key
warning; selecting a 1024-bit leaf or CA prints the required warning.

```sh
cargo test --locked --offline --bin wtls-udp-lab
cargo test --locked --offline --test udp_lab_cli
```

Before committing, reproduce the four CI gates with a populated dependency cache:

```sh
cargo test --locked --offline --workspace
cargo clippy --locked --offline --all-targets -- -D warnings
cargo fmt --all --check
python3 -B -m unittest discover -s scripts/ruflo -p '*_test.py'
```

For a fresh operator enrollment, outside the repository:

```sh
cargo run --locked --offline --bin wtls-udp-lab -- generate --out-dir /tmp/wtls-enrollment
openssl dgst -sha256 /tmp/wtls-enrollment/ca.wtls /tmp/wtls-enrollment/leaf.wtls
cargo run --locked --offline --bin wtls-udp-lab -- \
  --ca-cert /tmp/wtls-enrollment/ca.wtls \
  --leaf-cert /tmp/wtls-enrollment/leaf.wtls \
  --leaf-key /tmp/wtls-enrollment/leaf-key.pem \
  --listen 127.0.0.1:9203 --enroll-listen 127.0.0.1:9201 --duration-secs 1800
```

The generator refuses overwrite and writes `0600` keys. Both RSA keys default
to 2048 bits. For a legacy peer that requires a fixed-width 1024-bit leaf,
explicitly add `--leaf-bits 1024` to `generate`; `--leaf-bits` accepts only
1024 or 2048, and `--ca-bits` accepts only 1024, 2048 or 4096. Selecting 1024
for either key prints a weak-RSA warning for legacy lab interop. The same
strict handshake, echo and resumed lifecycle tests must pass for that pair;
this does not claim a live historical-gateway or BlackBerry rerun.
For a guest with a
period clock, explicitly set `--not-before` and `--not-after` Unix timestamps
covering both host and guest validation times. Fetch the **public** CA on clear
UDP 9201, compare the complete root thumbprint with the generated public
certificate digest (select the same digest algorithm if the device UI differs),
and confirm **Explicitly Trusted**. Leave **Prompt For Server Trust = Yes**.
Then visit UDP 9203 and require no leaf exception, `handshake=Full`, verified
Finished, the protected page and its acknowledgment. Keep the process alive;
`connection-close` plus refresh must resume, and `session-close` plus refresh
must produce a full handshake. Keep the same CA files across restart checks.
See the [runner reference](../REFERENCE.md#strict-provisioned-trust-runner-and-public-ca-enrollment)
for URLs, CLI options and thumbprint distinctions.

This supported runner replaces the lost scratch wrapper for WTLS-211/212/213.
**Live strict-trust reproduction on the BlackBerry has not been repeated with
this runner.** It remains an operator-run step, separate from all host gates;
preserve a new capture, commit ID, clocks, names, public fingerprints and device
observations when it is performed. Do not treat Rust-to-Rust host tests as new
independent historical-peer evidence.

## Inspect an existing exchange

```sh
cargo run --locked --bin wtls-inspect -- --timeline fixtures/blackberry-7290-kwtls-drop-final.trace
```

Read the event direction and record boundaries first. In this capture, the length-only relay drop is event 4, and the five client commit repeats point to event 3. The endpoint and relay observations establish where the handshake stopped. [Timeline format](../REFERENCE.md#handshake-timeline) · [Final-flight loss evidence](../KWTLS_LAB_BASELINE.md#final-server-flight)

## Live BlackBerry and KWTLS

1. Prepare the [isolated XP guest](XP_SETUP.md), enrolled lab CA, and the pinned [KWTLS build and relay](../KWTLS_LAB_BASELINE.md#build-and-launch). Choose a new capture name before starting the run. Run one gateway on the lab address and port for the selected test.
2. Open the lab URL in the stock 7290 Browser. Confirm an authenticated full handshake, the protected page, and a matched WTP acknowledgment. Record the exact negotiated suite and any prompt.
3. Change one condition per run. The [loss runs](../KWTLS_LAB_BASELINE.md#live-handshake-datagram-loss) withheld one server datagram in each case. The [refresh run](../KWTLS_LAB_BASELINE.md#live-key-refresh-on-one-connection) kept one connection and matched page transactions around record sequences 8 and 32 in both directions.
4. Stop the host processes and shut down the XP guest after preserving the evidence.

For the Rust gateway full → resumed → full check, follow the [close commands and expected outcomes](../REFERENCE.md#reusable-udp-adapter-and-blackberry-lab). Use the [provisioned BlackBerry receipt](../../fixtures/HISTORICAL_PEERS.md#blackberry-provisioned-trust-reconnect-lifecycle) as the strict-trust comparison. The standalone [WinWAP lane](../REFERENCE.md#direct-winwap-compatibility-test) uses its own server profile and port.

## What counts as evidence

| Claim | Keep with the result |
| --- | --- |
| A datagram arrived or was withheld | Capture point, direction, timestamp, disposition, and bytes or a documented length-only marker |
| A retry was byte-identical | Original event, retry event, direction, and elapsed time from the capture |
| A handshake was full or resumed | Negotiated suite, when the session ID was issued or reoffered, flight shape, and endpoint verification of protected Finished |
| Protected application data worked | Browser page or echo and the matching endpoint delivery or WTP acknowledgment |
| A result is reproducible | Code or build revision, peer and tool versions, lab topology, test inputs, and a capture path or digest |

Use the [peer notes](../../fixtures/HISTORICAL_PEERS.md), [evidence matrix](../WAP_199_EVIDENCE_MATRIX.md), and [machine-readable ledger](../WTLS_EVIDENCE.json) to check which evidence already exists. A deterministic result and a live historical-peer observation support different claims.

## For agents and resumed sessions

- Start with the current [discovery queue](../WTLS_DISCOVERY_QUEUE.md) and verify the current branch and checkpoint. The [November 22 handoff](../work/handoffs/2026-11-22-wtls.md) records the DQ-08 restart point.
- Pin the WAP edition and corrected clauses, commit baseline, allowed files, focused commands, and live acceptance criteria before changing behavior.
- Use the [supervised workflow](../SUPERVISED_WORKFLOW.md#run-the-wtls-loop) for the Ruflo work and read-only review. Keep the operator-run XP check distinct from Cargo gates.
- Record the tested commit, observed outcome, and remaining gap with the capture or test reference.

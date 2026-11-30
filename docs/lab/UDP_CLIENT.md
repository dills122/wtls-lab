# Strict Rust UDP client and plain UDP backend

These host tools exercise the provisioned WAP-199 profile: unrestricted RSA
(8), 3DES-CBC-EDE (6), full SHA (3), a native WTLS RSA leaf, explicit record
sequences (2), and null compression (0). The library offers refresh value 3
(eight records) and checks the selected value. Host loopback tests establish
repository-peer behavior; they do not establish independent-peer interoperability.

```sh
cargo build --locked --offline --bins
```

## Generate an identity and run the strict gateway

Generate disposable files in a new empty directory outside the repository.
Only the public `ca.wtls` is needed by the client. Keep private keys private.

```sh
target/debug/wtls-udp-lab generate --out-dir /tmp/wtls-client-identity \
  --subject gateway.lab.invalid

target/debug/wtls-udp-lab \
  --listen 127.0.0.1:9203 --no-stdin \
  --ca-cert /tmp/wtls-client-identity/ca.wtls \
  --leaf-cert /tmp/wtls-client-identity/leaf.wtls \
  --leaf-key /tmp/wtls-client-identity/leaf-key.pem
```

The expected subject must equal the entire native leaf subject, including
spacing and attributes. The client validates its self-signed native public CA
and its validity, then uses that CA's key and subject in
`ResumableClient::provisioned`. The library independently verifies the leaf's
issuer, signature, subject, validity and Finished. PEM/X.509 roots are outside
this tool's format.

## Fetch repeatedly on one protected connection

```sh
target/debug/wtls-udp-client fetch 40 \
  --gateway 127.0.0.1:9203 \
  --ca-cert /tmp/wtls-client-identity/ca.wtls \
  --expected-subject gateway.lab.invalid \
  --url http://lab.invalid/page \
  --timeout-ms 1000 --retries 3 --deadline-ms 30000 \
  --trace /tmp/client-fetch-40.trace

target/debug/wtls-inspect --timeline /tmp/client-fetch-40.trace
```

`fetch N` uses **one** WTLS connection for 1..16000 sequential class-2 WTP
transactions, each carrying a WSP GET with a distinct increasing 15-bit TID.
The client requires a matching Result with the responder direction bit, WSP
Reply, status `0x20`, a bounded header length, textual WML content type
(`0x88`), and a nonempty UTF-8 body containing `WTLS lab`.
Override the substring with `--expect-body TEXT`.

Use `--expect-counter` with the counted backend to require the exact
`<p>request=N</p>` marker too. This assumes a fresh backend peer and no other
requests in its counter. Omit it for the strict gateway's existing static page.
The URI must be 1..127 UTF-8 bytes without control characters.

The client sends the Result Ack with the original initiator TID, handles
intermediate Invoke Acks and TID verification, sets RID on Invoke retries,
and acknowledges duplicate Results without delivering/counting them twice.
A changed Result for a completed TID fails. Both no-SAR trailer bits are set
in Invokes. WTP concatenation, segmentation, TPIs, arbitrary content types,
and general WSP session management are outside this small subset. See
[WTP, 11 June 1999, §§8–9](https://www.wapforum.org/what/technical/SPEC-WTP-19990611.pdf).

## Resume, hold, and clocks

```sh
target/debug/wtls-udp-client resume \
  --gateway 127.0.0.1:9203 \
  --ca-cert /tmp/wtls-client-identity/ca.wtls \
  --expected-subject gateway.lab.invalid \
  --hold-ms 2000 --deadline-ms 30000
```

`resume` requires a full handshake and successful fetch, sends Connection
close through the library, binds a **new ephemeral UDP socket**, and offers
the same in-memory cached session. It requires a library-reported abbreviated
handshake, the same session ID and no certificate flight, then fetches again.
A full-handshake fallback fails this evidence mode. Rebinding keeps late
close replies on the retired connection's socket. This makes no same-tuple
recovery claim. Keep the server/cache process alive. Connection close retains
the session; no secrets are saved to disk.

`--hold-ms N` keeps the final connection open after fetching, processes repeated
Results, then closes it. The whole-run `--deadline-ms` includes CA loading,
handshakes, retries, hold and close. Durations are bounded to one day;
timeout/deadline must be positive. `--retries` accepts 0..100 and applies
separately to library handshake flights and each WTP transaction.
`--clock UNIX_SECONDS` fixes certificate validation and hello time (u32);
omission uses current Unix time at each handshake. Retry/deadline timers use
one monotonic clock across the run.

The library's `SessionId` remains `[u8; 8]`. A short ServerHello ID is logged
with its observed length, then rejected with the existing typed
`UnsupportedProfile` error. The client does not pad or rewrite it.

## Plain UDP backend

A gateway that forwards decrypted WTP/WSP datagrams can target this loopback
listener. The backend itself performs no WTLS handshake or encryption.

```sh
target/debug/wtls-udp-backend --listen 127.0.0.1:9201 --deadline-ms 60000
```

Defaults: `127.0.0.1:9201`, 30-second deadline. Non-loopback binds fail.
Port 0 selects an ephemeral port, printed at readiness. Each peer gets a static
WML page with an increasing `<p>request=N</p>` marker. A new GET increments
the counter once; Invoke repeats preserve its body/counter. Changed Invokes
for an existing TID are ignored. URLs are syntactically validated; all return
the static page without HTTP fetching.

The backend keeps at most 128 source peers and 64 recent transactions per peer,
preserving outstanding Results. Completed entries can be evicted; evicted
TIDs cannot execute again. TIDs must increase without wrapping for the life
of a backend peer. A pending Result is retransmitted with RID at one-second
intervals, at most three times, until a matching Ack arrives; otherwise a
timeout line is emitted. The whole process exits at its deadline. Use a
fresh backend for an independent counter run.

## Evidence and exit codes

Stdout uses stable, single-line key/value records. Fingerprints are SHA-256
of the complete public native certificate bytes, distinct from RSA authority
identifiers. No private keys or session secrets are printed. Bodies are
represented by their length and SHA-256 digest.

```text
client=start local=... gateway=... ca-sha256=... clock=...
client=offer connection=1 session-id= session-id-len=0 key-exchange=8 cipher=6 mac=3 compression=0 sequence-mode=2 key-refresh=3
client=server-hello connection=1 session-id=... session-id-len=8 evidence=unverified
client=established connection=1 handshake=Full key-exchange=8 cipher=6 mac=3 ... server-finished=verified-by-library client-finished=sent remote-client-finished-verification=unobservable
client=certificate connection=1 leaf-sha256=... verification=library
record connection=1 direction=sent sequence=8 type=application-data cipher=current evidence=envelope
wtp=result connection=1 request=... tid=... status=0x20 body-bytes=... body-sha256=... validation=passed ack=sent ... records-sent=... records-received=...
client=resumed connection=2 leaf-sha256=... source=verified-session-cache
client=success connections=... requests=... records-sent=... records-received=...
backend=listening udp=127.0.0.1:... deadline-ms=...
wtp=result remote=... tid=... request=... result=... repeat=false bytes=...
wtp=ack remote=... tid=... acknowledgment=... validation=matched
backend=deadline results=... acknowledgments=...
```

Record lines describe visible envelopes, including retransmissions; they are
not independent authentication claims. `client=established` follows the
library's verification of the **server's** Finished. The client cannot observe
the remote library's verification of its own Finished; require separate
gateway evidence. Loopback tests check both endpoints' library establishment
and the strict runner's `finished=verified` line.

Client `ack=sent` confirms a successful local protected send. WTP has no Ack
of that final Ack. Require the backend's `wtp=ack ... validation=matched` (or
the strict runner's `wsp=page-ack ... protection=verified`) to claim remote
transaction acknowledgment. Likewise, `client=closed ... source=library`
reports local close semantics rather than remote delivery.

Per-request record counts include Invoke, retry/verification traffic, and
Result Ack. Record lines provide the sequence values. Totals include handshake
and close records. Forty fetches cross protected sequences 7/8/9 and 31/32/33
in both directions without another handshake.
The optional trace is exclusively created, never overwritten, in the
[timeline format](../REFERENCE.md#handshake-timeline): elapsed microseconds,
direction, UDP payload bytes. It records client observation, including clear
public certificates and opaque protected records. A resume trace spans both
connections chronologically.

Both tools return 0 on success/help, 2 for invalid arguments, and 1 for runtime
IO, protocol, expectation, retry or deadline failure. Client runtime errors
go to stderr as `client=error reason=... typed=...`, retaining library errors.
`--help` lists the complete CLI.

## Host verification

```sh
cargo test --locked --offline --test lab_client
cargo test --locked --offline --workspace
cargo clippy --locked --offline --all-targets -- -D warnings
cargo fmt --all --check
python3 -B -m unittest discover -s scripts/ruflo -p '*_test.py'
```

Executable tests discover ephemeral ports from readiness output, use private
temporary identities and fixed client certificate clocks, and kill/reap all
children. Lifecycle tests keep servers alive until explicit evidence arrives;
duration tests run separately. Backend retry unit tests advance injected clocks.
No VM, external gateway, live peer, or new dependency is required.

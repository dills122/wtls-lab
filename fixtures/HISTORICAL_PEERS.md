# Historical WTLS peer candidates

WTLS-203 screens a second historical client alongside the existing WinWAP
fixtures. The BlackBerry 7290 simulator reached the authenticated lab endpoint
in disposable XP. The screening below records the original candidate ranking.

## Candidate ranking

1. **Openwave Simulator 7.0.** First choice. Openwave's 2003 Mobile Browser 7.0
   datasheet explicitly lists WTLS Class II for its WAP 1.x stack. The simulator
   installer is staged on the read-only XP CD. The Windows build and its
   selected connection mode still need wire confirmation.
   [Openwave Mobile Browser 7.0 datasheet](https://www1.lasalle.edu/~beatty/430/wireless/toolkit/client_tech_and_sdk/pdf/DS_MobileBrowser7.0_0103.pdf)
2. **Openwave SDK 6.2.2.** The installer is also staged on the read-only XP
   CD. Its browser build and secure gateway behavior need confirmation.
   The Class II documentation above names 7.0. Openwave 4.1.1 stopped at a
   separate export attestation. Record any installer gate against the specific
   build and leave agreements to the maintainer.
3. **BlackBerry OS 4 simulators.** RIM's 2004 enterprise guide documents
   `WapEnableWTLS`, a Class II handheld stack, and a simulator WAP source-port
   option. The developer brochure documents JDE and device simulator
   distribution. An archive lists generic OS 4 and model-specific simulators.
   The exact build, installer contents and availability, browser provisioning,
   and simulator WTLS traffic remain unverified.
   [RIM enterprise programming guide](https://media.journoportfolio.com/users/51888/uploads/84f291ae-c7fa-4cc3-b63b-491729e2fb2b.pdf) ·
   [BlackBerry developer tools brochure](https://www.blackberry.com/emailers/developers/javaone/DevZoneWelcomePDF_Final.pdf) ·
   [Simulator archive listing](https://archive.lunar-project.org/BlackBerry%20OS/Simulators/)

Kannel records connectionless networking for Ericsson R380s Emulator 3.0 and
external gateway configuration on unsecured UDP 9201 for Motorola ADK 1.1.
Both still need evidence of a secure offer. The Nokia 7110 simulator guide
excludes WTLS, and the 7210 SDK has an installer/serial gate. Handset support
alone leaves simulator capability open.
[Kannel compatibility notes](https://www.kannel.org/compatibility.shtml)

## Maintainer XP gate

For each attempt, record the installer source and build, any installer or
provisioning blocker, the selected browser mode and gateway, and the capture
and endpoint log references. Preserve the original UDP payloads, direction,
and timestamps.

| Observation | Evidence to record |
| --- | --- |
| WAP gateway traffic | Identify unsecured WSP on UDP 9201 or WAP 2 HTTPS by the decoded traffic. For a WTLS candidate, capture a clear WTLS ClientHello sent to the lab gateway over UDP 9202 or 9203. Record the endpoints and decode the record and handshake. The port alone leaves the protocol unconfirmed. |
| Authenticated offer | Preserve the ordered ClientHello key exchange entries and cipher/MAC pairs with their raw identifiers, plus compression, sequence mode, key refresh, and raw session ID bytes (including an empty ID). Decode against WAP-199 Appendix A and record any mismatch with the lab profile. RSA (8) is the authenticated key exchange in the lab profile, which uses 3DES-CBC-EDE (6) and SHA (3). Resolve any ServerHello selection against the actual offer list. |
| Authentication completed | If the offer agrees with the profile, correlate the negotiated tuple and server certificate with evidence that the client verified the certificate against its configured trust and server identity. Record successful protected Finished verification in both directions and a protected WSP request and reply. A capture can show the flight order, while peer or endpoint evidence establishes verification of protected records. |
| Cached offer or stale-ID fallback | Compare the reconnect ClientHello's raw ID to the ServerHello ID issued in an earlier completed exchange. An initial nonempty ID with no recorded issuance is an uncorrelated offer. If the server declines the offered ID and sends a different ID with a full handshake, record full-handshake fallback. Call the offer stale when cache expiry, invalidation, or absence is evidenced. |
| Abbreviated resumption | Correlate the reconnect offer with the earlier issued ID and verify that the new ServerHello echoes the same bytes. Observe the server ChangeCipherSpec and protected Finished before the client's ChangeCipherSpec and protected Finished, with the full certificate and key-exchange flight absent. Correlate both verified Finished messages and subsequent protected traffic. |

## BlackBerry 7290 simulator result

The RIM BlackBerry JDE 4.0 installer (`JDE_4.0.exe`, SHA-256
`10f73ec16376e617cdf74bbe79c6332e38c64e8338751acf704412a96e19afb0`)
installed in a disposable Windows XP disk overlay. Its stock `7290.bat`
launched a simulated 7290. This `fledge` binary rejected the developer guide's
`/rport=8205` option. The stock launch sent traffic from UDP 8205.
[RIM JDE archive](https://archive.org/details/blackberry-jde) ·
[RIM 4.0 developer guide](https://media.journoportfolio.com/users/51888/uploads/84f291ae-c7fa-4cc3-b63b-491729e2fb2b.pdf)

In the built-in Browser, use **Go To** with
`http://lab.invalid/probe;WAPGatewayIP=10.0.2.2;WAPGatewayAPN=rim.net.gprs;WAPGatewayPort=9203`.
The guide documents WTLS enabled by default on port 9203 for the explicit
gateway path. The tests used another request path on each attempt. The
isolated QEMU guest sent from `10.0.2.15:8205` to `10.0.2.2:9203`. A UDP
observer passed each received datagram directly to the unchanged authenticated
`WirePeer::server` using a generated lab certificate. The peer recorded the
profile error and stayed idle.

- All three requests started with fresh randoms and empty IDs. Each sent
  one 925-byte ClientHello and five byte-identical retries, then a clear fatal
  `handshake_failure` alert. The endpoint logged the profile rejection on both
  live runs. The listener had timed out before the middle request, whose
  observations came from the guest capture.
- The client preferred unrestricted authenticated RSA (8). It also offered
  RSA_768 (10) and RSA_512 (9), followed by anonymous options. The first of
  48 cipher/MAC pairs was the lab's 3DES-CBC-EDE (6) and full SHA (3). The hello
  contained 10 key exchange offers, 28 trusted-key hashes, null compression,
  explicit sequence mode (2), and offered key refresh 5.
- The current fixed profile rejects the shape of the offer at its singleton
  RSA and empty trusted-key check. The preferred RSA entry also carries a
  binary identifier, and the client offered multiple cipher/MAC pairs. The
  server produced no ServerHello and issued no session ID. Certificate
  acceptance, protected traffic, and a cached-ID offer were tested in WTLS-204 below.

WAP-199 §10.5.1.3 allows the server to select the offered RSA entry by its
one-based index, select the offered cipher/MAC pair, and choose a key refresh
value at or below the client's value. The captured hello supports testing
selection of the existing authenticated suite. The certificate acceptance
policy needs its own live check against the advertised trust identifiers.
[WAP-199 §§10.5.1.2–10.5.2 and Appendix A](https://www.wapforum.org/tech/documents/WAP-199-WTLS-20000218-a.pdf)

The first datagram is in [blackberry-7290-client-hello.hex](blackberry-7290-client-hello.hex).
The filtered capture `blackberry-7290-9203.pcap` started at
2026-11-20 17:11:47 UTC and has SHA-256 `a9f3fc7d3e2d187b22470862aae34941c3b9be8d198aecb831768034e34b8a84`. The derived timeline
`blackberry-7290-9203.trace` has SHA-256 `213f02c0dce19b1ad95667606d0ae327de13ccea7dc3836d80f549a4e314abbf`.

The staged Openwave 7.0.107 installer reached a separate export-eligibility
screen in XP. That run ended before acceptance. The Openwave 6.2.2 installer
remains staged for a later test.


## BlackBerry authenticated exchange and cached ID

WTLS-204 used the same stock JDE 4.0 BlackBerry 7290 Browser in isolated XP
and sent the same local probe to UDP 9203. The Rust endpoint selected the
first offered key exchange, unrestricted RSA (8), and 3DES-CBC-EDE (6) with
full HMAC-SHA-1 (3), null compression, explicit sequencing, and key refresh
3 from the client's offer of 5. The server included the generated native WTLS
leaf for `10.0.2.2` in both full handshakes.

The simulator's **Prompt For Server Trust** setting was set to **Yes**. Its
certificate viewer reported an untrusted chain. The displayed SHA-1
thumbprint `1ca5c481213a543b633bdc295f9cdb2cef0d667f` matched the temporary
lab leaf and the certificate bytes sent in both server flights. The operator
chose to continue each time after that comparison. This test used explicit
leaf acceptance. Automatic CA-chain validation remains untested.
[RIM 7290 user guide, WAP Browser security options](https://www.att.com/support_static_files/manuals/BlackBerry_7290.pdf)

| Event | Observed ID or result |
| --- | --- |
| First ClientHello | Empty session ID |
| First ServerHello | `ac51a992d73be1a9` |
| First established connection | The server verified the protected client Finished. The BlackBerry acknowledged the protected WSP reply and rendered the local WML page. |
| Connection close | The lab sent a protected `connection_close_notify` and the Browser was refreshed. |
| Reconnect ClientHello | `ac51a992d73be1a9`, exactly the first ServerHello's ID |
| Reconnect ServerHello | Fresh ID `7877de87c4ade752` and a full certificate flight |
| Reconnect result | The server verified the protected client Finished again. The BlackBerry acknowledged the protected WSP reply. |

WTLS-204 treated the cached offer as a cache miss. The handset reoffered
the ID and fell back to another full handshake. WTLS-205 and WTLS-206
below verify the abbreviated exchange. The test harness used a local, minimal
WTP/WSP responder for the synthetic Connect and GET requests.
[WAP-199 §§10.2.1, 10.5.1.2–10.5.1.3 and 10.5.9](https://www.wapforum.org/tech/documents/WAP-199-WTLS-20000218-a.pdf)

The [trace](blackberry-7290-authenticated.trace) contains 22 UDP payloads
from the same address pair across the two connections. Event 12 carries the
protected close and event 13 the cached-ID offer. Capture began at
2026-11-20 17:32:35 UTC. The UDP-filtered PCAP SHA-256 is
`a51a62bfd4142de9605750a6c6adc020d194d65dfa482986ca25aee0249ceefa` and the timeline SHA-256 is
`8bd740dcc1ddfb4864388a9db12d50139effce659bdc6fb590d2eeed782260ed`. The inspector displays the clear negotiation and protected
record envelopes. The endpoint log records Finished verification and the
WSP transactions.

```sh
cargo run --locked --bin wtls-inspect -- --timeline fixtures/blackberry-7290-authenticated.trace
```


## BlackBerry abbreviated handshake

WTLS-205 added the authenticated wire cache. WTLS-206 retained the one-based
RSA index on a resumed ServerHello when the client supplied that option.
The BlackBerry 7290 initially stopped before sending Finished on a test that
used the optional zero index. It completed an abbreviated exchange with its
offered index (1). An offer with an empty key list still uses the allowed
zero index. [WAP-199 §§10.3 and 10.5.1.3](https://www.wapforum.org/tech/documents/WAP-199-WTLS-20000218-a.pdf)

The isolated XP guest used the stock RIM JDE 4.0 browser and the UDP 9203
probe from WTLS-204. The gateway cache was set to 32 entries with a 15-minute
lifetime. The handset first offered the previous listener's ID `90e1041ad9894d49`.
The listener took the full-handshake path. The displayed
thumbprint matched the newly generated lab WTLS leaf
(`638d001c11a91e6243d49b812401ebe674519ba3`), which the operator explicitly accepted.

| Trace event | Observation |
| --- | --- |
| 1–2 | The initial full server flight issued `a3ae109830b84aa6`. The server then verified the client Finished and exchanged protected WSP traffic. |
| 12 | The lab sent a protected connection close, leaving the session eligible for reuse. |
| 13–14 | On Browser refresh, both hellos carried `a3ae109830b84aa6` with fresh randoms. The server's datagram contained ServerHello, ChangeCipherSpec, and protected Finished. |
| 15 | The client sent ChangeCipherSpec, protected Finished, and a protected WSP Connect. The server reported `Established(Resumed)` after verification. |
| After event 15 | The server returned the local WML page in a protected WSP reply. The handset acknowledged the reply, and the page rendered without a second certificate prompt. |

The resumed flight contained no certificate, ServerHelloDone, or RSA key
exchange. The [trace](blackberry-7290-resumed.trace) contains all 20 UDP payloads from
the two connections. The filtered PCAP SHA-256 is `6f8a16723e0fafbbc70953a797fbe8053714c6b401cfecdf93fa761cecd0031c`.
The trace SHA-256 is `3b09d237e1158fd490d9427868fb564bc2b38dad2ac11e883d43b8f5b4818e19`. The endpoint log confirms the
encrypted Finished verification and the WSP acknowledgement that are opaque
in the capture.

```sh
cargo run --locked --bin wtls-inspect -- --timeline fixtures/blackberry-7290-resumed.trace
```


## BlackBerry connection and session close

The WTLS-207 run used the stock JDE 4.0 BlackBerry 7290 Browser in isolated
XP against the authenticated Rust endpoint on UDP 9203. The operator matched
the lab leaf's displayed SHA-1 thumbprint (`37dc033cc40977d03b8abd1b31cf665c23e09810`) before accepting
it on each full handshake.

1. The full handshake issued `7ae7417145b8ac4b` and completed a protected WSP
   request and reply.
2. The lab sent a protected Connection close. On refresh the client offered
   `7ae7417145b8ac4b`, the server echoed the ID and committed first, and the protected
   WSP exchange completed again.
3. The lab sent a protected Session close on that resumed connection. The client reoffered `7ae7417145b8ac4b`. The gateway selected a new ID, `beba37cb32ed50c1`.
   The certificate flight, both Finished messages, and the WSP reply followed
   the full-handshake path.

The [trace](blackberry-7290-close-reconnect.trace) contains 37 UDP payloads. Its SHA-256 is
`35ddadd70deb89422ffc445416c6b71a605b85c2ef1e38f52165c74c728ac5e0`. The filtered PCAP SHA-256 is
`4b1a4b97f6848f009632889890ee763b73f58c84cfc09756085ff8496d3734e7`. The endpoint log verifies the full, resumed, and full
transitions and the protected WSP acknowledgements. Native wire tests
exercise generic critical, fatal, warning, and unauthenticated alert
handling. [WAP-199 §§10.2–10.2.2](https://www.wapforum.org/tech/documents/WAP-199-WTLS-20000218-a.pdf)

## BlackBerry reconnect through the UDP adapter

The WTLS-208 rerun used the stock BlackBerry 7290 simulator from JDE 4.0 in
the isolated Windows XP overlay. The endpoint was the checked-in
`wtls-udp-lab` binary on UDP 9203, built offline from `b020b14`.
With the handset's **Prompt For Server Trust** enabled, the operator matched
the displayed native WTLS leaf SHA-1 thumbprint (`1c29c317f42f4ef2255e667e867d9f36d328c305`) before accepting
it on both full handshakes. A first candidate timed out during manual
certificate inspection. The verified lab binary budgets 300 seconds for a
pending server handshake. [BlackBerry 7290 user guide](https://www.att.com/support_static_files/manuals/BlackBerry_7290.pdf)

| Stage | Observed WTLS result | Protected WSP result |
| --- | --- | --- |
| Initial request | Full handshake issued `9db23b7437c71aed` | Page reply acknowledged |
| Refresh after `connection-close` | BlackBerry offered `9db23b7437c71aed`, server echoed it, and the abbreviated handshake completed | Page reply acknowledged |
| Refresh after `session-close` | BlackBerry offered `9db23b7437c71aed` again. The server issued `1ec65ed3a1559f86` and completed a full certificate handshake | Page reply acknowledged |

The [trace](blackberry-7290-udp-adapter.trace) contains 42 UDP payloads. Its SHA-256 is
`62dd2cae9aae23f8cc8b7d772caa3f2167ddb4cfb534ce56d4d8de80ef7caac7`. The filtered PCAP SHA-256 is
`4b0992f01d7645924c7542b6acddea5067d14475fb0e8f7c745a727c8496c36d`. The endpoint logged verified Finished messages and a matching
protected WTP acknowledgment for the page's transaction ID at each stage.
[WAP-199 §§10.2–10.4](https://www.wapforum.org/tech/documents/WAP-199-WTLS-20000218-a.pdf)

## BlackBerry native CA enrollment

WTLS-211 used the stock RIM JDE 4.0 BlackBerry 7290 simulator in an isolated
Windows XP overlay. The device reported software `4.0.0.132` and platform
`2.1.0.76`. Ruflo reviewed documented enrollment routes and recommended
trying the Browser's native certificate content type first. The disposable
endpoint used the WTLS-210 library from `2d5c291` with
`ServerIdentity::provisioned`. Its lab wrapper generated a self-signed native
WTLS root and a separately keyed leaf signed by that root. The leaf's issuer
matched the root's subject, whose common name was `ca.lab.invalid` and whose
WTLS name included `T=ca`.
[RIM 7290 user guide](https://www.att.com/support_static_files/manuals/BlackBerry_7290.pdf) ·
[WSP content type registry](https://www.openmobilealliance.org/omna/wsp/wsp_content_type_codes.html)

1. The pre-enrollment ClientHello offered 28 authority entries and a prior
   session ID absent from the fresh gateway cache. The lab authority was
   absent. The strict gateway returned only a clear fatal
   `handshake_failure`.
2. In a separate local WAP session on UDP 9201, the Browser fetched the
   public root as `application/vnd.wap.wtls-ca-certificate` (WSP `0x18`).
   The captured response body matched the exact native CA bytes. The
   operator created a disposable key store, chose to trust the named lab CA,
   and granted the stock Browser key-store access. Device Options later listed
   the root as **Explicitly Trusted**. Its displayed certificate thumbprint
   matched the locally generated CA.
3. The next request on UDP 9203 offered an empty session ID and 29 authority
   entries, including exactly one RSA/default-parameter/type-254 entry for the
   lab CA. The strict gateway sent its native leaf. ClientKeyExchange followed
   the gateway's certificate flight within 0.470 seconds. The Browser
   completed the full handshake with **Prompt For Server Trust** still set to
   **Yes**, with no gateway leaf prompt or exception. The endpoint verified
   the client's Finished and the matching protected WSP page acknowledgment.
   The Browser rendered the protected page.

The lab CA's RSA modulus SHA-1 was `445bd7006cd0d7c3c8ad017d31e450dc16932a83`. The native
root certificate's SHA-256 was `677efc3872d00afa2ec92e9072e6ef7c53f3bb700a0839bbaf02afc66c99af9f`.
The [13-datagram secure trace](blackberry-7290-provisioned-ca.trace) has SHA-256
`2c09ffa78f743f612d65b3c2b4b9b798750977d9e5fc7f7590b52ab7fb8becdf`. The combined, port-filtered
UDP 9201/9203 capture has SHA-256 `23d89a8da8efe99c052286a02edaa4b482eb20fc847acf86464faf9962627adc`.
Evidence covers enrollment and the first full handshake in the same simulator
run. WTLS-212 records the separate [restart check](#blackberry-ca-persistence-across-restart).

## BlackBerry CA persistence across restart

WTLS-212 used the stock BlackBerry 7290 simulator (software `4.0.0.132`) and
the provisioned-trust library from `08ae315` in the isolated XP overlay.
Ruflo reviewed the test design. We enrolled a newly generated lab CA once
via the Browser. The same CA certificate was used for both gateway runs,
with an independently generated gateway key and leaf on each run. The
strict UDP 9203 gateway started with a fresh session cache on each launch.

The operator exited the simulator normally. XP showed `fledge.exe` at PID
672 before exit, absent before relaunch, and running at PID 224 after
relaunch with `7290.bat` on the same XP overlay. In the relaunched simulator,
**Prompt For Server Trust** was still **Yes**. Visiting the protected page
required no CA reimport or certificate approval.

| Visit | ClientHello session ID | New session ID | Protected WSP page acknowledgment |
| --- | --- | --- | --- |
| `/before-restart` | `a3ae109830b84aa6` | `8813f2aca1f265df` | `2898` |
| `/after-restart` | `8813f2aca1f265df` | `930c09359275414f` | `3af7` |

Both ClientHellos advertised 29 authorities, including exactly one
RSA/default-parameter/type-254 entry for the enrolled CA (modulus SHA-1
`8fd010db5e36541cbbd9276233d98927d86963fd`). The one UDP 9201 enrollment
response carried the native root (SHA-256
`1a71cd7c7ffca1f92622bf7204f846a269d5d9884f5cf8ff634428c053c6efc1`).
Both full handshakes carried their respective leaf in the certificate
flight. After restart, ClientKeyExchange followed the new certificate flight
within 0.702 seconds. The gateway verified the client Finished and the
matching protected page acknowledgment on each connection.

The [21-datagram secure trace](blackberry-7290-ca-restart.trace) has SHA-256
`82d7827d0d5604b1ecfb9dced706d17f83e746347f1e1abba4d2b5c2f9588f62`.
The port-filtered UDP 9201/9203 capture has SHA-256
`6167ca09a805a65bcb40f241d69960145771ff1c2da074477f03511668bfd957`.
The result applies to a graceful simulator application restart on the same
XP overlay.

## BlackBerry provisioned-trust reconnect lifecycle

WTLS-213 used the stock BlackBerry 7290 simulator (software `4.0.0.132`) on
an isolated XP overlay. Ruflo reviewed the acceptance criteria. The
endpoint reused the WTLS-212 lab wrapper, built from `08ae315`. Its protocol
and UDP adapter source matched the WTLS-213 baseline `d02324e`. One strict
`ServerIdentity::provisioned` gateway process, certificate, and in-memory
session cache served all three connections on UDP 9203.

The operator enrolled a fresh disposable native CA once through the stock
Browser on UDP 9201. The captured WSP response carried the exact root bytes,
and its details showed **Explicitly Trusted**. **Prompt For Server Trust**
was **Yes**. The Browser rendered the protected page on each connection
without a gateway certificate prompt or approval.

| Visit | Offered session ID | Selected session ID | Handshake | Verified page acknowledgment |
| --- | --- | --- | --- | --- |
| First visit | `a3ae109830b84aa6` | `ff638f53df37b626` | Full | `0fb2` |
| Refresh after protected Connection close | `ff638f53df37b626` | `ff638f53df37b626` | Resumed | `0161` |
| Refresh after protected Session close | `ff638f53df37b626` | `25ec9d1c3e978698` | Full | `2f75` |

All three ClientHellos advertised the exact enrolled authority once in a
29-entry list. The full handshakes carried the same leaf in the certificate
flight and included client key exchange. The middle handshake sent
ServerHello, ChangeCipherSpec, and protected Finished in one server flight
with no certificate. Both peers used fresh hello randoms for all three
handshakes. The gateway verified the client Finished and the matching
protected WSP page acknowledgment every time.

The trace shows one protected client application record after each close
and before the next ClientHello. The gateway logged a state diagnostic for
each record and completed both subsequent handshakes. The encrypted
application contents are opaque in the trace.

The CA's RSA modulus SHA-1 was `190b8e137c654965d1cce4870ab0b276ff74fe8a`.
The root certificate SHA-256 was
`dc7ca8c326b25f6755aededd2a4d70fd4d04cf88fea0d822cae6dfa3693a227f` and
the leaf SHA-256 was `387f79bf310fb27a9d4600eb7f4a31db1c5f348ba0558096892003809224ef1b`.
The [32-datagram secure trace](blackberry-7290-provisioned-lifecycle.trace)
has SHA-256 `8ec6ac287601a2b14072590422e71185d3f46899ef73dfd9a489f2f3f0522442`.
The UDP 9201/9203 capture has SHA-256
`7e0692c1c7a4a2987adde5a0be22026f7f213b13c3b262b184eb4e4001214ac4`.


## Rust client against lab-patched KWTLS 3DES

On 2026-11-29, the Rust client from
`cdfece90394a41857dbf735c71159cdf4e76fcf8` ran over host loopback UDP against
an independent gateway implementation, historical KWTLS 1.0.3 with a
**private lab patch**. The gateway forwarded decrypted WTP/WSP traffic to
the Rust plain UDP backend. This is a qualified patched-peer result, not
stock historical KWTLS 3DES support or a both-role interoperability claim.
Client prerequisites are the SessionId follow-up (`PR_NUMBER_SESSIONID`)
and client tools (`PR_NUMBER_CLIENT`); see `docs/lab/UDP_CLIENT.md` after
the client PR merges.

### Peer and build qualification

The gateway used the portability adaptation and pinned static OpenSSL
1.0.2u. The private 3DES patch adds a full-handshake RSA (8) / 3DES-CBC-EDE
(6) / full SHA (3) selector, a three-key CBC helper and record dispatch.
It leaves the inherited refresh, cache and Finished-comparison behavior
unchanged and excludes the abbreviated path from the new selector. The
patch, source excerpts and binaries are not included here. The optional
eight-character session-ID variant was not used.

| Executable used | SHA-256 |
| --- | --- |
| Primary KWTLS 3DES lab build | `3468fcdc185756e8dc5537c1f404e5e34fec15b224e28df19d3d999ff6899e56` |
| Portability-only KWTLS DES baseline | `297584a344ab9d29063b65c4fbe170feebaf1beac47926343ed3516ce026691c` |
| Rust UDP client | `17cb8fe1545c85b38da6deafda00dc77f26f1dba5ca461711b9cb9812ad035e3` |
| Rust plain UDP backend | `1b72adb5230ba71ac852c374f4a11468b1e662da86f4a21ccf90587376709298` |
| Rust strict UDP gateway / identity generator | `e2a934fae295bd545dc0962f6c7883eb557c96171dfcb85d2099f207161cc30e` |
| Inspector | `cfd619b78426eead1038df15a31d9175ee0c6fbd15f02c89154162a75575d6e5` |

The supported WAP-199 selection was RSA (8), 3DES-CBC-EDE (6), full SHA
(3), null compression (0), explicit UDP sequence mode (2), and key refresh
3 (eight records). A fresh native 2048-bit RSA CA signed a fresh native
1024-bit RSA leaf for `gateway.lab.invalid`. The client was provisioned
with that CA and exact expected subject. The public CA certificate SHA-256
was `d8b39774238a1cfccd92aea36a44c2ace5505f41e0dc90337ca4745a001b71e2`;
the native leaf SHA-256 was
`1483e5f0f543c3aa6460e770a662e0f17a1cfbf2be351829b1d4af026b4bab7e`.
The primary gateway issued hex ID `31`, length 1 (ASCII `1`), after each
fresh process start. The client preserved those exact bytes without padding.

### Captured exchanges and endpoint outcome

The fixtures retain only timestamped UDP payloads and direction: public
handshake fields and opaque protected records. They contain no host paths,
private keys or raw gateway logs. The endpoint facts below were correlated
with retained private client, gateway and backend receipts; the inspector
does not decrypt records or independently verify Finished, MACs or WSP bodies.
`E` numbers are datagram events. `R` numbers count every WTLS record in
capture order, including multiple records in one datagram.

The preliminary client-lane control against the strict Rust gateway passed
`fetch 1` and `fetch 40`, with the gateway verifying Finished and the
protected page acknowledgments. That repository-peer control is separate
from the independent KWTLS results below. Each KWTLS invocation used a fresh
gateway and backend; only the two connections within the resumption
attempt shared a running gateway/cache.

| Scenario and representative fixture | Outcome | Packets and records |
| --- | --- | --- |
| S1: [full handshake](rust-client-kwtls-3des-full.trace), `fetch 1` | Passed three clean attempts. The Rust library verified the provisioned leaf and server Finished. The backend received TID `0001`, returned counter 1, and matched its protected Ack; the client validated the protected response. | 8 datagrams, 13 records. E2/R2 selects the exact suite; E2/R3 carries the leaf. E3/R7 is client protected Finished; E4/R9 is server protected Finished. E5/R10, E6/R11 and E7/R12 carry the protected request, response and Ack. |
| S2: [refresh](rust-client-kwtls-3des-refresh.trace), `fetch 40` | Passed three clean attempts, each on one connection with exactly one ClientHello and one ServerHello. All 120 responses and backend Acks validated across the three runs, without retries. Per run, backend counters increased exactly 1–40 and TIDs matched `0001`–`0028`; the client required the exact body counter. | 125 datagrams, 130 records in the representative trace. Application records R10–R129 have client seq 1–80 and server seq 1–40. There is no second handshake or sequence restart. Refresh boundary records are mapped below. |
| C2: [baseline DES refusal](rust-client-kwtls-3des-negative-des.trace) | Passed as a negative control: client exit 1, no establishment or application flow. The baseline logged the selector failure and fatal alert. It did not select DES algorithm 5. | E1/R1 offers only 8/6/3. E2/R2 is a clear fatal level 3 `handshake-failure(40)` alert, seq 0. No ServerHello or certificate flight. |
| S3: [resumption failure](rust-client-kwtls-3des-resume-fail.trace) | Separate failed result, client exit 1. The first full fetch and backend Ack passed; reconnect from a new UDP socket offered the cached ID `31`/1. KWTLS detected an abbreviated session but rejected the suite before ServerHello. No ID echo, abbreviated handshake, full fallback or second-connection application traffic followed. | 10 datagrams, 15 records. E1–E8/R1–R13 cover full fetch and protected Connection close (client seq 3). E9/R14 offers the ID at clear seq 0; E10/R15 is the first divergence, a clear fatal `handshake-failure(40)`, server seq 0. |

The refresh locations are identical in all three successful 40-request runs:

| Direction | Explicit sequences | Record ordinals | Datagram events |
| --- | --- | --- | --- |
| Client to gateway | 7 / 8 / 9 | R19 / R21 / R22 | E14 / E16 / E17 |
| Gateway to client | 7 / 8 / 9 | R29 / R32 / R35 | E24 / E27 / E30 |
| Client to gateway | 31 / 32 / 33 | R55 / R57 / R58 | E50 / E52 / E53 |
| Gateway to client | 31 / 32 / 33 | R101 / R104 / R107 | E96 / E99 / E102 |

KWTLS discards the result of its client Finished comparison
(`wtls_server.c:1579` and `wtls_server.c:1699`). Its session-established log
alone is not verification evidence. **Remote client Finished verification
is unobservable**; successful protected request/response flow and the
backend's matching TID/Ack provide the server-side endpoint proof used for
this run. The client explicitly reports
`server-finished=verified-by-library`, `client-finished=sent` and
`remote-client-finished-verification=unobservable`. This does not establish
that KWTLS enforces the client Finished comparison.

The resumption failure is attributed to the lab patch's deliberate
full-handshake-only selector, with high confidence: the gateway receipt
records the cache hit and abbreviated-session detection, then the suite
failure. The source path is `wtls_server.c:701–720`, `:753–762` and
`:797–804`. The failure precedes certificate verification, key exchange,
Finished and protected-record processing on the second connection. It does
not indicate a short-ID, certificate-format or Rust-side failure. No
selector tuning or alternate ID build was attempted.

### Fixture hashes and limits

| Fixture | SHA-256 |
| --- | --- |
| [rust-client-kwtls-3des-full.trace](rust-client-kwtls-3des-full.trace) | `48511a7a5dd2a13650e3fdfd36c736c336f1b2f50b13924abda66ab5f8378f73` |
| [rust-client-kwtls-3des-refresh.trace](rust-client-kwtls-3des-refresh.trace) | `1879080ae9d568ee4b3f3179a4f73aeecf205fbc210828425b56da8a9cfc8da5` |
| [rust-client-kwtls-3des-negative-des.trace](rust-client-kwtls-3des-negative-des.trace) | `4e2499fbc5a96322ea758c21f7d01fa80064a6da444939f14b3ae84206a7f223` |
| [rust-client-kwtls-3des-resume-fail.trace](rust-client-kwtls-3des-resume-fail.trace) | `955cf70319c5cbd52352fcf5f9f8c65d71cda11798292f6119aeb48a59f309a9` |

Inspect a fixture using the inspector from the tested client-tools tree:

```sh
wtls-inspect --timeline fixtures/rust-client-kwtls-3des-full.trace
wtls-inspect --timeline fixtures/rust-client-kwtls-3des-refresh.trace
wtls-inspect --timeline fixtures/rust-client-kwtls-3des-negative-des.trace
wtls-inspect --timeline fixtures/rust-client-kwtls-3des-resume-fail.trace
```

The result supports this qualification:

> Rust client interoperated with a lab-patched historical KWTLS 1.0.3 gateway on RSA (8), 3DES-CBC-EDE (6), full SHA (3), native RSA leaf, null compression, explicit UDP sequences.

It covers one independent protocol implementation with private lab changes.
Both endpoints use OpenSSL primitives: the Rust client linked OpenSSL 4
libraries, while KWTLS linked static OpenSSL 1.0.2u. The protocol peers are
independent; the primitive lineage is shared. This is not independent
primitive validation, a stock gateway result, proof that KWTLS enforces
client Finished, or a both-role qualification. Resumption remains failed
for this build; resumed record and refresh behavior were not reached.
Stock independent gateway coverage and broader both-role claims remain
open in [DQ-03](../docs/WTLS_DISCOVERY_QUEUE.md#start-here). No loss,
concurrency, arbitrary-profile or public-deployment claim is made.

# NowWAP Secure acquisition and profile evidence

The official NowWAP 2016.01.19 free trial installed and started the
standard gateway in an isolated Windows XP clone. The running trial
listened on ordinary WAP UDP ports 9200 and 9201. Both secure WAP ports
stayed closed. The packages contain a dedicated WTLS component and
Class 2 documentation. Access to an enabled Secure evaluation and
negotiation of the exact suite are open.
[NowWAP product page](https://nowsms.com/productinfo/now-wap-gateway) ·
[wtls-lab profile](../README.md#L74)

## Free trial run

On November 21, 2026, the main vendor installer completed in the
isolated UTM clone `NowWAP Trial Lab`. The application reported one day
remaining in the trial on this guest and a license for 25 active users.
The Service tab reported Active after enabling the documented service
option. The trial ran with the installer defaults.
[Service tab documentation](https://nowsms.com/download/NowWAP.pdf#page=6)

`netstat -ano -p udp` showed ports 9200 and 9201 on both the guest's
virtual NIC and its loopback address. `tasklist /fi "pid eq 396"`
identified the owner of all four sockets as `wap3gxs.exe`. The complete
UDP listener list had no entries for 9202 or 9203. These observations
establish the standard gateway's behavior under the free trial.
A Class 2 handshake and exact suite verification require an enabled
WTLS service.
[Secure WAP port assignments](https://www.iana.org/assignments/service-names-port-numbers?page=116) ·
[Vendor note on separate WTLS licensing](https://support.nowsms.com/discus/messages/131/16207.html)

## Vendor distributions

The NowSMS trial page links an executable in the main NowWAP 2016.01.19
section and a ZIP in the previous releases section. Both official
payloads downloaded successfully over HTTPS. A ZIP directory read of
each self-extracting installer found the standard server component and
`WAP3GXS-WTLS.EXE`, `CERTREQ.EXE`, and `CERTREQ.TXT`. The older ZIP
contains an installer named `wapwtls.exe` with a WTLS member dated
2013-08-28. The main installer has a WTLS member dated 2016-01-20.
[Vendor trial and previous release listing](https://nowsms.com/download-free-trial)

| Artifact | SHA-256 |
| --- | --- |
| [Main installer](https://nowsms.com/download/wapgw-install.exe) | `577c663a00c0b629c6f2f7c292fd8d7fe4600bcb73be325ed409582707eada08` |
| [Older ZIP](https://nowsms.com/download/wapgw2013.zip) | `fdc81fa91dda85b29268b5f7dae52ee240092bca4e5b1d8b798366deaba12131` |
| `wapwtls.exe` in the older ZIP | `1a2048e9a08cf88083964ffc571052a12a6071f0f0c4a2342c1abc6b6cc9050f` |
| `WAP3GXS-WTLS.EXE` in the main installer | `5ff7855a95924fd63f4ff6926a203babfcb5b43d8e2383bc75d8f2b5de0035f9` |
| `WAP3GXS-WTLS.EXE` in the older installer | `c09c45c99ed949dee1966e8277603a740d901be48f3972fd5de199cdb28ccae4` |

The SHA-256 values identify the inspected bytes. A read-only Ruflo
review independently matched the installer and component hashes,
certificate instructions, and diagnostic labels before the VM trial.
The packages stayed outside Git.

## Class 2 and the target suite

- **Class 2.** The bundled `CERTREQ.TXT` and the vendor's support thread
  document requesting a native WTLS server certificate and loading the
  signed leaf. The bundled test certificate switch configures certificate
  selection. The trial's WTLS entitlement is a separate check.
  [Vendor Class 2 setup](https://support.nowsms.com/discus/messages/131/17078.html)
- **Algorithm support lead.** Readable diagnostic labels in the newer
  `WAP3GXS-WTLS.EXE` include `WTLS Key Exchange: RSA` alongside separate
  anonymous and limited RSA names, `3DES_CBC_EDE` alongside other WTLS
  bulk algorithm labels, and `SHA` alongside truncated MAC labels. This
  evidence identifies the diagnostic vocabulary. The selectable
  combination and explicit sequencing still need a licensed handshake
  or confirmation for a named build.
- **Historical forum evidence.** A customer tested 3DES and RC5 on a
  different gateway. The NowSMS moderator's response discussed client
  preference order and gave no supported-algorithm table or capture.
  [Full cipher discussion](https://support.nowsms.com/discus/messages/131/17078.html)

## Access and verification

NowSMS support described WTLS as separately licensed in 2006 and
said that the public trial at that time lacked WTLS. The current public
trial listing gives no WTLS enablement terms. The NowWAP purchase page
directs customers to sales/support at `nowsms@nowsms.com`.
[Trial limitation](https://support.nowsms.com/discus/messages/131/14115.html) ·
[Separate licensing](https://support.nowsms.com/discus/messages/131/16207.html) ·
[NowWAP purchase](https://nowsms.com/buy) ·
[Sales and support](https://nowsms.com/techsupport/contact)

Ask whether NowWAP Secure is available for a short evaluation, which
installer and entitlement to use, and whether that build supports WTLS
Class 2 with unrestricted RSA (8), 3DES-CBC-EDE (6), full HMAC-SHA-1 (3),
null compression, and explicit UDP sequencing. Request the procedure
for provisioning a native WTLS RSA leaf signed by a lab CA.

With authorized access, run a normal local handshake with the strict
profile. Resolve the ServerHello key index against the ClientHello
offer, inspect the selected cipher, MAC and sequence mode, and verify
the native RSA leaf. Both Finished messages and a protected application
exchange would verify interoperability for that build and configuration.
Record resumption as a separate result.

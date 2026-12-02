# Independent authenticated WTLS gateway screening

The BlackBerry simulator verifies the Rust gateway with a historical
client. The reverse direction needs an independently implemented gateway
to verify the Rust client. The first target is the existing WAP-199
connectionless profile with server-authenticated RSA, 3DES-CBC-EDE and
full HMAC-SHA-1 (wire values 8, 6 and 3). The client provisions an RSA
authority and validates a native WTLS leaf and the gateway's exact
subject identity. An overlapping cipher suite and ability to provision
trust are both needed for the current-profile test.
[Current profile](../README.md#L74) ·
[Support promise](WAP_199_SUPPORT_PROMISE_REVIEW.md)

| Candidate | Evidence and disposition |
| --- | --- |
| **NowWAP Secure on Windows** | First lead. The vendor describes a separate WTLS edition and documents a Class 2 gateway certificate signed by a WTLS CA. The public trial listing shows version 2016.01.19. Historical vendor support said the public trial excluded WTLS. Secure edition availability, the exact cipher tuple and use of a test CA in an available build still need confirmation. [Product](https://nowsms.com/productinfo/now-wap-gateway) · [Class 2 setup](https://support.nowsms.com/discus/messages/131/17078.html) · [Trial listing](https://nowsms.com/download-free-trial) · [Historical trial limitation](https://support.nowsms.com/discus/messages/131/14115.html) |
| **Cisco IOS 12.2(4)XR on 3640/3660** | Documented Class 2 with certificate configuration, unrestricted RSA and SHA-160. The encryption commands list RC5 CBC only. A possible historical reference if an RC5 profile is independently justified later. Authorized image availability remains unverified. [Cisco feature and command guide](https://www.cisco.com/c/en/us/td/docs/ios/12_2/12_2x/12_2xr/feature/guide/fx_wapsc.pdf) |
| **Nokia Activ Server with Activ Security** | A period lab completed Class 2 with a test certificate. Its published measurements used RSA with RC5 and SHA variants. 3DES and suitable install media for the separate security add-on remain unverified. [Period experiment, §5](https://people.scs.carleton.ca/~canccom/Publications/swpp.pdf#page=6) |
| **Kannel 1.4.5** | Available as an anonymous WTLS comparison. The documented WTLS implementation supports only anonymous RSA key exchange and lists 3DES and suspend/resume as missing. [Kannel user guide](https://www.kannel.org/download/1.4.5/userguide-1.4.5/userguide.html) |

The initial filename search in the two checkouts found no NowWAP or
Nokia Activ installer by product name. VM contents and unrelated media
names were outside that check. This is a documentation screen and
availability remains unverified. No gateway was installed or run.

## First interoperability checkpoint

Confirm access to an authorized secure build, exact suite selection and
a native WTLS certificate chain the Rust client can provision. Use an
isolated VM and local origin for any run. Capture an accepted ServerHello
and leaf, then verify both Finished messages and protected application
traffic. Check session-ID return and a second handshake separately,
since full-handshake success already gives independent evidence for
the Rust client. Record the actual build, negotiated wire values and
trust configuration in the peer evidence.

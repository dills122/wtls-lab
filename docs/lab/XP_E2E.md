# Windows XP end-to-end test runbook

[XP setup](XP_SETUP.md) · [Tooling](TOOLS.md) · [Testing](TESTING.md)

Run this against the Rust gateways in this checkout. Keep the XP disk, licensed
installers, guest trust store, and per-run captures outside Git. Use a prepared
client disk for unattended runs. A fresh Windows boot can pause for guest setup,
installer terms, or certificate approval. Each is an operator checkpoint.

## Pick the client and VM mode

| Client | Gateway | Completion evidence |
| --- | --- | --- |
| WinWAP for Windows 4.2 | `wtls-winwap-lab --legacy-winwap --probe-session-cache`, UDP 9202 | Both ClientHellos offer an empty session ID. Both exchanges establish RSA-anonymous / DES-CBC / full SHA and return a matching protected WSP reply. The client renders both decks, with a protected Connection close between them. |
| BlackBerry 7290 from JDE 4.0 | `wtls-udp-lab`, UDP 9203 | **Full → Resumed → Full**, local Finished verification, and a matching protected WTP page acknowledgment per association. Connection close comes after the first acknowledgment and Session close after the second. |

| VM mode | Guest destination | Gateway location | Controls |
| --- | --- | --- | --- |
| Standalone headless QEMU | `10.0.2.2:9202` or `:9203` | Linux container in the isolated QEMU network namespace | Private Unix QMP socket, screenshot captures, explicit operator input |
| Visible UTM | `192.168.128.1:9202` or `:9203` | macOS loopback through the host-only UDP relay | UTM window and a terminal for the gateway |

UTM's `--hide` hides its window. Use standalone QEMU for the headless lane.
The historical KWTLS comparison has its own build and trust setup. This
runbook exercises the current Rust gateways. [KWTLS baseline](../KWTLS_LAB_BASELINE.md)

## Headless QEMU

### Prepare inputs once

Use the local Docker Desktop image `wtls-xp-capture:local` with
`qemu-system-x86_64`, `qemu-img`, `genisoimage` and Python 3. The verified
local image runs ARM64 Linux and QEMU 6.2. Set `XP_QEMU_IMAGE` to use an
equivalent local image. If rebuilding, an Ubuntu 22.04 image with packages
`qemu-system-x86`, `qemu-utils`, `genisoimage`, and `python3` provides the
same baseline toolchain. The runner uses `--pull=never` and `--network none`.
Build or acquire the image separately from the XP test.

Set `BASE` to a standalone QCOW2 image with the intended client configured.
For guest setup only, the original base and staged installer are usable
inputs. Any existing backing chain must be flattened first. Use the installer
one time under operator control. For a repeatable lab, preserve the resulting
cleanly stopped disk as a separately named local input. The runner always
creates a fresh overlay, so a request runs against a clean test session.
Configure the headless guest's RTL8139 adapter for DHCP. If using a copy of
the UTM clone, replace its static host-only address in the prepared copy.
The QEMU guest typically receives `10.0.2.15` and sees the Rust gateway at
`10.0.2.2`. Confirm the guest address with `ipconfig`.

```sh
# From the wtls-lab checkout.
export WAP_LABS="$HOME/repos/wap-labs"
export BASE="$WAP_LABS/files/Windows XP.utm/Data/disk-0.qcow2"
export SESSION="$(mktemp -d "${TMPDIR:-/tmp}/wtls-xp.XXXXXX")"
mkdir -m 700 "$SESSION/installers" "$SESSION/cargo" "$SESSION/linux-target"
# Omit this copy when the client is already installed.
cp "$WAP_LABS/files/winwap-win32.exe" "$SESSION/installers/WINWAP.EXE"
```

Build Linux binaries with the cached `rust:1.91-trixie` image and cached
Cargo dependencies. This copy keeps Cargo's writable cache separate from
the user's cache. Use the same image for compilation and execution.
Resolve missing dependencies in a separate build session before starting
the offline lab. Do not mount the host macOS binary into Linux.

```sh
cp -R "${CARGO_HOME:-$HOME/.cargo}/registry" "$SESSION/cargo/registry"
docker run --rm --pull=never --network none \
  --mount "type=bind,source=$PWD,target=/work,readonly" \
  --mount "type=bind,source=$SESSION/linux-target,target=/target" \
  --mount "type=bind,source=$SESSION/cargo,target=/cargo" \
  -e CARGO_HOME=/cargo -e CARGO_TARGET_DIR=/target -w /work \
  "${XP_RUST_IMAGE:-rust:1.91-trixie}" \
  cargo build --locked --offline --bin wtls-winwap-lab --bin wtls-udp-lab
```

### Boot, drive, and collect

```sh
export RUN="$SESSION/headless-winwap"
sh scripts/lab/xp-e2e.sh qemu-start "$RUN" "$BASE" "$SESSION/installers"
sh scripts/lab/xp-e2e.sh qemu-monitor "$RUN" status
sh scripts/lab/xp-e2e.sh qemu-monitor "$RUN" screen
sips -s format png "$RUN/screen.ppm" --out "$RUN/desktop.png"
```

QMP `running` is VM process readiness. Wait for a screenshot of the guest
desktop before issuing input. If XP shows a `spice-webdavd.exe` crash,
dismiss it locally with **Don't Send**, then wait for the taskbar. If the
shell has yet to appear, QMP `key ctrl-shift-esc` opens Task Manager.
**New Task** can launch the client. The staged CD appeared as **E:**
here. Check the drive on screen. QMP `click X Y WIDTH HEIGHT` takes
pixel coordinates from the latest screendump. Other commands include
`key meta_l-r`, `type 'E:\WINWAP.EXE'`, and `key ret`.
Check each screen before clicking. Stop the automation and record the
visible prompt if an installer or trust decision needs the operator.

From a dedicated terminal, start the endpoint **after** the client has
opened. WinWAP times out after 120 seconds of silence. Use the same
`RUN` and `SESSION` values in both terminals.

```sh
set -o pipefail
sh scripts/lab/xp-e2e.sh qemu-gateway "$RUN" winwap \
  "$SESSION/linux-target/debug/wtls-winwap-lab" 2>&1 | tee "$RUN/endpoint.log"
```

Wait for `listening`, then perform the [client steps](#guest-steps).
The gateway joins the QEMU container's `none` network namespace. QEMU
captures guest Ethernet in `guest.pcap`, with a 10 ms packet buffer kept
from the earlier WinWAP run. For BlackBerry, choose `blackberry` and
`wtls-udp-lab`, and use a disk with the simulator installed. Keep gateway
stdin open for the two close commands.

## Visible UTM

Use an existing lab-only XP clone with the client installed and one host-only
RTL8139 adapter. Before starting, verify its IP is `192.168.128.2/24`, with no
default route or DNS, or adjust the relay's allowed guest IP to the actual
isolated address. Inspect the VM in UTM first. The example uses the
**KWTLS BlackBerry Lab** clone because it has JDE installed. The sample
Rust endpoint issues a fresh lab leaf. The older KWTLS enrollment alone
will not authorize this new leaf.

```sh
export VM='KWTLS BlackBerry Lab'
export RUN="$(mktemp -d "${TMPDIR:-/tmp}/wtls-utm.XXXXXX")"
sh scripts/lab/xp-e2e.sh utm-start "$VM"
"${XP_UTMCTL:-/Applications/UTM.app/Contents/MacOS/utmctl}" status "$VM"
cargo build --locked --offline --bin wtls-udp-lab --bin wtls-winwap-lab
```

Confirm the Windows desktop in the UTM window. If keys fail to reach XP,
focus the guest canvas and send **Ctrl+Alt+Delete**, which captured input
and opened XP Task Manager in the tested clone. The toolbar's capture
button can open a modal. The title bar shows the release shortcut
(Ctrl+Option on the tested Mac). In Task Manager, **Alt+N** opens **New
Task**. You can launch `cmd` or `notepad` there. Verify the active guest
window before typing. This clone has no running QEMU guest agent.

In two separate terminals with the same `RUN`, start the relay and gateway.

```sh
python3 -u scripts/lab/xp-udp-relay.py 9203 "$RUN/wire.trace"
```

```sh
set -o pipefail
target/debug/wtls-udp-lab 2>&1 | tee "$RUN/endpoint.log"
```

Wait for relay `ready` and gateway `listening`. The relay binds only
`192.168.128.1` and forwards the selected UDP port to `127.0.0.1`.
It logs its mapping and packet directions. A guest source-port change gets
a new upstream socket. For WinWAP, use `9202` and
`target/debug/wtls-winwap-lab --legacy-winwap --probe-session-cache`.

## Guest steps

- **WinWAP.** In WinWAP 4.2 choose **Secure Connection less** and set the
  selected mode's gateway IP and UDP 9202. Navigate to
  `http://10.0.2.2/wtls-probe` in QEMU or
  `http://192.168.128.1/wtls-probe` in UTM. After the first deck renders and
  the endpoint logs `wtls=connection-close-sent`, refresh in the same
  WinWAP process. Save evidence of both renders. The second empty session ID
  is the expected result for this historical client.
- **BlackBerry.** Run
  `C:\Program Files\Research In Motion\BlackBerry JDE 4.0\simulator\7290.bat`
  from the simulator directory. Wait for the handset's app grid. **Up**
  and **Down** move the trackwheel and **Left** clicks it. Select **Browser**,
  then open the trackwheel menu and select **Go To**. Use the saved lab URL
  in the address history if it matches the mode's gateway. For a new address,
  remove the prefilled `http://`, copy the complete URL from XP Notepad, and
  use the simulator's **Edit → Paste** (Alt+P). Check the prefix and gateway
  settings before submitting. Leave certificate decisions to
  the operator. When the sample shows a fresh leaf, compare the printed
  fingerprint and treat the run as operator-approved leaf trust. A strict
  no-prompt run requires a matching provisioned gateway identity and the
  enrolled CA. For visible UTM, use the existing
  [provisioned-trust runner and enrollment commands](../REFERENCE.md#strict-provisioned-trust-runner-and-public-ca-enrollment).
  The simulator clock can differ from the XP tray clock.
  Record both when investigating a certificate validity error. Keep one
  gateway process running for all three requests so its in-memory session
  cache survives Connection close. Start each separate trial with a fresh
  gateway and require the first exchange to be full, even if the prepared
  guest offers an old ID. After each `wsp=page-ack`, type the next close
  command into the gateway terminal, wait for its logged scope, then
  refresh the Browser.
  Send `connection-close` after the first page and `session-close` after
  the second. Observe the third protected acknowledgment before stopping.

```text
http://lab.invalid/resume;WAPGatewayIP=10.0.2.2;WAPGatewayAPN=rim.net.gprs;WAPGatewayPort=9203
http://lab.invalid/resume;WAPGatewayIP=192.168.128.1;WAPGatewayAPN=rim.net.gprs;WAPGatewayPort=9203
```

## Record results and shut down

Run the report on the current run's endpoint log. Use
`--render-confirmed` for WinWAP only after observing both pages.
Exit 0 means the required log evidence passed. Exit 2 means incomplete,
evidence missing, or WinWAP still needs a render check. Booting XP and
starting a gateway establish readiness, and a captured ClientHello only
establishes contact. Keep the revision, VM mode, client version, trust
mode, report, PCAP/trace, and screen evidence together.

```sh
python3 -B scripts/lab/xp-report.py blackberry "$RUN/endpoint.log"
python3 -B scripts/lab/xp-report.py winwap "$RUN/endpoint.log" --render-confirmed
# UTM wire traces use wtls-inspect directly.
target/debug/wtls-inspect --timeline "$RUN/wire.trace"
# On a host with tcpdump, summarize the corresponding QEMU capture.
tcpdump -n -r "$RUN/guest.pcap" 'udp port 9202 or udp port 9203'
```

Close guest applications. For UTM, stop the gateway and relay in their
terminals. For QEMU, the stop command also stops the gateway owned by the
run, sends ACPI powerdown, and waits up to 30 seconds. If the guest is
waiting in a dialog, use its normal shutdown UI and check the status
again. Keep the stopped container and its run directory until the receipt
and evidence are collected. Use a new run directory for the next trial.

```sh
sh scripts/lab/xp-e2e.sh qemu-stop "$RUN"
sh scripts/lab/xp-e2e.sh utm-stop "$VM"
"${XP_UTMCTL:-/Applications/UTM.app/Contents/MacOS/utmctl}" status "$VM"
lsof -nP -iUDP:9201 -iUDP:9202 -iUDP:9203
```

Use just the commands for the chosen mode and client. The two gateways
and two VM modes can be paired using the appropriate prepared guest image
and route. The saved interoperability evidence identifies exactly which
pairings completed each live run. [Historical peer receipts](../../fixtures/HISTORICAL_PEERS.md)

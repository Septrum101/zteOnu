# zteOnu

A tool to open the factory / telnet mode on ZTE ONU devices via the `webFac`
interface. Type `./zteonu -h` for help.

## Build

```bash
go build -o zteonu .
```

## Usage

```bash
# Open temp telnet; the client MAC is auto-detected from the route to the ONU
./zteonu -i 192.168.1.1

# Pin the MAC to a specific network interface instead
./zteonu -i 192.168.1.1 --iface en0

# Use a custom client MAC for the SendInfo payload (overrides everything)
./zteonu -i 192.168.1.1 -m 00:07:29:55:35:57

# Enable permanent telnet (user: root, pass: Zte521) by restarting telnetd in place, without rebooting
./zteonu -i 192.168.1.1 --telnet

# Same, but apply the settings by rebooting the device instead
./zteonu -i 192.168.1.1 --telnet-restart
```

When neither `--iface` nor `--mac` is given, the client MAC is auto-detected: the tool dials a UDP socket to the ONU
(route lookup only, no packet is sent), reads the chosen source address and fills in the MAC of the interface that owns
it. Every run opens the temporary factory telnet through the `webFac` flow and then **verifies it with an actual telnet
login using the temp credentials**. The flow completing over HTTP is not proof the device accepts them - a mismatched
client MAC still yields credentials, but the telnet they authorize does not work. `--telnet` only decides whether, after
the verification succeeds, the permanent telnet settings are written and applied by **restarting the
`telnetd` service in place, without rebooting**; without it the tool just prints the verified temp credentials and
exits. The in-place restart goes through the device's program manager (`sendcmd -pc kill <pid>`, which the `pc`
supervisor answers by respawning telnetd) and is verified with a fresh `root`/`Zte521` login. `--telnet-restart`
writes the same permanent settings but applies them by rebooting the device; the two flags are mutually exclusive.

## Flags

| Flag               | Short | Default        | Description                                                                                                                                                                 |
|--------------------|-------|----------------|-----------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| `--user`           | `-u`  | `telecomadmin` | factory mode auth username                                                                                                                                                  |
| `--pass`           | `-p`  | `nE7jA%5m`     | factory mode auth password                                                                                                                                                  |
| `--ip`             | `-i`  | `192.168.1.1`  | ONU ip address                                                                                                                                                              |
| `--port`           |       | `8080`         | ONU http port                                                                                                                                                               |
| `--telnet`         |       | `false`        | permanent telnet (user: `root`, pass: `Zte521`) applied by restarting the `telnetd` service in place, without rebooting; only applied after a temp telnet login is verified |
| `--telnet-restart` |       | `false`        | permanent telnet (user: `root`, pass: `Zte521`) applied by rebooting the device; mutually exclusive with `--telnet`                                                         |
| `--tp`             |       | `23`           | ONU telnet port                                                                                                                                                             |
| `--iface`          |       | `""`           | network interface whose MAC to use (default: auto-detected from the route to the ONU)                                                                                       |
| `--mac`            | `-m`  | `""`           | custom client MAC for the `SendInfo` payload (e.g. `00:07:29:55:35:57`); overrides `--iface` and auto-detection                                                             |
| `--proof`          |       | `rerand22`     | V3 `SendInfo` MAC-proof layout: `rerand22` (2024/2025 firmware) or `rerand34` (2026 firmware)                                                                                |

## Supported Protocol Versions

The tool supports four webFac protocol branches:

| Version | Firmware   | Response Format      | Key Pool          | Client MAC Required |
|---------|------------|----------------------|-------------------|---------------------|
| V1      | Legacy     | (empty)              | `AesKeyPool`      | No                  |
| V2      | 2022       | `newrand=N`          | `AesKeyPoolNew`   | Yes (`SendInfo`)    |
| V3      | 2024-2026  | `re_rand=N&M&<mac>`  | `AesKeyPool2025`  | Yes (`SendInfo`)    |
| M       | MIPS       | `mipsrand=N`         | `AesKeyPoolM`     | Yes (`SendInfo`)    |

**Version negotiation:** The tool sends `SendSq.gch?rand=N` and determines the protocol version from the response format:
- Empty response → V1
- Response contains `newrand=` → V2
- Response contains `re_rand=` → V3
- Response contains `mipsrand=` → M

**V3 (2024-2026):** Returns the server MAC in the `re_rand` response. The key index is derived as:
```
idx = ((0x1000193 * clientRand) & 0x3F ^ serverRand) % 60
```
The `SendInfo` payload is a sequence of little-endian `uint32` words in one of two layouts:

- `rerand22` (default, 2024/2025 firmware): a 4-word header, the device MAC, the client MAC and the client MAC
  again, every byte encoded as a word that the device decodes back to it (22 words).
- `rerand34` (2026 firmware): a 4-word header `[0,1,0,9893]`, the raw device MAC, the client MAC twice and a fixed
  12-byte trailer (34 words).

The device checks the payload with a modular exponentiation as in V1/V2, but by a different scheme: each of the four
header words `w` is taken to `w^5767 mod 30049`, the four results are combined with the key index into the exponent
and the modulus used for every later word, and the low byte of the result is kept; the first six decoded bytes must be
the device MAC and a later six-byte group the client MAC. Both headers above make the key index drop out and select
exponent 1 and modulus 5767.

`rerand22` is confirmed on hardware (ZXHN F7615UV3b-E-C, China Unicom, 2025-01 firmware): the handshake, a temporary
telnet login and the permanent root telnet were all verified. It has also been independently confirmed on a
ZXHN G7606V6 (China Unicom, V3.0.5P1T2, hardware V3.0, XGPON), where `SendInfo` returned HTTP 200 (reported in #22).
`rerand34` is the 2026-firmware layout; on the F7615UV3b-E-C it also produced temp credentials and a verified telnet
login, so if one layout is rejected it is worth trying the other. Earlier builds sent a 23-word payload that only the
replicated offline check accepted; real firmware closed the connection at `SendInfo`, so it has been replaced by
these two layouts.

**M (MIPS):** Recognized by the `mipsrand=N` response and using `AesKeyPoolM` (the `kgB` pool from
[qqiu13/Zte_Onu_go](https://github.com/qqiu13/Zte_Onu_go)) with the same key-index formula as V3. The `SendInfo`
payload is 24 little-endian `uint32` words (`info=24`): the client MAC, two fixed 6-byte segments
`00FF72463421` and `00FF72463411` in that order, and six random bytes, each encoded as `byte^23 mod 2537`
(fixed exponent `0x17` and modulus `0x9E9`). `CheckLoginAuth` and `FactoryMode` for this branch carry a client
millisecond timestamp (`time...`) before `version76` / `mode`. The `MIPS` label is inferred from the `mipsrand=` token
name. **M is not confirmed on hardware**; it was ported from the reference implementation and verified only against the
replicated offline check.

## Firmware caveats (V3)

The items below are outside the `SendInfo` change in this PR, but they explain most of the failures seen when the
flow does not reach a shell:

- **`version61` is rejected on some firmware.** The flow sends `CheckLoginAuth.gch?version50&...` first and only
  falls back to `version61` when version 50 is rejected. On a ZXHN G7606V6 (V3.0.5P1T2), `version50` returned 401
  for rejected credentials while `version61` returned HTTP 503 with an empty body before any credential check. As
  reported in #22, releases up to v0.1.3 send only `version61`, so they cannot get past `CheckLoginAuth` on such
  devices.
- **`CheckLoginAuth` is a credential gate, not a protocol puzzle.** No payload or key change bypasses it. Which
  accounts are accepted differs by firmware: on the G7606V6 even the sticker `user` account (verified working in the
  web UI) was rejected, which suggests that device only accepts an admin-level `DevAuthInfo` entry; on the
  F7615UV3b-E-C the sticker `user` account is accepted and `DevAuthInfo` has two enabled entries (Level 1 and
  Level 2).
- **Web login lockout.** After three failed web login attempts the device may lock web logins for roughly 60
  seconds.
- **Proof MAC vs. client MAC.** A proof MAC equal to the ONU's own MAC is accepted at the `SendInfo` step (HTTP 200
  reported on the G7606V6; steps 0-4 passed on the F7615UV3b-E-C). On the F7615UV3b-E-C, however, the temp telnet
  login with those credentials was rejected (`Access denied`), while the source MAC of the HTTP requests verified.
  So a MAC that works for `SendInfo` is not necessarily enough end-to-end; when in doubt pass `--mac` with the MAC
  the ONU sees as the request source.
- **Intermediate responses are not end-to-end success.** HTTP 200 from `SendInfo` or `CheckLoginAuth` only means that
  step succeeded; the device may still reject the temporary telnet login. A run is successful only when it prints
  `telnet verified, temp factory telnet is open` (plus the permanent-telnet confirmation for `--telnet` /
  `--telnet-restart`). A `telnet verification failed` error therefore means the webFac flow succeeded but the
  granted credentials were not accepted.
- **`--telnet` / `--telnet-restart` (`sendcmd set TelnetCfg`) can be silently ignored on customized firmware.**
  Verified on ZXHN G7615-C (China Unicom, V2.0.5P1T10 / Main V2.0.5P1N52, `vid=117`): `cspd` `dbDebugCmd` drops
  `set TelnetCfg` in a hardcoded check, while `sendcmd` swallows the status and exits 0 with no error text.
  `modifyDB()` now reads `TelnetCfg` back after `DB save` and returns an error if `Lan_Enable` is still not `1`,
  instead of printing `Permanent Telnet succeed` and rebooting into a closed port. For such devices, a verified
  offline config-container re-pack method is provided under [`contrib/unicom-telnet-persist/`](contrib/unicom-telnet-persist/).

Tested on:

| Model | Firmware | `rerand22` | `rerand34` | Notes |
|-------|----------|------------|------------|-------|
| ZXHN F7615UV3b-E-C | China Unicom, 2025-01 (Linux 5.4.196) | OK (temp + permanent telnet) | OK (temp telnet) | sticker `user` accepted by `CheckLoginAuth` |
| ZXHN G7606V6 | V3.0.5P1T2 (hardware V3.0, XGPON) | OK (`SendInfo` HTTP 200) | not tested | `version61` -> 503; valid web accounts rejected |
| ZXHN G7615-C (`vid=117`) | China Unicom V2.0.5P1T10 (Main `V2.0.5P1N52`, 2026-10 build) | not tested | OK (temp telnet) | `sendcmd set TelnetCfg` silently dropped by `cspd`; persistent telnet achieved and reboot-verified via config container (`contrib/unicom-telnet-persist/`); `InitSecLvl=3` required for unrestricted shell |

## Notes on the client MAC

The `SendInfo` payload encodes the MAC address of a local network interface (see `app/factory`). The device only
authorizes MAC addresses it accepts, so (for V3 also see [Firmware caveats](#firmware-caveats-v3)):

- Without `--iface` or `--mac` the interface that routes to the ONU is auto-detected and its MAC is used.
- The MAC must be one the device accepts. Historically the device accepted `00:07:29:55:35:57`; supply it via `--mac`
  or spoof the interface MAC (or use a device that accepts the current MAC) so the payload matches what the device
  expects.

The payload transformation is derived from reverse-engineering the device's verification VM: the 46-byte payload is 12
little-endian `uint16` values (`info=12`), each packed as 2 data bytes + 2 zero bytes (the last value has no trailing
zeros). For each value `w` the device computes `w^1271 mod 2537` and keeps the low byte; the 12 resulting bytes are
grouped by 6 and compared against the client MAC. The first six values are therefore chosen as preimages of the MAC
bytes, i.e. `v` such that `(v^1271 mod 2537) & 0xff`
equals the MAC byte; the remaining six are filler.

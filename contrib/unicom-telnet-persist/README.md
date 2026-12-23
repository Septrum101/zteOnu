# Persistent Telnet for China Unicom custom firmwares (config-container method)

Some China Unicom ZTE firmwares silently reject `sendcmd 1 DB set TelnetCfg ...`, which is what
`zteOnu --telnet` / `--telnet-restart` use. This directory provides a standalone Python fallback that
persists Telnet by patching the encrypted flash configuration container itself, plus verification.

All scripts here are fully sanitized: **no device-specific passwords, INDIVKEYs, MACs, LOIDs or backup
files are included.** Secrets are taken from CLI flags, environment variables, or an interactive hidden prompt.

## Verified hardware / firmware

| Item | Value |
|---|---|
| Model / board | ZTE ZXHN G7615-C (`vid=117`, board `G7615`, ZX279132) |
| ISP / province | China Unicom (Henan, `Province=HEN`) |
| SW version (public) | `V2.0.5P1T10` (Main slot `V2.0.5P1N52`, Spare `V2.0.5P1N51`, Boot `V2.0.5P1N17`, build `2026-10-16`) |
| Result | `root` login on `192.168.1.1:23` with a full unrestricted `/bin/sh`, surviving two independent reboots |

## Why `sendcmd set TelnetCfg` fails here (static analysis + on-device verification)

1. **`cspd` drops the command in a hardcoded check.**
   In `cspd`, `dbDebugCmd` (`0x1a69ec` in this build) checks `strcmp(tok0, "set") == 0 && strcmp(tok1, "TelnetCfg") == 0`
   and jumps straight to its exit path. Nothing is written to the DB. Meanwhile `sendcmd` swallows the 4-byte IPC
   status code and exits with `0` without printing an error, so scripts that only check `#` see a fake success.
2. **`webFac` `mode=2` also does not persist TelnetCfg on this build.**
   `httpd`'s `do_handle_webFacDealTelnetParam` (`0x27024`) calls `CmE8TsConfSet` -> `CmTsConfSet` (`r2=0`).
   In the core setter (`0x138dc`), for `r2 == 0` called from `httpd` with the `+0x3e2` flag != 1, `mode_var` becomes `2`,
   which skips `dbAPISetView(638)` (the TelnetCfg DB view) and only updates runtime/firewall/telnetd memory state.
   (`CmPkgTsConfSet` with `r2=1` would force the DB write, but no caller in this firmware's `httpd`/`cspd` uses it.)
   The web object `OBJ_TelnetCFG_ID` (`SetTelnetConfig` at `0x83654`) also routes to `CmE8TsConfSet`.
3. **Even if `Lan_Enable=1` is persisted, `InitSecLvl=0` gives an `Access Denied` whitelist shell.**
   - `telnetd` reads `InitSecLvl` into `gTelnetdCfg+0x618` and maps it to the `-l...` argument passed to `/bin/sh`:
     `0 -> -luser`, `1 -> -lops`, `2 -> -ldev`, `3 -> -lproduction` (`level_to_lflag` in `td_cpadaptor.c`).
     Temporary `webFac` logins bypass this via `HookCPCheckUser`'s temp branch (`-ldev`), which is why temp shells
     always work while persistent logins fail command execution.
   - BusyBox `ash` (`0x35124` in this build's `busybox`, 424,112 bytes) sets `g_shell_mode`:
     `user` -> 0, `ops` -> 1, `dev` -> 2, `production` -> 3. The command executor (`0x33474`) applies a command
     whitelist (`0x333e0`, printing `Access Denied.`) only when `g_shell_mode == 0`. Values `2` and `3` run any command.
   - Therefore `InitSecLvl` must be `3` (or `2`) for persistent unrestricted root shell.
4. **Timers and reboot semantics matter.**
   - `ExitTime` (`view+0x584`) is in **minutes** (multiplied by 60).
   - `CloseServerTime` (`view+0x624`) is in **hours** (multiplied by 360,000 10ms ticks). On expiry,
     `TdPortUpLongTimeFreeSession` (`0x1440c`) writes `Lan_Enable=0` to the DB and calls `dbAPISave()`, permanently
     disabling Telnet on flash. Setting it to `0` falls back to the default 24h — use a large number like `9999999`.
   - `Lan_EnableAfterOlt` **does not exist** in this `TelnetCfg` XML (it has 20 fields); scripts must only patch fields
     that are actually present.
   - Ordinary `reboot` signals PID 1 (`init`), giving `cspd` a chance to flush its old in-memory config back over your
     edited files. BusyBox `reboot -f` (`0x5b0cc`, flag bit `4`) runs `sync()` and calls `reboot(LINUX_REBOOT_CMD_RESTART)`
     directly, skipping init shutdown handlers. **Never run `DB save` after editing flash files on disk.**
5. **Dangerous `DB` debug subcommands to avoid.**
   - `sendcmd 1 DB rreset` (`cspd` `0x1a6ae8`) is a **remote factory-default reset**, not a config reload.
     `lreset`, `lplreset`, `reset` are likewise reset operations. Do not run them (LOID password is typically unknown).

## What `persist_telnet.py` does

1. Gets a temporary root shell over HTTP `webFac` (`info=34` / `rerand34` by default; `--proof rerand22` supported),
   or uses an already-working Telnet login via `--use-existing-telnet`.
   - HTTP headers use `User-Agent: curl/8.8.0-DEV` and `Referer: http://<host>/login.html`.
     Firmware `httpd` (`0x3456c`, called from `do_start_webFac` on `RequestFactoryMode.gch`) checks `Referer` against
     the local `/login.html` URL and `User-Agent` with `strcasestr(..., "python")` — this is why scripts using Python's
     default `Python-urllib/...` User-Agent fail `webFac` while `curl/...` passes.
   - Never retries `CheckLoginAuth` on non-200 responses (avoids the 60s web login lockout).
2. Pulls `/userconfig/cfg/db_user_cfg.xml`, `db_backup_cfg.xml` and `/tagparam/paramtag` to a local `0600` backup folder.
   Extracts `INDIVKEY` from `paramtag` TLV tag `0x0720` (decimal 1824) at runtime; derives:
   `KEY = SHA256(MD5(INDIVKEY + b"\x00").hexdigest()[:31])`, `IV = SHA256("667b02a85c61c786def4521b060265e8"[:31])[:16]`.
3. Decrypts the Type-4 container and verifies `encrypt_cfg(decrypt_cfg(raw)) == raw` byte-for-byte before touching anything.
4. Patches only existing `TelnetCfg` fields: `Lan_Enable=1`, `Wan_Enable=0`, your chosen username/password,
   `InitSecLvl=3` (default), `Max_Con_Num` (default 99), `ExitTime` (default 999), `CloseServerTime` (default 9999999).
5. Stages hidden temp files in `/userconfig/cfg/`, verifies remote `md5sum`, sets `chmod 666` / `chown 0:0`, checks the
   live target MD5s have not changed concurrently, and `mv`-replaces **both** `db_user_cfg.xml` and `db_backup_cfg.xml`
   with identical content (preventing backup rollback on boot). Runs `sync; sync` (never `DB save`).
6. Sends `sync; reboot -f`, waits for TCP 23, logs in with your configured credentials and verifies `id` returns
   `uid=0(...)` with no `Access Denied`. Any failure returns a non-zero exit code (never a false success).

## Usage

Install dependency (only non-stdlib package): `pip install pycryptodome`

```bash
cd contrib/unicom-telnet-persist

# Run offline unit tests (synthetic data only, no device needed)
python3 test_offline.py

# Mode A: open temp root shell over HTTP webFac and persist Telnet with your chosen credentials
# Behind a router's NAT, pass --cli-mac with the router's MAC as seen in the ONU ARP table
# (often the default gateway MAC you see via `arp -n <gateway_ip>`).
python3 persist_telnet.py \
  --host 192.168.1.1 \
  --web-user CUAdmin \
  --web-pass 'YOUR_WEB_ADMIN_PASSWORD' \
  --cli-mac 00:11:22:33:44:55 \
  --new-telnet-user root \
  --new-telnet-pass 'CHOOSE_A_UNIQUE_PASSWORD' \
  -y

# Omit --cli-mac to auto-detect (default-gateway MAC when crossing subnets, else local NIC MAC).
# Omit secret flags to be prompted interactively (recommended so secrets do not stay in shell history).

# Mode B: if you already opened a temporary/usable root Telnet shell by other means, skip webFac:
python3 persist_telnet.py \
  --use-existing-telnet --cur-telnet-user TEMP_USER --cur-telnet-pass TEMP_PASS \
  --new-telnet-user root --new-telnet-pass 'CHOOSE_A_UNIQUE_PASSWORD' \
  -y
```

After a successful run, port `23` is served on LAN (`192.168.1.1:23`) by the firmware's native `telnetd`:
`lan_access` accepts `dpt:23` before `INPUT`'s trailing `DROP dpt:23`, and `wan_access` drops `WANDEV` `dpt:23`
because `Wan_Enable=0`. On the tested device, port 23 was listening about **76 seconds** after `reboot -f`.

To roll back Telnet settings later, re-run the script with `--cur-*`/`--web-*` and either restore only `TelnetCfg`
fields (recommended: use `cfg_container.decrypt_cfg` / `patch_telnet_xml` on the current flash file, not an old full
backup that would revert newer WAN/PPPoE changes) or disable it by editing `Lan_Enable` to `0` in the same way.

## Files

| File | Purpose |
|---|---|
| `persist_telnet.py` | CLI: webFac temp shell / existing shell -> minimal TelnetCfg patch -> atomic dual-file write -> `reboot -f` -> verified login |
| `cfg_container.py` | Type-4 container codec (`decrypt_cfg` / `encrypt_cfg`), `paramtag` tag `0x0720` `INDIVKEY` parser, `patch_telnet_xml` |
| `td_client.py` | Stdlib Telnet client (IAC stream filter, delayed `Login:` handling, MD5-verified `push_bytes` / `pull_bytes`) |
| `test_offline.py` | Offline `unittest` suite using only synthetic XML and a fictional INDIVKEY |

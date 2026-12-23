#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Safe persistent Telnet configurator for ZTE firmwares where `sendcmd DB set TelnetCfg`
is silently dropped by cspd (observed on China Unicom G7615-C, V2.0.5P1T10 / vid=117).

What it does (and never does):
1. Obtains a temporary root shell via HTTP webFac (`info=34` by default, optional
   `info=22` proof), OR uses an already working Telnet login (`--use-existing-telnet`).
2. Pulls current flash `db_user_cfg.xml` (and `db_backup_cfg.xml`) to a local backup
   directory (mode 0600) and verifies byte-exact `encrypt(decrypt(raw)) == raw`.
3. Patches ONLY existing fields in `TelnetCfg` (never inserts `Lan_EnableAfterOlt`,
   forces `Wan_Enable=0`, sets `InitSecLvl=3` so BusyBox does not run in the
   `Access Denied` whitelist mode, and raises `CloseServerTime` so telnetd's
   auto-close timer never disables and re-saves `Lan_Enable=0`).
4. Backs up -> stages hidden temp files on flash -> verifies remote MD5, chmod/chown
   -> `mv` atomic replace of BOTH db files -> `sync` -> `reboot -f`.
   It NEVER runs `DB save` (which would overwrite disk with stale cspd RAM state),
   NEVER touches factory-reset commands (`rreset`/`lreset`/`reset`), and always
   keeps `Wan_Enable=0`.
5. After reboot, waits for port 23 and performs a REAL login with the configured
   credentials, running `id` and verifying there is no `Access Denied`.

Requirements: Python 3.8+, pycryptodome (`pip install pycryptodome`).
Credentials are NEVER hardcoded: pass via flags, environment variables, or the
interactive hidden prompt.
"""
import argparse
import getpass
import http.client
import json
import os
import re
import socket
import struct
import subprocess
import sys
import time
from pathlib import Path

from Crypto.Cipher import AES

from td_client import TelnetClient
from cfg_container import (
    decrypt_cfg,
    derive_key_iv,
    encrypt_cfg,
    extract_indivkey_from_paramtag,
    patch_telnet_xml,
)

USERCONFIG_DIR = "/userconfig/cfg"
CFG_USER_PATH = f"{USERCONFIG_DIR}/db_user_cfg.xml"
CFG_BACKUP_PATH = f"{USERCONFIG_DIR}/db_backup_cfg.xml"
PARAMTAG_PATH = "/tagparam/paramtag"

# Firmware built-in V3 key pool (identical to upstream AesKeyPool2025 in zteOnu).
KEY_POOL_V3 = bytes.fromhex(
    "9c3375d11c424537184891731745794443d7d573335476d2c5f12c4f7aba61d95c69"
    "df8cd21cde3b352d2fe1de4c77f51a65d1fe18438ea742080478d5e4f334a4d3f23"
    "6476d869d42651342dc429948dc679f9edc46375f849f6f76ce794f49"
)
PROOF_ALPHABET = b"lmaoztebcdfghijknpqrsuvwxy"


def _aes_enc(key, data):
    if len(data) % 16:
        data += b"\x00" * ((-len(data)) % 16)
    return AES.new(key, AES.MODE_ECB).encrypt(data)


def _aes_dec(key, data):
    if not data:
        return b""
    if len(data) % 16:
        data += b"\x00" * ((-len(data)) % 16)
    return AES.new(key, AES.MODE_ECB).decrypt(data)


def build_proof34(server_mac, client_mac):
    """34-word V3 SendInfo proof layout: [0,1,0,9893] + devMAC + cliMAC + cliMAC + trailer."""
    trailer = bytes.fromhex("00FF72463411" * 2)
    words = [0, 1, 0, 9893] + list(server_mac) + list(client_mac) + list(client_mac) + list(trailer)
    assert len(words) == 34
    return b"".join(struct.pack("<I", w) for w in words)


def build_proof22(server_mac, client_mac):
    """22-word V3 SendInfo proof layout using modular preimages from the letter alphabet."""
    def pw(w):
        return pow(w, 0x1687, 0x7561)

    hw = [None, None, None]
    mw = [None] * 256
    for a in PROOF_ALPHABET:
        for b in PROOF_ALPHABET:
            for c in PROOF_ALPHABET:
                for d in PROOF_ALPHABET:
                    w = a | (b << 8) | (c << 16) | (d << 24)
                    v = pw(w)
                    if v == 0 and hw[0] is None:
                        hw[0] = w
                    elif v == 1 and hw[1] is None:
                        hw[1] = w
                    elif v == 5767 and hw[2] is None:
                        hw[2] = w
                    lb = (w % 5767) & 0xFF
                    if mw[lb] is None:
                        mw[lb] = w
                    if hw[0] is not None and hw[1] is not None and hw[2] is not None and all(x is not None for x in mw):
                        words = [hw[0], hw[1], hw[0], hw[2]]
                        for mac in (server_mac, client_mac, client_mac):
                            words.extend(mw[x] for x in mac)
                        return b"".join(struct.pack("<I", w) for w in words)
    raise RuntimeError("failed to build 22-word proof tables from alphabet")


def detect_src_ip(host, port):
    """UDP route lookup only -- no packet is sent."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect((host, port))
        return s.getsockname()[0]
    finally:
        s.close()


def _arp_mac(ip_str):
    try:
        out = subprocess.run(["arp", "-n", ip_str], capture_output=True, text=True, timeout=5).stdout
        m = re.search(r"\b([0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5})\b", out)
        if m and m.group(1).lower() != "00:00:00:00:00:00":
            return m.group(1).lower()
    except Exception:
        pass
    return None


def _default_gateway():
    try:
        if sys.platform == "darwin":
            out = subprocess.run(["route", "-n", "get", "default"], capture_output=True, text=True, timeout=5).stdout
            m = re.search(r"gateway:\s*(\S+)", out)
            return m.group(1) if m else None
        out = subprocess.run(["ip", "route", "show", "default"], capture_output=True, text=True, timeout=5).stdout
        m = re.search(r"\bvia\s+(\S+)", out)
        return m.group(1) if m else None
    except Exception:
        return None


def guess_cli_mac(host, src_ip):
    """Best-effort source MAC as seen by the ONU's ARP table.

    - If host resolves in local ARP (direct L2), use host's ARP entry only for src MAC?
      No: ARP for remote hosts is NOT our source MAC. Use default gateway MAC when
      host is off-subnet (behind NAT), else local interface MAC via `arp` fallback.
    Callers behind NAT can always pin `--cli-mac` explicitly (recommended).
    """
    gw = _default_gateway()
    if gw:
        # If route to host goes through a gateway (host != gateway and different subnet),
        # the upstream ONU sees the gateway's MAC (NAT case). Compare coarse /24 heuristic
        # only as fallback; explicit --cli-mac is always authoritative.
        if host != gw and host.split(".")[:3] != gw.split(".")[:3]:
            gm = _arp_mac(gw)
            if gm:
                return gm, f"default gateway {gw} ARP MAC (behind NAT/router)"
    # Same-subnet direct connection: find local interface MAC with matching source IP.
    try:
        out = subprocess.run(["ifconfig"], capture_output=True, text=True, timeout=5).stdout
        for block in out.split("\n\n"):
            if src_ip in block:
                m = re.search(r"(?:ether|HWaddr)\s+([0-9a-fA-F:]{17})", block)
                if m:
                    return m.group(1).lower(), f"local egress interface for {src_ip}"
    except Exception:
        pass
    gm = _arp_mac(gw) if gw else None
    if gm:
        return gm, f"fallback gateway {gw} ARP MAC"
    raise ValueError("cannot auto-detect client MAC; pass --cli-mac explicitly")


def open_temp_telnet(host, http_port, web_user, web_pass, *, cli_mac, src_ip,
                     proof="rerand34", ua="curl/8.8.0-DEV", referer=None):
    """Run webFac handshake once and return (temp_user, temp_pass). Never retries auth."""
    cm = bytes.fromhex(cli_mac.replace(":", "").strip())
    if len(cm) != 6:
        raise ValueError(f"invalid client MAC: {cli_mac!r}")
    if referer is None:
        referer = f"http://{host}/login.html"

    def req(method, path, body=None, timeout=8):
        conn = http.client.HTTPConnection(host, http_port, timeout=timeout, source_address=(src_ip, 0))
        hdrs = {"User-Agent": ua, "Referer": referer}
        if body is not None:
            hdrs["Content-Type"] = "text/plain"
            hdrs["Content-Length"] = str(len(body))
        try:
            conn.request(method, path, body=body, headers=hdrs)
            r = conn.getresponse()
            return r.status, r.read()
        except (http.client.RemoteDisconnected, ConnectionResetError, socket.timeout) as e:
            return None, str(e).encode()
        finally:
            conn.close()

    req("GET", "/")
    req("POST", "/webFac", b"SendSq.gch")
    time.sleep(0.15)
    # Server resets state by closing this connection -- expected.
    req("POST", "/webFac", b"RequestFactoryMode.gch")
    client_rand = 0
    st, b = req("POST", "/webFac", f"SendSq.gch?rand={client_rand}\r\n".encode())
    if not (st == 200 and b.startswith(b"re_rand=")):
        raise RuntimeError(f"webFac SendSq failed: HTTP {st} body={b[:120]!r} (only V3 re_rand firmware supported by this script)")

    m = re.match(rb"re_rand=(\d+)&(\d+)&", b)
    if not m:
        raise RuntimeError(f"unexpected re_rand format: {b[:60]!r}")
    srv_rand = int(m.group(1))
    dev_mac = b[-6:]
    if srv_rand > 59:
        raise RuntimeError(f"unexpected srv_rand {srv_rand} (>59)")
    # Standard V2/V3 index formula: ((0x1000193*r)&0x3F ^ newR) % 60 (r=0 here).
    idx = ((0x1000193 * client_rand & 0x3F) ^ srv_rand) % 60
    key = bytes(x ^ 0xA5 for x in KEY_POOL_V3[idx:idx + 24])

    payload = build_proof34(dev_mac, cm) if proof == "rerand34" else build_proof22(dev_mac, cm)
    nwords = len(payload) // 4
    st, _ = req("POST", "/webFacEntry", _aes_enc(key, f"SendInfo.gch?info={nwords}|".encode() + payload))
    if st != 200:
        raise RuntimeError(
            f"SendInfo({proof}) returned HTTP {st}: MAC proof rejected. "
            "If you are behind a router's NAT, pass --cli-mac with the router's MAC as seen in the ONU ARP table. "
            "Or try --proof rerand22. (No password attempt was consumed.)"
        )

    st, b = req("POST", "/webFacEntry", _aes_enc(
        key, f"CheckLoginAuth.gch?version50&user={web_user}&pass={web_pass}".encode()))
    if st != 200:
        # STOP immediately: never retry credentials (60s web lockout risk).
        raise RuntimeError(f"CheckLoginAuth rejected with HTTP {st} -- STOPPED without retrying (avoid lockout): {b[:80]!r}")

    st, b = req("POST", "/webFacEntry", _aes_enc(key, b"FactoryMode.gch?mode=2&user=notused"))
    dec = _aes_dec(key, b) if st == 200 else b""
    m2 = re.search(rb"user=([^&\s\x00]+)&pass=([^&\s\x00]+)", dec)
    if not m2:
        raise RuntimeError(f"FactoryMode did not return credentials (HTTP {st}): {dec[:120]!r}")
    return m2.group(1).decode(), m2.group(2).decode()


def _resolve_secret(arg_val, env_key, prompt):
    if arg_val:
        return arg_val
    if os.environ.get(env_key):
        return os.environ[env_key]
    if sys.stdin.isatty():
        return getpass.getpass(prompt)
    raise SystemExit(f"missing secret: pass it via CLI flag or {env_key} environment variable (never hardcode)")


def _wait_port(host, port, timeout_s):
    end = time.time() + timeout_s
    while time.time() < end:
        try:
            s = socket.create_connection((host, port), timeout=3)
            s.close()
            return True
        except OSError:
            time.sleep(4)
    return False


def main(argv=None):
    ap = argparse.ArgumentParser(description="Persist ZTE Telnet config via verified offline Type-4 re-packing")
    ap.add_argument("--host", default="192.168.1.1")
    ap.add_argument("--http-port", type=int, default=80)
    ap.add_argument("--telnet-port", type=int, default=23)

    src = ap.add_mutually_exclusive_group()
    src.add_argument("--use-existing-telnet", action="store_true",
                     help="log in using an existing Telnet user/password instead of opening a webFac temp shell")

    ap.add_argument("--web-user", default=os.environ.get("ONT_WEB_USER", "CUAdmin"),
                    help="web admin user for webFac (or ONT_WEB_USER)")
    ap.add_argument("--web-pass", help="web admin password for webFac (or ONT_WEB_PASS, or interactive prompt)")
    ap.add_argument("--src-ip", help="source IP for HTTP requests (default: route auto-detect)")
    ap.add_argument("--cli-mac", help="client MAC as seen in ONU ARP (required manually if NAT detection is ambiguous)")
    ap.add_argument("--proof", choices=["rerand34", "rerand22"], default="rerand34")

    ap.add_argument("--cur-telnet-user", help="username for --use-existing-telnet (or CUR_TELNET_USER)")
    ap.add_argument("--cur-telnet-pass", help="password for --use-existing-telnet (or CUR_TELNET_PASS)")

    ap.add_argument("--new-telnet-user", default="root", help="target persistent telnet username (default: root)")
    ap.add_argument("--new-telnet-pass", help="target persistent telnet password (or ONT_NEW_TELNET_PASS, or prompt)")

    ap.add_argument("--init-sec-lvl", type=int, default=3, help="InitSecLvl (3 = full shell on BusyBox, default 3)")
    ap.add_argument("--max-con-num", type=int, default=99)
    ap.add_argument("--exit-time", type=int, default=999, help="idle exit minutes (default 999)")
    ap.add_argument("--close-server-time", type=int, default=9999999,
                    help="auto-close hours; never set 0 (0 falls back to 24h and writes Lan_Enable=0 on expiry)")

    ap.add_argument("--backup-dir", default=None, help="local directory for pre-change flash backups (mode 0600)")
    ap.add_argument("--no-reboot", action="store_true", help="write flash and sync, do NOT reboot automatically")
    ap.add_argument("--reboot-timeout", type=int, default=300)
    ap.add_argument("-y", "--yes", action="store_true", help="skip interactive confirmation prompt")
    args = ap.parse_args(argv)

    if args.close_server_time == 0:
        raise SystemExit("refusing --close-server-time 0: value 0 falls back to 24h and telnetd writes Lan_Enable=0 on expiry")

    new_pass = _resolve_secret(args.new_telnet_pass, "ONT_NEW_TELNET_PASS",
                               f"New persistent Telnet password for {args.new_telnet_user}: ")

    # 1) Open shell
    print("[1/6] opening shell ...")
    if args.use_existing_telnet:
        cu = args.cur_telnet_user or os.environ.get("CUR_TELNET_USER")
        cp = _resolve_secret(args.cur_telnet_pass, "CUR_TELNET_PASS", "Existing Telnet password: ")
        if not cu:
            raise SystemExit("--cur-telnet-user is required with --use-existing-telnet")
        sh = TelnetClient(cu, cp, host=args.host, port=args.telnet_port)
        try:
            out, _ = sh.run("id", 10)
            if "uid=0(" not in out:
                raise RuntimeError(f"existing telnet user is not root (id={out!r})")
        except Exception:
            sh.close()
            raise
        print("      logged in with existing telnet credentials (uid=0 confirmed)")
    else:
        wp = _resolve_secret(args.web_pass, "ONT_WEB_PASS", f"Web admin password for {args.web_user}: ")
        src_ip = args.src_ip or detect_src_ip(args.host, args.http_port)
        if args.cli_mac:
            cli_mac = args.cli_mac
            mac_origin = "user supplied"
        else:
            cli_mac, mac_origin = guess_cli_mac(args.host, src_ip)
        print(f"      HTTP route src_ip={src_ip}, client MAC={cli_mac} ({mac_origin})")
        tu, tp = open_temp_telnet(args.host, args.http_port, args.web_user, wp,
                                  cli_mac=cli_mac, src_ip=src_ip, proof=args.proof)
        print(f"      webFac issued temporary credentials (user={tu}); verifying telnet login ...")
        sh = None
        # Temporary creds may take a moment to activate -- retry ONLY with the FRESH temp creds
        # that we just obtained and never used before, at most 3 spaced attempts.
        last_err = None
        for i in range(3):
            try:
                time.sleep(1.0)
                sh = TelnetClient(tu, tp, host=args.host, port=args.telnet_port)
                break
            except PermissionError as e:
                # Authentication denied: stop immediately to avoid locking.
                raise RuntimeError(f"fresh webFac temporary credentials were rejected at Telnet login (stopped): {e}")
            except Exception as e:
                last_err = e
        if sh is None:
            raise RuntimeError(f"temporary telnet shell could not be established: {last_err}")

    try:
        # 2) Pull & backup flash config + paramtag
        print("[2/6] pulling flash config and paramtag ...")
        raw_u = sh.pull_bytes(CFG_USER_PATH)
        raw_b = sh.pull_bytes(CFG_BACKUP_PATH)
        paramtag = sh.pull_bytes(PARAMTAG_PATH)

        ts = time.strftime("%Y%m%d-%H%M%S")
        bdir = Path(args.backup_dir or f"./telnet_cfg_backup_{ts}")
        bdir.mkdir(parents=True, exist_ok=True)
        os.chmod(bdir, 0o700)
        for fname, blob in [("db_user_cfg.xml", raw_u), ("db_backup_cfg.xml", raw_b), ("paramtag.bin", paramtag)]:
            fp = bdir / fname
            fp.write_bytes(blob)
            os.chmod(fp, 0o600)
        print(f"      pre-change originals backed up to {bdir.resolve()} (mode 0600, keep private!)")

        indivkey = extract_indivkey_from_paramtag(paramtag)
        print(f"      extracted device INDIVKEY from paramtag tag 0x0720 (len={len(indivkey)}, value not printed)")
        key, iv = derive_key_iv(indivkey)
        xml_u = decrypt_cfg(raw_u, key, iv)
        if encrypt_cfg(xml_u, key, iv) != raw_u:
            raise RuntimeError("byte-exact packer self-test failed on current device file; aborting before any write")

        new_xml, report = patch_telnet_xml(
            xml_u,
            user=args.new_telnet_user,
            password=new_pass,
            init_sec_lvl=args.init_sec_lvl,
            max_con_num=args.max_con_num,
            exit_time=args.exit_time,
            close_server_time=args.close_server_time,
        )
        print("      planned TelnetCfg field changes:")
        for k, (ov, nv) in sorted(report["changed"].items()):
            show_ov = "<redacted>" if "Pwd" in k or "UName" in k else ov
            show_nv = "<redacted>" if "Pwd" in k or "UName" in k else nv
            print(f"        {k}: {show_ov} -> {show_nv}")
        if report["skipped"]:
            print(f"      fields not present in this firmware XML (skipped, never inserted): {report['skipped']}")
        if args.web_user and raw_b != raw_u:
            print("      note: current db_backup_cfg.xml differs from db_user_cfg.xml; both will be set to the new identical container (originals backed up)")

        if not args.yes:
            if not sys.stdin.isatty():
                raise SystemExit("non-interactive stdin requires -y/--yes to confirm flash write")
            ans = input("Proceed with atomic flash write and reboot? Type 'yes' to continue: ").strip()
            if ans != "yes":
                raise SystemExit("aborted by user (nothing written to flash)")
    except Exception:
        sh.close()
        raise

    # 3) Atomic staged write (never DB save)
    new_bin = encrypt_cfg(new_xml, key, iv)
    assert decrypt_cfg(new_bin, key, iv) == new_xml
    import hashlib
    new_md5 = hashlib.md5(new_bin).hexdigest()
    try:
        print("[3/6] pushing staged files and verifying MD5 ...")
        st_u = f"{USERCONFIG_DIR}/.tp_u.tmp"
        st_b = f"{USERCONFIG_DIR}/.tp_b.tmp"
        sh.push_bytes(new_bin, st_u)
        sh.run(f"chmod 666 {st_u}; chown 0:0 {st_u}", 10)
        assert sh.md5sum(st_u).get(st_u) == new_md5
        sh.push_bytes(new_bin, st_b)
        sh.run(f"chmod 666 {st_b}; chown 0:0 {st_b}", 10)
        assert sh.md5sum(st_b).get(st_b) == new_md5

        print("[4/6] concurrency check & atomic mv ...")
        now_md5 = sh.md5sum(CFG_USER_PATH, CFG_BACKUP_PATH)
        import hashlib as _h
        if now_md5.get(CFG_USER_PATH) != _h.md5(raw_u).hexdigest() or now_md5.get(CFG_BACKUP_PATH) != _h.md5(raw_b).hexdigest():
            sh.run(f"rm -f {st_u} {st_b}", 10)
            raise RuntimeError("flash config changed concurrently during operation; aborted and cleaned temp files")

        assert sh.run(f"mv {st_u} {CFG_USER_PATH}", 15)[1] == 0
        assert sh.run(f"mv {st_b} {CFG_BACKUP_PATH}", 15)[1] == 0
        sh.run("sync; sync", 20)
        print(f"      both flash files atomically replaced (MD5={new_md5}); NO 'DB save' executed")

        if args.no_reboot:
            print("[5/6] --no-reboot specified: flash written, device NOT rebooted. Reboot manually with 'reboot -f' to apply.")
            print("      (Do not run 'DB save' before rebooting, or old RAM state will overwrite the new flash files.)")
            return 0

        print("[5/6] issuing 'sync; reboot -f' (kernel reboot, avoids cspd overwriting flash with old RAM state) ...")
        sh.s.sendall(b"sync; reboot -f\n")
        time.sleep(1.5)  # let TCP deliver the bytes before closing
    finally:
        sh.close(send_exit=False)

    # 4) Post-reboot verification (only in reboot mode)
    print(f"[6/6] waiting for {args.host}:{args.telnet_port} to come back (up to {args.reboot_timeout}s) ...")
    time.sleep(5)
    if not _wait_port(args.host, args.telnet_port, args.reboot_timeout):
        print("ERROR: port 23 did not open within timeout. Your service config was not modified by TelnetCfg, "
              f"check power/uplink. Original flash backups are in {bdir.resolve()}", file=sys.stderr)
        return 20

    # Verify real login + unrestricted shell command execution
    last_err = None
    for attempt in range(5):
        try:
            with TelnetClient(args.new_telnet_user, new_pass, host=args.host, port=args.telnet_port) as v:
                out, rc = v.run("id && echo __SHELL_OK__", 15)
            if "uid=0(" in out and "__SHELL_OK__" in out and "Access Denied" not in out and rc == 0:
                print(f"[SUCCESS] persistent telnet verified after reboot: user={args.new_telnet_user}, id={out.splitlines()[0]}")
                return 0
            last_err = f"unexpected command output (possible Access Denied / restricted shell): {out!r} rc={rc}"
            break  # password was accepted (prompt appeared); do not hammer login on logic failure
        except PermissionError as e:
            # Wrong password after reboot -> do NOT retry password (1-min lockout).
            print(f"ERROR: persistent login rejected after reboot (stopped to avoid lockout): {e}", file=sys.stderr)
            return 21
        except Exception as e:
            last_err = str(e)
            time.sleep(5)
    print(f"ERROR: post-reboot verification failed: {last_err}", file=sys.stderr)
    return 22


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Offline codec and minimal TelnetCfg patcher for ZTE Type-4 user DB containers.

Flash files ``/userconfig/cfg/db_user_cfg.xml`` and ``db_backup_cfg.xml`` carry an
.xml extension but are Type-4 encrypted containers:

  outer header (0x3c bytes):
      offset 0x00: >II (0x01020304, 4), remaining bytes zero (52 bytes)
      offset 0x3c: one or more records: >III (plain_len, cipher_padded_len, next_off)
                   followed by AES-256-CBC (ZeroPadding) ciphertext
  decrypted inner container (0x3c-byte header + records):
      offset 0x00: >IIIII (0x01020304, 0, xml_len, last_chunk_start_off, 65536)
      offset 0x14: crc32(concatenated zlib streams) & 0xffffffff
      offset 0x18: crc32(header[:24]) & 0xffffffff
      offset 0x1c..0x3b: zero
      records at 0x3c: >III (raw_len, zlib_len, next_inner_absolute_off_or_0)
                   followed by zlib.compress(chunk, 9) of <=65536-byte slices

Key/IV derivation from the per-device ``INDIVKEY`` (paramtag tag 0x0720 / ID 1824):

  KEY = SHA256( MD5(INDIVKEY + b"\\x00").hexdigest()[:31].encode() ).digest()
  IV  = SHA256( b"667b02a85c61c786def4521b060265e8"[:31] ).digest()[:16]

Verified on hardware (G7615-C, SW V2.0.5P1T10, Main V2.0.5P1N52, vid=117):
``encrypt_cfg(decrypt_cfg(raw)) == raw`` is byte-identical, and containers written
with ``encrypt_cfg`` are accepted and re-saved by cspd after ``reboot -f``.

Dependencies: pycryptodome (Crypto.Cipher.AES) for AES, stdlib for the rest.
Never hardcode a real INDIVKEY in public scripts -- extract it at runtime or pass
it in via CLI.
"""
import hashlib
import os
import re
import struct
import sys
import zlib

try:
    from Crypto.Cipher import AES
except ImportError:  # allow pure-XML helpers and tests to run without pycryptodome
    AES = None

# Firmware hardcoded IV seed string (not device-specific).
IV_SEED = b"667b02a85c61c786def4521b060265e8"
INDIVKEY_TAG = 0x0720  # decimal 1824 in paramtag TLV


def derive_key_iv(indivkey):
    """Derive (AES-256 key, AES-CBC IV) from per-device INDIVKEY bytes."""
    if not isinstance(indivkey, (bytes, bytearray)) or len(indivkey) < 8:
        raise ValueError("INDIVKEY must be the raw byte string (typically 32 printable bytes)")
    seed = bytes(indivkey)
    key = hashlib.sha256(hashlib.md5(seed + b"\x00").hexdigest()[:31].encode()).digest()
    iv = hashlib.sha256(IV_SEED[:31]).digest()[:16]
    return key, iv


def extract_indivkey_from_paramtag(data):
    """Extract INDIVKEY from a binary ``paramtag`` dump via tag 0x0720.

    Record layout observed on G7615-C ``paramtag`` (4-byte aligned records):
      <tag:u16 LE><len1:u16 LE><len2:u16 LE><data:len2 bytes><zero pad to 4B align>
    where len1 == len2 in normal records. To avoid relying on header offsets or
    record order, scan aligned candidate positions for tag 0x0720 and cross-check
    that the next aligned record also has a plausible header.
    """
    if not isinstance(data, (bytes, bytearray)):
        raise TypeError("paramtag data must be bytes")
    n = len(data)
    cands = []
    for pos in range(0, n - 12, 4):
        tag, l1, l2 = struct.unpack_from("<HHH", data, pos)
        if tag != INDIVKEY_TAG or l1 != l2 or not (16 <= l2 <= 64):
            continue
        val = bytes(data[pos + 6:pos + 6 + l2]).rstrip(b"\x00")
        if not val or not all(32 <= b < 127 for b in val):
            continue
        nxt = (pos + 6 + l2 + 3) & ~3
        ok_next = False
        if nxt == n or nxt + 6 > n:
            ok_next = True
        else:
            nt, nl1, nl2 = struct.unpack_from("<HHH", data, nxt)
            if nl1 == nl2 and (nt == 0 or (0 < nl2 <= 256 and nxt + 6 + nl2 <= n)):
                ok_next = True
        if ok_next:
            cands.append(val)
    uniq = sorted(set(cands))
    if len(uniq) != 1:
        raise ValueError(
            f"expected exactly 1 unique tag 0x0720 (INDIVKEY) record in paramtag, found {len(uniq)}"
        )
    return uniq[0]


def _need_aes():
    if AES is None:
        raise RuntimeError("pycryptodome is required for container AES: pip install pycryptodome")


def decrypt_cfg(raw, key, iv):
    """Decrypt a Type-4 container to its XML plaintext bytes."""
    _need_aes()
    pos = 0x3c
    inner_p = b""
    while pos and pos + 12 <= len(raw):
        plen, clen, nxt = struct.unpack_from(">III", raw, pos)
        if clen % 16 != 0 or pos + 12 + clen > len(raw):
            raise ValueError(f"malformed outer block at {pos:#x} (clen={clen})")
        inner_p += AES.new(key, AES.MODE_CBC, iv).decrypt(raw[pos + 12:pos + 12 + clen])[:plen]
        pos = nxt
    p2, xml_out = 0x3c, b""
    while p2 and p2 + 12 <= len(inner_p):
        rl, pl, nxt = struct.unpack_from(">III", inner_p, p2)
        if p2 + 12 + pl > len(inner_p):
            raise ValueError(f"malformed inner block at {p2:#x} (pl={pl})")
        chunk = zlib.decompress(inner_p[p2 + 12:p2 + 12 + pl])
        if len(chunk) != rl:
            raise ValueError(f"inner chunk length mismatch at {p2:#x}: got {len(chunk)} want {rl}")
        xml_out += chunk
        p2 = nxt
    if len(xml_out) < 10 or b"<" not in xml_out[:256]:
        raise ValueError("decrypted content does not look like ZTE DB XML")
    return xml_out


def encrypt_cfg(xml_bytes, key, iv):
    """Serialize and encrypt XML bytes back into a Type-4 container."""
    _need_aes()
    BLKSZ = 65536
    ch = [xml_bytes[i:i + BLKSZ] for i in range(0, len(xml_bytes), BLKSZ)]
    pk = [zlib.compress(c, 9) for c in ch]
    offsets, cur = [], 0x3c
    for p in pk:
        offsets.append(cur)
        cur += 12 + len(p)
    body = bytearray()
    for i, p in enumerate(pk):
        nxt = offsets[i + 1] if i + 1 < len(offsets) else 0
        body += struct.pack(">III", len(ch[i]), len(p), nxt) + p
    hdr = bytearray(0x3c)
    struct.pack_into(">IIIII", hdr, 0, 0x01020304, 0, len(xml_bytes), offsets[-1], BLKSZ)
    struct.pack_into(">I", hdr, 20, zlib.crc32(b"".join(pk)) & 0xffffffff)
    struct.pack_into(">I", hdr, 24, zlib.crc32(bytes(hdr[:24])) & 0xffffffff)
    inner = bytes(hdr + body)
    padded = inner + b"\x00" * ((-len(inner)) % 16)
    enc = AES.new(key, AES.MODE_CBC, iv).encrypt(padded)
    return (struct.pack(">II", 0x01020304, 4) + b"\x00" * 52
            + struct.pack(">III", len(inner), len(enc), 0) + enc)


def _xml_attr_escape(s):
    return (s.replace("&", "&amp;")
             .replace("<", "&lt;")
             .replace(">", "&gt;")
             .replace('"', "&quot;"))


def patch_telnet_xml(xml_bytes, *, user, password, init_sec_lvl=3, max_con_num=99,
                     exit_time=999, close_server_time=9999999):
    """Apply a minimal field-level patch to TelnetCfg, touching nothing else.

    - Only ``<DM>`` fields that ALREADY EXIST in the XML are modified (optional
      fields like CloseServerTime are skipped on firmwares that lack them; the
      non-existent ``Lan_EnableAfterOlt`` field is NEVER inserted).
    - ``Wan_Enable`` is always forced to ``"0"`` so WAN telnet is never exposed.
    - Returns ``(new_xml_bytes, report_dict)`` where report lists changed old/new
      values and skipped fields for auditing.
    """
    if not user or not password:
        raise ValueError("target telnet user and password must both be non-empty")
    m = re.search(rb'<Tbl\b[^>]*\bname="TelnetCfg"[^>]*>.*?</Tbl>', xml_bytes, re.S)
    if not m:
        raise ValueError("TelnetCfg table not found in XML")
    blk = m.group(0)

    required = {"Lan_Enable": "1"}
    optional = {
        "Wan_Enable": "0",
        "TS_UName": str(user),
        "TSLan_UName": str(user),
        "TS_UPwd": str(password),
        "TSLan_UPwd": str(password),
        "InitSecLvl": str(int(init_sec_lvl)),
        "Max_Con_Num": str(int(max_con_num)),
        "ExitTime": str(int(exit_time)),
        "CloseServerTime": str(int(close_server_time)),
    }

    new_blk = blk
    changed = {}
    skipped = []
    for name, new_val in {**required, **optional}.items():
        rx = re.compile(rb'(<DM\s+name="' + re.escape(name.encode()) + rb'"\s+val=")([^"]*)("\s*/>)')
        matches = rx.findall(new_blk)
        if not matches:
            if name in required:
                raise ValueError(f"required TelnetCfg field {name} missing from XML")
            skipped.append(name)
            continue
        if len(matches) != 1:
            raise ValueError(f"TelnetCfg field {name} appears {len(matches)} times; expected single-row TelnetCfg")
        old_val = matches[0][1].decode("utf-8", "replace")
        esc_val = _xml_attr_escape(new_val).encode("utf-8")
        new_blk = rx.sub(lambda mo: mo.group(1) + esc_val + mo.group(3), new_blk, count=1)
        if old_val != new_val:
            changed[name] = (old_val, new_val)

    prefix, suffix = xml_bytes[:m.start()], xml_bytes[m.end():]
    new_xml = prefix + new_blk + suffix
    # Byte-level safety net: everything outside the TelnetCfg block is untouched.
    assert new_xml.startswith(prefix) and new_xml.endswith(suffix)
    return new_xml, {"changed": changed, "skipped": skipped}


def _resolve_indivkey_for_cli(indivkey_arg, paramtag_arg):
    if indivkey_arg:
        return indivkey_arg.encode()
    if paramtag_arg:
        with open(paramtag_arg, "rb") as f:
            return extract_indivkey_from_paramtag(f.read())
    raise SystemExit("provide either --indivkey <string> or --paramtag <path-to-paramtag>")


def main(argv=None):
    """CLI for offline container operations (no device connection)."""
    import argparse
    ap = argparse.ArgumentParser(description="ZTE Type-4 DB container decrypt/encrypt/verify tool")
    ap.add_argument("op", choices=["dec", "enc", "verify"], help="dec: container->XML; enc: XML->container; verify: check byte-exact roundtrip")
    ap.add_argument("input", help="input container (dec/verify) or plaintext XML (enc)")
    ap.add_argument("output", nargs="?", help="output file (required for dec and enc)")
    ap.add_argument("--indivkey", help="device INDIVKEY string (prefer --paramtag to avoid shell history)")
    ap.add_argument("--paramtag", help="path to binary paramtag file; tag 0x0720 INDIVKEY is extracted locally")
    args = ap.parse_args(argv)

    ik = _resolve_indivkey_for_cli(args.indivkey, args.paramtag)
    key, iv = derive_key_iv(ik)

    if args.op == "verify":
        with open(args.input, "rb") as f:
            raw = f.read()
        xml = decrypt_cfg(raw, key, iv)
        ok = encrypt_cfg(xml, key, iv) == raw
        print(f"container={len(raw)}B md5={hashlib.md5(raw).hexdigest()} xml={len(xml)}B roundtrip_exact={ok}")
        return 0 if ok else 1
    if args.op == "dec":
        if not args.output:
            raise SystemExit("dec requires output XML path")
        with open(args.input, "rb") as f:
            xml = decrypt_cfg(f.read(), key, iv)
        with open(args.output, "wb") as f:
            f.write(xml)
        os.chmod(args.output, 0o600)  # decrypted XML contains plaintext credentials
        print(f"decrypted {len(xml)}B -> {args.output} (chmod 0600; keep private)")
        return 0
    if args.op == "enc":
        if not args.output:
            raise SystemExit("enc requires output container path")
        with open(args.input, "rb") as f:
            xml = f.read()
        out = encrypt_cfg(xml, key, iv)
        assert decrypt_cfg(out, key, iv) == xml
        with open(args.output, "wb") as f:
            f.write(out)
        os.chmod(args.output, 0o600)
        print(f"encrypted {len(out)}B -> {args.output} (md5={hashlib.md5(out).hexdigest()})")
        return 0
    return 2


if __name__ == "__main__":
    sys.exit(main())

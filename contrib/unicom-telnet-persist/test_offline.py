#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Offline tests for the persistent Telnet toolkit.

Uses ONLY synthetic XML and a fictional INDIVKEY -- no real device data, no real
MAC/LOID/passwords, and no network access. Run: python3 test_offline.py
"""
import struct
import unittest

from td_client import IACFilter, IAC
from cfg_container import (
    AES,
    decrypt_cfg,
    derive_key_iv,
    encrypt_cfg,
    extract_indivkey_from_paramtag,
    patch_telnet_xml,
)
from persist_telnet import build_proof22, build_proof34


def make_fake_paramtag(indivkey):
    """Build a synthetic 4-byte-aligned TLV sequence with fictional values."""
    records = [
        (0x0001, b"\x02\x00\x00\x00\x11\x22"),  # fictional MAC bytes
        (0x0105, b"FAKE_OUI_SN_123456789012345678"),
        (0x0720, indivkey),
        (0x0884, b"0000000000" + b"\x00" * 14),  # fictional LOID buffer (24 bytes)
    ]
    out = bytearray(b"TAGH0201" + b"\x00" * 8)
    for tag, val in records:
        out += struct.pack("<HHH", tag, len(val), len(val)) + val
        while len(out) % 4:
            out.append(0)
    return bytes(out)


class TestTLVAndProof(unittest.TestCase):
    FAKE_KEY = b"FAKEINDIVKEY_FOR_UNIT_TEST_000001"  # 32 fictional ASCII chars

    def test_extract_indivkey_synthetic(self):
        blob = make_fake_paramtag(self.FAKE_KEY)
        got = extract_indivkey_from_paramtag(blob)
        self.assertEqual(got, self.FAKE_KEY)

    def test_extract_indivkey_rejects_missing(self):
        blob = make_fake_paramtag(self.FAKE_KEY)
        # Corrupt tag 0x0720 so nothing matches
        idx = blob.find(b"\x20\x07")
        self.assertGreater(idx, 0)
        corrupted = blob[:idx] + b"\x99\x07" + blob[idx + 2:]
        with self.assertRaises(ValueError):
            extract_indivkey_from_paramtag(corrupted)

    def test_proof34_layout(self):
        sm = bytes([1, 2, 3, 4, 5, 6])
        cm = bytes([10, 20, 30, 40, 50, 60])
        raw = build_proof34(sm, cm)
        self.assertEqual(len(raw), 136)
        words = struct.unpack("<34I", raw)
        self.assertEqual(list(words[:4]), [0, 1, 0, 9893])
        self.assertEqual(bytes(words[4:10]), sm)
        self.assertEqual(bytes(words[10:16]), cm)
        self.assertEqual(bytes(words[16:22]), cm)
        self.assertEqual(bytes(words[22:]), bytes.fromhex("00FF72463411" * 2))

    def test_proof22_decodes_back_to_mac(self):
        sm = bytes([1, 2, 3, 4, 5, 6])
        cm = bytes([11, 22, 33, 44, 55, 66])
        raw = build_proof22(sm, cm)
        self.assertEqual(len(raw), 88)
        words = struct.unpack("<22I", raw)
        # Verify against the same modular decoding rule as the device-side check
        hdr_dec = [pow(w, 0x1687, 0x7561) for w in words[:4]]
        self.assertEqual(hdr_dec[0:3], [0, 1, 0])
        self.assertEqual(hdr_dec[3], 5767)
        # Subsequent words decode as byte(w % 5767) = (w % 5767) & 0xFF
        dec_bytes = [(w % 5767) & 0xFF for w in words[4:]]
        self.assertEqual(bytes(dec_bytes[:6]), sm)
        self.assertEqual(bytes(dec_bytes[6:12]), cm)
        self.assertEqual(bytes(dec_bytes[12:18]), cm)


class TestIACFilter(unittest.TestCase):
    def test_chunk_split_iac_sequences(self):
        for split in range(1, 14):
            stream = b"\xff\xfd\x01" + b"\xff\xfb\x1f" + b"G7615\r\n" + b"\xff\xfa\x01\x02\xff\xf0" + b"Login: "
            f = IACFilter()
            out = f.feed(stream[:split]) + f.feed(stream[split:]) + f.feed(b"", final=True)
            self.assertEqual(out, b"G7615\r\nLogin: ", f"split at {split}")

    def test_escaped_ff(self):
        f = IACFilter()
        self.assertEqual(f.feed(b"a" + bytes([IAC, IAC]) + b"b"), b"a\xffb")


class TestXMLPatch(unittest.TestCase):
    BASE_XML = (
        b'<?xml version="1.0"?>\n'
        b'<TableList>\n'
        b'  <Tbl name="WANC" RowCount="1">\n'
        b'    <Row No="0"><DM name="VLANID" val="22"/></Row>\n'
        b'  </Tbl>\n'
        b'  <Tbl name="TelnetCfg" RowCount="1">\n'
        b'    <Row No="0">\n'
        b'      <DM name="Wan_Enable" val="1"/>\n'
        b'      <DM name="Lan_Enable" val="0"/>\n'
        b'      <DM name="TS_Port" val="23"/>\n'
        b'      <DM name="TS_UName" val="admin"/>\n'
        b'      <DM name="TS_UPwd" val="oldpw"/>\n'
        b'      <DM name="TSLan_UName" val="admin"/>\n'
        b'      <DM name="TSLan_UPwd" val="oldpw"/>\n'
        b'      <DM name="Max_Con_Num" val="2"/>\n'
        b'      <DM name="ExitTime" val="5"/>\n'
        b'      <DM name="InitSecLvl" val="0"/>\n'
        b'      <DM name="CloseServerTime" val="12"/>\n'
        b'    </Row>\n'
        b'  </Tbl>\n'
        b'</TableList>\n'
    )

    def test_minimal_patch_and_wan_forced_off(self):
        out, rep = patch_telnet_xml(
            self.BASE_XML, user="root", password='P&"x<1>', init_sec_lvl=3)
        # Wan_Enable forced to 0, Lan_Enable to 1, special XML chars escaped
        self.assertIn(b'<DM name="Wan_Enable" val="0"/>', out)
        self.assertIn(b'<DM name="Lan_Enable" val="1"/>', out)
        self.assertIn(b'<DM name="TS_UPwd" val="P&amp;&quot;x&lt;1&gt;"/>', out)
        self.assertIn(b'<DM name="InitSecLvl" val="3"/>', out)
        # WANC and TS_Port untouched
        self.assertIn(b'<DM name="VLANID" val="22"/>', out)
        self.assertIn(b'<DM name="TS_Port" val="23"/>', out)
        self.assertNotIn(b"Lan_EnableAfterOlt", out)
        self.assertIn("Wan_Enable", rep["changed"])
        self.assertEqual(rep["skipped"], [])

    def test_missing_optional_fields_skipped(self):
        xml = self.BASE_XML.replace(b'<DM name="CloseServerTime" val="12"/>\n', b"")
        out, rep = patch_telnet_xml(xml, user="root", password="testpass123")
        self.assertIn("CloseServerTime", rep["skipped"])
        self.assertNotIn(b'name="CloseServerTime"', out)


@unittest.skipIf(AES is None, "pycryptodome not installed")
class TestContainerRoundtrip(unittest.TestCase):
    def test_small_and_multichunk_roundtrip(self):
        key, iv = derive_key_iv(b"UNIT_TEST_ONLY_INDIVKEY_00000000")
        unit = b'<?xml version="1.0"?>\n<Root>\n<DM name="a" val="0123456789abcdef"/>\n'
        for target_len in (1200, 65536, 65536 * 2 + 333):
            xml = (unit * (target_len // len(unit) + 2))[:target_len]
            assert len(xml) == target_len
            enc = encrypt_cfg(xml, key, iv)
            dec = decrypt_cfg(enc, key, iv)
            self.assertEqual(dec, xml)
            self.assertEqual(encrypt_cfg(dec, key, iv), enc)

    def test_cli_enc_dec_verify(self):
        import os
        import tempfile
        from pathlib import Path
        from cfg_container import main as cfg_main

        ik = b"CLI_TEST_INDIVKEY_00000000000000"
        blob = make_fake_paramtag(ik)
        with tempfile.TemporaryDirectory() as td:
            pt = os.path.join(td, "paramtag.bin")
            src_xml = os.path.join(td, "in.xml")
            enc_bin = os.path.join(td, "out.bin")
            dec_xml = os.path.join(td, "out.xml")
            Path(pt).write_bytes(blob)
            Path(src_xml).write_bytes(TestXMLPatch.BASE_XML)
            self.assertEqual(cfg_main(["enc", src_xml, enc_bin, "--paramtag", pt]), 0)
            self.assertEqual(cfg_main(["verify", enc_bin, "--paramtag", pt]), 0)
            self.assertEqual(cfg_main(["dec", enc_bin, dec_xml, "--paramtag", pt]), 0)
            self.assertEqual(Path(dec_xml).read_bytes(), TestXMLPatch.BASE_XML)
            self.assertEqual(os.stat(dec_xml).st_mode & 0o777, 0o600)


if __name__ == "__main__":
    unittest.main(verbosity=2)

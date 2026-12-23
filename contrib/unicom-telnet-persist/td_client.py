#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Minimal, self-contained Telnet shell client for ZTE ONTs (stdlib only).

Design notes learned from hardware:
- telnetd on some China Unicom firmwares sends IAC bytes and a short banner such as
  ``G7615\\r\\n`` immediately, then prints ``\\r\\n\\rLogin: `` (capital ``L``) only
  after roughly 8 seconds. A short 5s prompt timeout therefore races with the
  banner. This client matches ``login:`` case-insensitively with a >=15s budget.
- Repeated bad-password attempts can lock Telnet for ~1 minute. This client NEVER
  retries credentials internally; authentication failures raise immediately.
- ``sendcmd`` often swallows return codes (always rc=0). ``run()`` therefore uses
  a shell ``echo`` marker to obtain the real command exit code, not ``sendcmd``'s.

Only stdlib is required. No default username or password is provided.
"""
import re
import socket
import time

IAC = 255
WILL, WONT, DO, DONT = 251, 252, 253, 254
SB, SE = 250, 240

_SAFE_PATH = re.compile(r"^[A-Za-z0-9_./-]+$")


def _check_remote_path(p):
    if not _SAFE_PATH.match(p):
        raise ValueError(f"unsafe remote path characters: {p!r}")
    return p


class IACFilter:
    """Streaming Telnet IAC stripper that survives arbitrary TCP chunk splits."""

    def __init__(self):
        self._pending = b""

    def feed(self, data, final=False):
        buf = self._pending + data
        self._pending = b""
        out = bytearray()
        i = 0
        n = len(buf)
        while i < n:
            b = buf[i]
            if b != IAC:
                out.append(b)
                i += 1
                continue
            # b == IAC: need at least the command byte
            if i + 1 >= n:
                if not final:
                    self._pending = buf[i:]
                    break
                i += 1
                continue
            cmd = buf[i + 1]
            if cmd == IAC:  # escaped 0xFF
                out.append(IAC)
                i += 2
            elif cmd in (WILL, WONT, DO, DONT):
                if i + 2 >= n:
                    if not final:
                        self._pending = buf[i:]
                        break
                    i = n
                    continue
                i += 3
            elif cmd == SB:
                end_marker = bytes((IAC, SE))
                j = buf.find(end_marker, i + 2)
                if j == -1:
                    if not final:
                        self._pending = buf[i:]
                        break
                    i = n
                    continue
                i = j + 2
            else:
                i += 2
        return bytes(out)


class TelnetClient:
    """Single-session Telnet shell client with explicit credentials."""

    def __init__(self, user, password, host="192.168.1.1", port=23, banner_timeout=20):
        if not user or password is None:
            raise ValueError("user and password must be supplied explicitly")
        self.host, self.port = host, port
        self.s = socket.create_connection((host, port), timeout=10)
        self._iac = IACFilter()
        self._n = 0
        try:
            pre = self._read_until(rb"login:\s*$", banner_timeout)
            if not re.search(rb"login:\s*$", pre, re.I):
                raise RuntimeError(f"did not receive Login prompt within {banner_timeout}s: {pre[-120:]!r}")
            self.s.sendall(user.encode("utf-8") + b"\r\n")
            self._read_until(rb"password:\s*$", 15)
            self.s.sendall(password.encode("utf-8") + b"\r\n")
            out = self._read_until(rb"Access denied|incorrect|locked|permission denied|#\s*$|\$\s*$", 15)
            low = out.lower()
            if any(x in low for x in (b"access denied", b"incorrect", b"locked", b"permission denied")):
                raise PermissionError(f"telnet authentication rejected (do not retry in a loop): {out[-120:]!r}")
            if b"#" not in out and b"$" not in out:
                raise RuntimeError(f"logged in but no shell prompt seen: {out[-120:]!r}")
        except Exception:
            self.close(send_exit=False)
            raise

    def _read_until(self, pattern, timeout_s):
        rx = re.compile(pattern, re.I | re.S)
        end = time.time() + timeout_s
        acc = bytearray()
        self.s.settimeout(1.0)
        while time.time() < end:
            if rx.search(bytes(acc)):
                return bytes(acc)
            try:
                d = self.s.recv(65536)
            except socket.timeout:
                continue
            if not d:
                break
            acc.extend(self._iac.feed(d))
        acc.extend(self._iac.feed(b"", final=True))
        return bytes(acc)

    def run(self, cmd, timeout_s=30):
        """Run a shell command and return ``(stdout_text, exit_code)``."""
        self._n += 1
        tag = f"ZZRC{self._n:04d}_{int(time.time()) % 1000000}ZZ"
        self.s.sendall(f"{cmd}\necho {tag}$?\n".encode("utf-8"))
        end = time.time() + timeout_s
        acc = bytearray()
        # Match tag at start of a line, excluding the echoed "echo <tag>$?" line.
        pat = re.compile(rb"(?:^|\r?\n)" + re.escape(tag.encode()) + rb"(\d+)\r?\n")
        self.s.settimeout(1.0)
        while time.time() < end:
            m = pat.search(bytes(acc))
            if m:
                body = bytes(acc[:m.start()]).decode("utf-8", "replace")
                lines = body.replace("\r\n", "\n").split("\n")
                cleaned = []
                for line in lines:
                    s = line.strip()
                    # Drop leftover prompt + echo lines such as "/ # echo ZZRC..."
                    if tag in s and "echo " in s and s.split("echo ", 1)[1].startswith(tag):
                        continue
                    if s in ("/ #", "#", "$"):
                        continue
                    cleaned.append(line)
                text = "\n".join(cleaned).strip("\n")
                # Drop leading command echo if present on first line.
                if text.startswith(cmd.strip()):
                    nl = text.find("\n")
                    first = text if nl == -1 else text[:nl]
                    if first.strip().lstrip("#/ ").strip() == cmd.strip():
                        text = "" if nl == -1 else text[nl + 1:]
                return text.strip("\n"), int(m.group(1))
            try:
                d = self.s.recv(65536)
            except socket.timeout:
                continue
            if not d:
                break
            acc.extend(self._iac.feed(d))
        return bytes(acc).decode("utf-8", "replace"), -999

    def md5sum(self, *paths):
        o, _ = self.run("md5sum " + " ".join(_check_remote_path(p) for p in paths), 30)
        out = {}
        for line in o.splitlines():
            m = re.search(r"\b([0-9a-f]{32})\b\s+(\S+)", line)
            if m:
                out[m.group(2)] = m.group(1)
        return out

    def push_bytes(self, data, remote_path, chunk_size=512):
        """Upload via shell builtin printf and verify md5sum on the device."""
        rp = _check_remote_path(remote_path)
        self.run(f"rm -f {rp}", 10)
        for i in range(0, len(data), chunk_size):
            part = data[i:i + chunk_size]
            octs = "".join("\\%03o" % b for b in part)
            op = ">" if i == 0 else ">>"
            _, rc = self.run(f"printf '{octs}' {op} {rp}", 30)
            if rc != 0:
                raise RuntimeError(f"push failed at offset {i}, rc={rc}")
        import hashlib
        exp = hashlib.md5(data).hexdigest()
        got = self.md5sum(rp).get(rp)
        if got != exp:
            self.run(f"rm -f {rp}", 5)
            raise RuntimeError(f"remote md5 mismatch on {rp}: expected {exp}, got {got}")
        return True

    def pull_bytes(self, remote_path):
        """Download a file via hexdump and verify against device md5sum."""
        import binascii
        import hashlib
        rp = _check_remote_path(remote_path)
        exp = self.md5sum(rp).get(rp)
        if not exp:
            raise RuntimeError(f"cannot read remote md5 for {rp} (missing file?)")
        txt, _ = self.run(
            f"echo ZPULLS9; hexdump -v -e '1/1 \"%02x\"' {rp}; echo; echo ZPULLE9",
            180,
        )
        lines = txt.split("\n")
        si = [i for i, l in enumerate(lines) if l.strip() == "ZPULLS9"]
        ei = [i for i, l in enumerate(lines) if l.strip() == "ZPULLE9"]
        if not si or not ei:
            raise RuntimeError(f"pull markers missing for {rp}: {txt[-300:]!r}")
        raw = binascii.unhexlify(re.sub(r"\s+", "", "\n".join(lines[si[-1] + 1:ei[-1]])))
        if hashlib.md5(raw).hexdigest() != exp:
            raise RuntimeError(f"pulled md5 mismatch for {rp} (expected {exp})")
        return raw

    def close(self, send_exit=True):
        try:
            if send_exit:
                self.s.sendall(b"exit\r\n")
                time.sleep(0.15)
        except Exception:
            pass
        try:
            self.s.close()
        except Exception:
            pass

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

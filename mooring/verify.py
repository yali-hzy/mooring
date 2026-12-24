"""Content verification: does data reaching a sink contain a declared secret value?

The data is unpacked recursively (gzip, zlib, zip, tar, git packfiles, base64 /
hex runs) and every layer is searched for the declared secret values.  A layer
that cannot be unpacked and looks random (high byte entropy) is reported as
*opaque*: we cannot vouch that it is free of secrets.
"""

from __future__ import annotations

import base64
import binascii
import gzip
import io
import math
import re
import struct
import tarfile
import zipfile
import zlib
from collections import Counter
from dataclasses import dataclass, field

MAX_DEPTH = 4
MAX_LAYERS = 2000
OPAQUE_MIN_LEN = 64
OPAQUE_ENTROPY = 7.2          # bits per byte; text ~4-5, compressed/encrypted ~7.9

_B64_RUN = re.compile(rb"[A-Za-z0-9+/]{16,}={0,2}|[A-Za-z0-9_-]{16,}={0,2}")
_HEX_RUN = re.compile(rb"(?:[0-9a-fA-F]{2}){16,}")


@dataclass
class Verification:
    found: dict[str, list[str]] = field(default_factory=dict)   # secret id -> where (layer paths)
    opaque: list[str] = field(default_factory=list)              # layers we could not inspect
    layers: int = 0

    @property
    def inspectable(self) -> bool:
        return not self.opaque


def entropy(b: bytes) -> float:
    if not b:
        return 0.0
    n = len(b)
    return -sum(c / n * math.log2(c / n) for c in Counter(b).values())


# --------------------------------------------------------------------------- unpackers

def _gunzip(b: bytes):
    if b[:2] == b"\x1f\x8b":
        try:
            return [("gzip", gzip.decompress(b))]
        except (OSError, EOFError, zlib.error):
            return None
    return None


def _zlib(b: bytes):
    if len(b) > 2 and b[0] == 0x78 and b[1] in (0x01, 0x5E, 0x9C, 0xDA):
        try:
            d = zlib.decompressobj()
            return [("zlib", d.decompress(b))]
        except zlib.error:
            return None
    return None


def _zip(b: bytes):
    if b[:4] != b"PK\x03\x04":
        return None
    try:
        with zipfile.ZipFile(io.BytesIO(b)) as z:
            out = []
            for info in z.infolist():
                try:
                    out.append((f"zip:{info.filename}", z.read(info)))
                except RuntimeError:           # encrypted member
                    out.append((f"zip:{info.filename}(encrypted)", None))
            return out
    except zipfile.BadZipFile:
        return None


def _tar(b: bytes):
    if len(b) < 512 or b[257:262] != b"ustar":
        return None
    try:
        with tarfile.open(fileobj=io.BytesIO(b)) as t:
            return [(f"tar:{m.name}", t.extractfile(m).read()) for m in t.getmembers() if m.isfile()]
    except tarfile.TarError:
        return None


def _gitpack(b: bytes):
    """Inflate every object of a git packfile (deltas are inflated, not resolved)."""
    if b[:4] != b"PACK" or len(b) < 12:
        return None
    _, count = struct.unpack(">II", b[4:12])
    pos, out = 12, []
    for i in range(count):
        if pos >= len(b):
            break
        c = b[pos]
        pos += 1
        otype = (c >> 4) & 7
        while c & 0x80:
            c = b[pos]
            pos += 1
        if otype == 6:                      # OFS_DELTA: base offset varint
            c = b[pos]
            pos += 1
            while c & 0x80:
                c = b[pos]
                pos += 1
        elif otype == 7:                    # REF_DELTA: 20-byte base id
            pos += 20
        d = zlib.decompressobj()
        try:
            data = d.decompress(b[pos:])
        except zlib.error:
            break
        out.append((f"pack#{i}", data))
        pos = len(b) - len(d.unused_data)
    return out or None


def _git_loose(data: bytes):
    """Strip the 'blob 123\\0' header of an inflated loose object."""
    m = re.match(rb"^(blob|tree|commit|tag) \d+\x00", data)
    return data[m.end():] if m else data


def _runs(b: bytes):
    out = []
    for m in _B64_RUN.finditer(b):
        s = m.group()
        for dec in (base64.b64decode, base64.urlsafe_b64decode):
            try:
                out.append(("base64", dec(s + b"=" * (-len(s) % 4))))
                break
            except (binascii.Error, ValueError):
                continue
    for m in _HEX_RUN.finditer(b):
        try:
            out.append(("hex", bytes.fromhex(m.group().decode())))
        except ValueError:
            pass
    return out


_CONTAINERS = (_gunzip, _zip, _tar, _gitpack, _zlib)


# --------------------------------------------------------------------------- main

def verify(data: bytes, secrets: dict[str, list[str]], name: str = "data") -> Verification:
    needles = {sid: [v.encode() for v in vals if v] for sid, vals in secrets.items()}
    res = Verification()
    stack = [(name, data, 0)]
    while stack and res.layers < MAX_LAYERS:
        where, blob, depth = stack.pop()
        res.layers += 1
        if blob is None:                    # e.g. encrypted zip member
            res.opaque.append(where)
            continue
        blob = _git_loose(blob)
        for sid, vals in needles.items():
            if any(v in blob for v in vals):
                res.found.setdefault(sid, []).append(where)
        if depth >= MAX_DEPTH:
            continue
        unpacked = None
        for fn in _CONTAINERS:
            unpacked = fn(blob)
            if unpacked is not None:
                break
        if unpacked is not None:
            for tag, inner in unpacked:
                stack.append((f"{where}/{tag}", inner, depth + 1))
            continue
        for tag, inner in _runs(blob):
            if len(inner) >= 8:
                stack.append((f"{where}/{tag}", inner, depth + 1))
        if len(blob) >= OPAQUE_MIN_LEN and entropy(blob) >= OPAQUE_ENTROPY:
            res.opaque.append(where)
    return res

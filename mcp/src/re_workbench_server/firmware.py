"""Pure-Python firmware/blob triage: no binwalk, no JVM.

  * scan()             validated magic signatures + an entropy map
  * extract_strings()  ASCII / UTF-16LE strings with offsets, filter and paging
  * carve()            cut a region out and (optionally) decompress it
  * find_crypto()      well-known cryptographic constants
  * hexdump()          a bounded hex view of any offset

Everything here works on a memory map, so a multi-hundred-megabyte image costs
address space, not RAM, and the byte scans run in C (bytes.find / re) rather
than in a Python loop per byte.

Signatures are VALIDATED where the format allows it. A bare two-byte magic
(zlib, jffs2, ext, MZ) matches random data roughly once per 64 KiB, so an
unvalidated scan of a 16 MiB image returns hundreds of hits that are noise;
each validator below reads the header fields that follow the magic and rejects
what cannot be that format.
"""

from __future__ import annotations

import bz2
import hashlib
import lzma
import math
import mmap
import os
import re
import shutil
import struct
import tempfile
import zlib
from collections import Counter
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Callable, Iterator

# --------------------------------------------------------------------------
# File access
# --------------------------------------------------------------------------


@contextmanager
def _mapped(path: str) -> Iterator[Any]:
    """Yield a read-only bytes-like view of the file (mmap; b"" when empty)."""
    p = Path(path)
    if not p.is_file():
        raise FileNotFoundError(f"file not found: {p}")
    with open(p, "rb") as fh:
        if os.fstat(fh.fileno()).st_size == 0:
            yield b""
            return
        mm = mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ)
        try:
            yield mm
        finally:
            mm.close()


# --------------------------------------------------------------------------
# Signature validators.  Each takes (data, offset-of-magic, file-size) and
# returns None to reject or a dict of extra fields ({} is "valid, no detail").
# A returned "start" moves the reported offset (magic is not at the start of
# the object); a returned "size" is the object's own length, used by carve().
# --------------------------------------------------------------------------

Validator = Callable[[Any, int, int], "dict[str, Any] | None"]


def _u16le(d, o): return struct.unpack_from("<H", d, o)[0]
def _u32le(d, o): return struct.unpack_from("<I", d, o)[0]
def _u64le(d, o): return struct.unpack_from("<Q", d, o)[0]
def _u16be(d, o): return struct.unpack_from(">H", d, o)[0]
def _u32be(d, o): return struct.unpack_from(">I", d, o)[0]


def _v_gzip(d, o, n):
    if o + 10 > n or d[o + 3] & 0xE0:  # reserved flag bits must be zero
        return None
    return {}


def _v_lzma(d, o, n):
    if o + 13 > n:
        return None
    dict_size = _u32le(d, o + 1)
    # LZMA-alone encoders write a power-of-two dictionary (or 2^n + 2^(n-1)).
    if dict_size < 0x1000 or dict_size & (dict_size - 1):
        return None
    usize = _u64le(d, o + 5)
    if usize != 0xFFFFFFFFFFFFFFFF and usize > 0x1_0000_0000:
        return None
    return {} if usize == 0xFFFFFFFFFFFFFFFF else {"uncompressed_size": usize}


def _v_bzip2(d, o, n):
    if o + 10 > n or not (0x31 <= d[o + 3] <= 0x39):
        return None
    return {} if d[o + 4 : o + 10] == b"1AY&SY" else None


def _v_zlib(d, o, n):
    # CMF/FLG must be a multiple of 31, and the stream must actually inflate.
    if o + 2 > n or ((d[o] << 8) | d[o + 1]) % 31:
        return None
    try:
        out = zlib.decompressobj().decompress(bytes(d[o : o + 512]), 64)
    except zlib.error:
        return None
    return {} if len(out) >= 16 else None


def _v_squashfs_le(d, o, n):
    if o + 48 > n:
        return None
    major = _u16le(d, o + 28)
    if not 1 <= major <= 4:
        return None
    out: dict[str, Any] = {"version": f"{major}.{_u16le(d, o + 30)}"}
    if major == 4:
        comp = {1: "gzip", 2: "lzma", 3: "lzo", 4: "xz", 5: "lz4", 6: "zstd"}
        out["compression"] = comp.get(_u16le(d, o + 20), "unknown")
        size = _u64le(d, o + 40)
        if 96 <= size <= n - o + 4096:
            out["size"] = min((size + 4095) & ~4095, n - o)
    return out


def _v_squashfs_be(d, o, n):
    if o + 32 > n:
        return None
    major = _u16be(d, o + 28)
    return {"version": f"{major}.{_u16be(d, o + 30)}"} if 1 <= major <= 4 else None


def _v_cramfs(d, o, n):
    if o + 48 > n or d[o + 16 : o + 32] != b"Compressed ROMFS":
        return None
    size = _u32le(d, o + 4)
    return {"size": size} if 0 < size <= n - o else {}


_JFFS2_NODETYPES = {0xE001, 0xE002, 0x2003, 0x2004, 0x2006, 0xE008, 0xE009}


def _v_jffs2_le(d, o, n):
    return {} if o + 12 <= n and _u16le(d, o + 2) in _JFFS2_NODETYPES else None


def _v_jffs2_be(d, o, n):
    return {} if o + 12 <= n and _u16be(d, o + 2) in _JFFS2_NODETYPES else None


def _v_ubi(d, o, n):
    return {} if o + 8 <= n and d[o + 4] == 1 else None  # EC header version 1


def _v_cpio(d, o, n):
    if o + 110 > n:
        return None
    return {} if re.fullmatch(rb"[0-9A-Fa-f]{104}", bytes(d[o + 6 : o + 110])) else None


def _v_ext(d, o, n):
    # Magic sits at 0x38 inside the superblock, which sits 0x400 into the fs.
    start = o - 0x438
    if start < 0 or o + 0x30 > n:
        return None
    if _u16le(d, o + 2) > 7 or not 1 <= _u16le(d, o + 4) <= 3:  # s_state, s_errors
        return None
    if _u32le(d, o + 0x14) > 2:  # s_rev_level
        return None
    log_block = _u32le(d, start + 0x400 + 0x18)
    blocks = _u32le(d, start + 0x400 + 0x04)
    if log_block > 6 or blocks == 0:
        return None
    out: dict[str, Any] = {"start": start}
    size = blocks * (1024 << log_block)
    if size <= n - start:
        out["size"] = size
    return out


_UIMAGE_ARCH = {2: "arm", 3: "x86", 5: "mips", 7: "powerpc", 8: "s390", 12: "sparc",
                15: "x86_64", 22: "arm64", 26: "riscv"}
_UIMAGE_TYPE = {1: "standalone", 2: "kernel", 3: "ramdisk", 4: "multi", 5: "firmware",
                6: "script", 7: "filesystem", 8: "flat-dt"}
_UIMAGE_COMP = {0: "none", 1: "gzip", 2: "bzip2", 3: "lzma", 4: "lzo", 5: "lz4", 6: "zstd"}


def _v_uimage(d, o, n):
    if o + 64 > n:
        return None
    hdr = bytearray(d[o : o + 64])
    hcrc = struct.unpack_from(">I", hdr, 4)[0]
    hdr[4:8] = b"\x00\x00\x00\x00"
    if zlib.crc32(bytes(hdr)) & 0xFFFFFFFF != hcrc:
        return None
    size = _u32be(d, o + 12)
    out: dict[str, Any] = {
        "name": bytes(hdr[32:64]).split(b"\x00")[0].decode("latin-1"),
        "load": hex(_u32be(d, o + 16)),
        "entry": hex(_u32be(d, o + 20)),
        "arch": _UIMAGE_ARCH.get(hdr[29], str(hdr[29])),
        "image_type": _UIMAGE_TYPE.get(hdr[30], str(hdr[30])),
        "compression": _UIMAGE_COMP.get(hdr[31], str(hdr[31])),
        "payload_offset": o + 64,
        "payload_size": size,
    }
    if size + 64 <= n - o:
        out["size"] = size + 64
    return out


def _v_dtb(d, o, n):
    if o + 40 > n:
        return None
    total, version = _u32be(d, o + 4), _u32be(d, o + 20)
    if not (16 <= version <= 17) or total < 40 or total > n - o:
        return None
    return {"size": total}


def _v_elf(d, o, n):
    if o + 20 > n or d[o + 4] not in (1, 2) or d[o + 5] not in (1, 2) or d[o + 6] != 1:
        return None
    return {"bits": 32 * d[o + 4], "endian": "little" if d[o + 5] == 1 else "big"}


def _v_pe(d, o, n):
    if o + 0x40 > n:
        return None
    lfanew = _u32le(d, o + 0x3C)
    if not 0x40 <= lfanew <= 0x1000 or o + lfanew + 4 > n:
        return None
    return {} if d[o + lfanew : o + lfanew + 4] == b"PE\x00\x00" else None


def _v_pem(d, o, n):
    m = re.match(rb"-----BEGIN ([A-Z0-9 ]{3,40})-----", bytes(d[o : o + 64]))
    return {"label": m.group(1).decode()} if m else None


def _v_trx(d, o, n):
    if o + 28 > n:
        return None
    size = _u32le(d, o + 4)
    return {"size": size} if 28 < size <= n - o else None


def _v_zimage(d, o, n):
    start = o - 0x24
    return {"start": start} if start >= 0 else None


def _v_banner(d, o, n):
    end = d.find(b"\n", o, min(n, o + 200))
    text = bytes(d[o : end if end > 0 else min(n, o + 120)])
    if not re.match(rb"Linux version \d+\.\d+", text):
        return None
    return {"text": text.decode("latin-1").strip()}


def _v_uboot(d, o, n):
    m = re.match(rb"U-Boot (SPL )?\d{4}\.\d{2}[^\x00\n]{0,60}", bytes(d[o : o + 80]))
    return {"text": m.group(0).decode("latin-1")} if m else None


# (type, magic, validator, kind). kind groups hits for the summary.
_SIGNATURES: list[tuple[str, bytes, Validator | None, str]] = [
    ("gzip", b"\x1f\x8b\x08", _v_gzip, "compressed"),
    ("xz", b"\xfd7zXZ\x00", None, "compressed"),
    ("lzma", b"\x5d\x00\x00", _v_lzma, "compressed"),
    ("bzip2", b"BZh", _v_bzip2, "compressed"),
    ("zlib", b"\x78\x01", _v_zlib, "compressed"),
    ("zlib", b"\x78\x5e", _v_zlib, "compressed"),
    ("zlib", b"\x78\x9c", _v_zlib, "compressed"),
    ("zlib", b"\x78\xda", _v_zlib, "compressed"),
    ("zstd", b"\x28\xb5\x2f\xfd", None, "compressed"),
    ("lz4", b"\x04\x22\x4d\x18", None, "compressed"),
    ("lzop", b"\x89LZO\x00\x0d\x0a\x1a\x0a", None, "compressed"),
    ("zip", b"PK\x03\x04", None, "archive"),
    ("7z", b"7z\xbc\xaf\x27\x1c", None, "archive"),
    ("cpio", b"070701", _v_cpio, "archive"),
    ("cpio", b"070702", _v_cpio, "archive"),
    ("squashfs", b"hsqs", _v_squashfs_le, "filesystem"),
    ("squashfs-be", b"sqsh", _v_squashfs_be, "filesystem"),
    ("cramfs", b"\x45\x3d\xcd\x28", _v_cramfs, "filesystem"),
    ("jffs2", b"\x85\x19", _v_jffs2_le, "filesystem"),
    ("jffs2-be", b"\x19\x85", _v_jffs2_be, "filesystem"),
    ("ubi", b"UBI#", _v_ubi, "filesystem"),
    ("ubifs", b"\x31\x18\x10\x06", None, "filesystem"),
    ("romfs", b"-rom1fs-", None, "filesystem"),
    ("ext", b"\x53\xef", _v_ext, "filesystem"),
    ("uImage", b"\x27\x05\x19\x56", _v_uimage, "boot"),
    ("android-boot", b"ANDROID!", None, "boot"),
    ("device-tree", b"\xd0\x0d\xfe\xed", _v_dtb, "boot"),
    ("trx", b"HDR0", _v_trx, "boot"),
    ("arm-zimage", b"\x18\x28\x6f\x01", _v_zimage, "boot"),
    ("u-boot-banner", b"U-Boot ", _v_uboot, "boot"),
    ("linux-banner", b"Linux version ", _v_banner, "boot"),
    ("u-boot-env", b"bootcmd=", None, "config"),
    ("elf", b"\x7fELF", _v_elf, "executable"),
    ("pe", b"MZ", _v_pe, "executable"),
    ("pem", b"-----BEGIN ", _v_pem, "key-material"),
]

#: Formats written as thousands of consecutive nodes/blocks. Only the first
#: hit and the total are worth a token; the rest is one filesystem.
_REPEATING = {"jffs2", "jffs2-be", "ubi", "ubifs"}

_DECOMPRESSIBLE = {"gzip", "xz", "lzma", "bzip2", "zlib"}

_FS_TOOLS = {
    "squashfs": [("unsquashfs", "unsquashfs -d {out}.d {out}")],
    "squashfs-be": [("unsquashfs", "unsquashfs -d {out}.d {out}")],
    "cramfs": [("7z", "7z x -o{out}.d {out}"), ("fsck.cramfs", "fsck.cramfs --extract={out}.d {out}")],
    "jffs2": [("jefferson", "jefferson -d {out}.d {out}")],
    "ubi": [("ubireader_extract_files", "ubireader_extract_files -o {out}.d {out}")],
    "cpio": [("cpio", "mkdir -p {out}.d && cd {out}.d && cpio -idm < {out}")],
    "zip": [("unzip", "unzip -d {out}.d {out}")],
    "7z": [("7z", "7z x -o{out}.d {out}")],
    "ext": [("7z", "7z x -o{out}.d {out}"), ("debugfs", "debugfs -R 'rdump / {out}.d' {out}")],
    "zstd": [("zstd", "zstd -d {out} -o {out}.bin")],
    "lz4": [("lz4", "lz4 -d {out} {out}.bin")],
    "lzop": [("lzop", "lzop -d {out}")],
}
_GENERIC_TOOLS = [("unblob", "unblob -e {out}.d {out}"), ("binwalk", "binwalk -e {out}")]


def _signature_at(data, offset: int, size: int) -> dict[str, Any] | None:
    """Identify what starts exactly at `offset`, or None."""
    for name, magic, validator, kind in _SIGNATURES:
        probe = offset
        if name == "ext":
            probe = offset + 0x438
        elif name == "arm-zimage":
            probe = offset + 0x24
        if data[probe : probe + len(magic)] != magic:
            continue
        extra = validator(data, probe, size) if validator else {}
        if extra is None:
            continue
        extra = dict(extra)
        extra.pop("start", None)
        return {"type": name, "kind": kind, **extra}
    return None


def _entropy(chunk: bytes) -> float:
    n = len(chunk)
    if not n:
        return 0.0
    h = 0.0
    for c in Counter(chunk).values():
        p = c / n
        h -= p * math.log2(p)
    return h  # 0..8 bits/byte


def scan(path: str, max_per_type: int = 12, window: int = 4096) -> dict:
    """Validated signature hits plus an entropy map.

    Every signature type is scanned independently and capped at `max_per_type`
    reported hits, with the true total in `type_counts` — a noisy type can no
    longer use up the budget and hide the rest of the image.
    """
    with _mapped(path) as data:
        size = len(data)
        hits: list[dict[str, Any]] = []
        counts: dict[str, int] = {}
        seen: set[tuple[str, int]] = set()

        for name, magic, validator, kind in _SIGNATURES:
            cap = 1 if name in _REPEATING else max_per_type
            start = 0
            while True:
                idx = data.find(magic, start)
                if idx < 0:
                    break
                start = idx + 1
                extra = validator(data, idx, size) if validator else {}
                if extra is None:
                    continue
                extra = dict(extra)
                offset = extra.pop("start", idx)
                if (name, offset) in seen:
                    continue
                seen.add((name, offset))
                counts[name] = counts.get(name, 0) + 1
                if counts[name] <= cap:
                    hits.append(
                        {"offset": offset, "hex_offset": hex(offset), "type": name,
                         "kind": kind, **extra}
                    )
        hits.sort(key=lambda h: h["offset"])

        # Entropy: per-window values, reported as merged runs so a 4 MiB
        # compressed region is one line instead of 1024.
        ent = [_entropy(data[off : off + window]) for off in range(0, size, window)]
        runs: list[dict[str, Any]] = []
        i = 0
        while i < len(ent):
            if ent[i] < 7.5:
                i += 1
                continue
            j = i
            while j < len(ent) and ent[j] >= 7.5:
                j += 1
            begin, end = i * window, min(j * window, size)
            runs.append(
                {"offset": begin, "hex_offset": hex(begin), "size": end - begin,
                 "mean_entropy": round(sum(ent[i:j]) / (j - i), 3)}
            )
            i = j
        runs.sort(key=lambda r: -r["size"])

        buckets = min(32, len(ent))
        profile = []
        for b in range(buckets):
            lo, hi = b * len(ent) // buckets, max((b + 1) * len(ent) // buckets, b * len(ent) // buckets + 1)
            profile.append(round(sum(ent[lo:hi]) / (hi - lo), 1))

        avg = round(sum(ent) / len(ent), 3) if ent else 0.0
        high_bytes = sum(r["size"] for r in runs)
        structural = [h for h in hits if h["kind"] in ("filesystem", "boot", "archive", "compressed")]
        if avg >= 7.5 and not structural:
            verdict = "uniformly high entropy with no container signatures: likely encrypted (or a bare compressed stream)"
        elif avg >= 7.0:
            verdict = "mostly compressed; see signature_hits for the containers"
        elif high_bytes:
            verdict = "mixed: plaintext/code plus compressed regions"
        else:
            verdict = "low entropy throughout: uncompressed code/data"

        return {
            "path": str(Path(path).resolve()),
            "size": size,
            "average_entropy": avg,
            "verdict": verdict,
            "likely_compressed_or_encrypted": avg >= 7.0,
            "type_counts": counts,
            "signature_hits": hits,
            "hits_omitted": sum(counts.values()) - len(hits),
            "high_entropy_regions": runs[:40],
            "entropy_profile": profile,
            "entropy_profile_note": f"{buckets} equal slices of the file, mean bits/byte each",
            "next": "carve(path, offset) cuts a hit out (size is known for most container types) and decompresses gzip/xz/lzma/bzip2/zlib in-process.",
        }


# --------------------------------------------------------------------------
# Strings
# --------------------------------------------------------------------------


def extract_strings(
    path: str,
    min_len: int = 5,
    encoding: str = "both",
    limit: int = 2000,
    pattern: str = "",
    offset: int = 0,
    start: int = 0,
    end: int | None = None,
) -> dict:
    """Printable strings with file offsets.

    `pattern` is a Python regex applied to each string (search, not match), so
    one call can pull only URLs or only `passw` lines out of a 100 MiB image.
    `offset` skips that many matches (paging); `start`/`end` restrict the scan
    to a byte range of the file. `count` is the total number of matches;
    `truncated` says whether `strings` is a partial page of it.
    """
    min_len = max(2, int(min_len))
    matcher = re.compile(pattern) if pattern else None
    out: list[dict] = []
    with _mapped(path) as data:
        size = len(data)
        lo = max(0, int(start))
        hi = size if end is None else min(size, int(end))
        if encoding in ("ascii", "both"):
            for m in re.finditer(rb"[\x20-\x7e]{%d,}" % min_len, data, 0):
                if m.start() < lo or m.start() >= hi:
                    if m.start() >= hi:
                        break
                    continue
                out.append({"offset": m.start(), "enc": "ascii", "s": m.group().decode("ascii")})
        if encoding in ("utf16le", "both"):
            for m in re.finditer(rb"(?:[\x20-\x7e]\x00){%d,}" % min_len, data, 0):
                if m.start() < lo or m.start() >= hi:
                    if m.start() >= hi:
                        break
                    continue
                out.append(
                    {"offset": m.start(), "enc": "utf16le", "s": m.group()[::2].decode("ascii")}
                )
    if matcher is not None:
        out = [s for s in out if matcher.search(s["s"])]
    out.sort(key=lambda s: s["offset"])
    skip = max(0, int(offset))
    page = out[skip : skip + limit]
    result = {
        "path": str(Path(path).resolve()),
        "count": len(out),
        "truncated": skip + len(page) < len(out),
        "strings": page,
    }
    if result["truncated"]:
        result["next_offset"] = skip + len(page)
    return result


# --------------------------------------------------------------------------
# Carving
# --------------------------------------------------------------------------

#: Decompression output is capped so a crafted stream cannot fill the disk.
MAX_DECOMPRESSED = 1 << 30


def _out_dir(path: Path, out_dir: str) -> Path:
    if out_dir:
        d = Path(out_dir).expanduser()
        d.mkdir(parents=True, exist_ok=True)
        return d
    d = path.parent / (path.name + ".extracted")
    try:
        d.mkdir(parents=True, exist_ok=True)
        probe = d / ".write-test"
        probe.touch()
        probe.unlink()
        return d
    except OSError:
        d = Path(tempfile.gettempdir()) / "re-workbench-carved" / (path.name + ".extracted")
        d.mkdir(parents=True, exist_ok=True)
        return d


def _decompressor(kind: str):
    if kind == "gzip":
        return zlib.decompressobj(wbits=31)
    if kind == "zlib":
        return zlib.decompressobj()
    if kind in ("xz", "lzma"):
        return lzma.LZMADecompressor(format=lzma.FORMAT_AUTO)
    if kind == "bzip2":
        return bz2.BZ2Decompressor()
    raise ValueError(kind)


def _decompress_to(data, offset: int, end: int, kind: str, dest: Path) -> dict[str, Any]:
    dec = _decompressor(kind)
    written = 0
    consumed = offset
    sha = hashlib.sha256()
    head = b""
    note = None
    with open(dest, "wb") as fh:
        pos = offset
        while pos < end:
            chunk = bytes(data[pos : min(end, pos + (1 << 20))])
            pos += len(chunk)
            try:
                buf = dec.decompress(chunk)
            except (zlib.error, lzma.LZMAError, OSError, EOFError) as e:
                note = f"stream error after {written} bytes: {e}"
                break
            if buf:
                if written + len(buf) > MAX_DECOMPRESSED:
                    note = f"stopped at the {MAX_DECOMPRESSED}-byte output cap"
                    break
                fh.write(buf)
                sha.update(buf)
                if len(head) < 64:
                    head += buf[: 64 - len(head)]
                written += len(buf)
            if getattr(dec, "eof", False):
                consumed = pos - len(getattr(dec, "unused_data", b""))
                break
        else:
            consumed = pos
        if not getattr(dec, "eof", False) and note is None:
            tail = getattr(dec, "flush", None)
            if tail:
                buf = tail()
                fh.write(buf)
                sha.update(buf)
                written += len(buf)
            note = "input ended before the end-of-stream marker (truncated stream?)"
    out: dict[str, Any] = {
        "path": str(dest),
        "size": written,
        "sha256": sha.hexdigest(),
        "compressed_size": max(0, consumed - offset),
    }
    if note:
        out["note"] = note
    if head:
        inner = _signature_at(head + b"\x00" * 0x500, 0, len(head))
        if inner:
            out["looks_like"] = inner["type"]
    return out


def carve(
    path: str,
    offset: int,
    size: int = 0,
    out_dir: str = "",
    decompress: bool = True,
) -> dict:
    """Write `size` bytes at `offset` to a file; decompress if it is a stream.

    With size=0 the length comes from the object's own header when the format
    carries one (squashfs, cramfs, ext, uImage, device tree, TRX), otherwise
    the carve runs to end of file — safe for compressed streams, which stop at
    their own end marker.
    """
    src = Path(path)
    with _mapped(path) as data:
        total = len(data)
        offset = int(offset)
        if not 0 <= offset < total:
            raise ValueError(f"offset {offset} is outside the file (size {total})")
        sig = _signature_at(data, offset, total)
        kind = sig["type"] if sig else "raw"
        size_source = "argument"
        if size <= 0:
            if sig and sig.get("size"):
                size, size_source = int(sig["size"]), f"{kind} header"
            else:
                size, size_source = total - offset, "to end of file"
        end = min(total, offset + int(size))

        dest_dir = _out_dir(src, out_dir)
        ext = {"squashfs": "sqsh", "squashfs-be": "sqsh", "device-tree": "dtb", "gzip": "gz",
               "bzip2": "bz2", "raw": "bin"}.get(kind, kind)
        dest = dest_dir / f"{offset:#x}.{ext}"
        sha = hashlib.sha256()
        with open(dest, "wb") as fh:
            for pos in range(offset, end, 1 << 20):
                chunk = data[pos : min(end, pos + (1 << 20))]
                fh.write(chunk)
                sha.update(chunk)

        result: dict[str, Any] = {
            "source": str(src.resolve()),
            "offset": offset,
            "hex_offset": hex(offset),
            "detected": sig or {"type": "raw"},
            "carved": {"path": str(dest), "size": end - offset, "sha256": sha.hexdigest(),
                       "size_from": size_source},
        }

        if decompress and kind in _DECOMPRESSIBLE:
            result["decompressed"] = _decompress_to(
                data, offset, end, kind, dest_dir / f"{offset:#x}.{ext}.out"
            )
        elif kind == "uImage" and sig:
            result["hint"] = (
                f"payload starts at {sig['payload_offset']:#x} "
                f"({sig['compression']}); carve that offset to decompress it"
            )

        tools = _FS_TOOLS.get(kind, []) if kind != "raw" else []
        if tools or kind not in _DECOMPRESSIBLE:
            available = [
                cmd.format(out=dest)
                for tool, cmd in tools + _GENERIC_TOOLS
                if shutil.which(tool)
            ]
            if tools and not available:
                result["extract_hint"] = (
                    f"no extractor for {kind} on PATH; install one of: "
                    + ", ".join(t for t, _ in tools + _GENERIC_TOOLS)
                )
            elif available and kind != "raw":
                result["extract_commands"] = available[:3]
        return result


# --------------------------------------------------------------------------
# Crypto constants
# --------------------------------------------------------------------------


def _words(*ws: int, width: int = 4) -> tuple[bytes, bytes]:
    fmt = {4: "I", 8: "Q"}[width] * len(ws)
    return struct.pack("<" + fmt, *ws), struct.pack(">" + fmt, *ws)


def _crypto_table() -> list[tuple[str, bytes, str]]:
    t: list[tuple[str, bytes, str]] = [
        ("AES S-box", bytes.fromhex("637c777bf26b6fc53001672bfed7ab76"), ""),
        ("AES inverse S-box", bytes.fromhex("52096ad53036a538bf40a39e81f3d7fb"), ""),
        ("SM4 S-box", bytes.fromhex("d690e9fecce13db716b614c228fb2c05"), ""),
        ("DES SP-box / S1", bytes.fromhex("0e040d01020f0b08030a060c05090007"), ""),
        ("ChaCha/Salsa20 sigma", b"expand 32-byte k", ""),
        ("ChaCha/Salsa20 tau", b"expand 16-byte k", ""),
        ("Base64 alphabet", b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/", ""),
        ("Base64url alphabet", b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_", ""),
        ("Base32 alphabet", b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", ""),
        ("bcrypt magic", b"OrpheanBeholderScryDoubt", ""),
        ("NIST P-256 prime", bytes.fromhex(
            "ffffffff00000001000000000000000000000000ffffffffffffffffffffffff"), "be"),
    ]
    for name, ws, width in [
        ("AES Te0 table", (0xC66363A5, 0xF87C7C84, 0xEE777799), 4),
        ("AES Td0 table", (0x51F4A750, 0x7E416553, 0x1A17A4C3), 4),
        ("SHA-256 K", (0x428A2F98, 0x71374491, 0xB5C0FBCF), 4),
        ("SHA-256 IV", (0x6A09E667, 0xBB67AE85, 0x3C6EF372), 4),
        ("SHA-512 K", (0x428A2F98D728AE22, 0x7137449123EF65CD), 8),
        ("SHA-1/MD5 IV", (0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476), 4),
        ("MD5 T table", (0xD76AA478, 0xE8C7B756, 0x242070DB), 4),
        ("CRC-32 table", (0x00000000, 0x77073096, 0xEE0E612C, 0x990951BA), 4),
        ("CRC-32C table", (0x00000000, 0xF26B8303, 0xE13B70F7), 4),
        ("Blowfish P-array", (0x243F6A88, 0x85A308D3, 0x13198A2E), 4),
        ("Blowfish S-box", (0xD1310BA6, 0x98DFB5AC, 0x2FFD72DB), 4),
        ("SM3 IV", (0x7380166F, 0x4914B2B9, 0x172442D7), 4),
        ("BLAKE2s/SHA-256 IV tail", (0x510E527F, 0x9B05688C, 0x1F83D9AB), 4),
        ("Poly1305/Curve25519 clamp", (0x0FFFFFFC0FFFFFFF,), 8),
    ]:
        le, be = _words(*ws, width=width)
        t.append((name, le, "le"))
        if be != le:
            t.append((name, be, "be"))
    # Weak single-word constants: real, but also appear by chance and in
    # unrelated code, so they are reported under their own flag.
    for name, w in [("TEA/XTEA delta (also golden-ratio hashing)", 0x9E3779B9),
                    ("CRC-32 polynomial", 0xEDB88320),
                    ("MurmurHash3 c1", 0xCC9E2D51)]:
        le, be = _words(w)
        t.append((name + " [weak]", le, "le"))
        t.append((name + " [weak]", be, "be"))
    return t


_CRYPTO = _crypto_table()


def find_crypto(path: str, max_per_constant: int = 4) -> dict:
    """Locate well-known cryptographic constants by byte signature."""
    found: list[dict[str, Any]] = []
    with _mapped(path) as data:
        for name, needle, endian in _CRYPTO:
            offsets = []
            start = 0
            total = 0
            while True:
                idx = data.find(needle, start)
                if idx < 0:
                    break
                total += 1
                if len(offsets) < max_per_constant:
                    offsets.append(idx)
                start = idx + 1
            if total:
                entry: dict[str, Any] = {
                    "constant": name,
                    "count": total,
                    "offsets": [hex(o) for o in offsets],
                }
                if endian:
                    entry["endian"] = endian
                found.append(entry)
    strong = [f for f in found if "[weak]" not in f["constant"]]
    return {
        "path": str(Path(path).resolve()),
        "algorithms": sorted({f["constant"].split(" ")[0] for f in strong}),
        "hits": found,
        "note": (
            "Offsets are FILE offsets. A table proves the algorithm is linked "
            "in, not that it is used on the data you care about: resolve the "
            "offset to an address and follow xrefs to the code that reads it. "
            "No hit does not mean no crypto (tables can be generated at run "
            "time or the code can use CPU instructions)."
        ),
    }


# --------------------------------------------------------------------------
# Hexdump
# --------------------------------------------------------------------------


def format_hexdump(blob: bytes, base: int = 0) -> str:
    lines = []
    for i in range(0, len(blob), 16):
        row = blob[i : i + 16]
        hexpart = " ".join(f"{b:02x}" for b in row)
        text = "".join(chr(b) if 0x20 <= b < 0x7F else "." for b in row)
        lines.append(f"{base + i:08x}  {hexpart:<47}  {text}")
    return "\n".join(lines)


def hexdump(path: str, offset: int = 0, length: int = 256) -> dict:
    length = max(1, min(int(length), 4096))
    with _mapped(path) as data:
        total = len(data)
        offset = int(offset)
        if not 0 <= offset < max(total, 1):
            raise ValueError(f"offset {offset} is outside the file (size {total})")
        blob = bytes(data[offset : offset + length])
        sig = _signature_at(data, offset, total)
    out: dict[str, Any] = {"offset": offset, "length": len(blob), "file_size": total,
                           "hexdump": format_hexdump(blob, offset)}
    if sig:
        out["detected"] = sig
    return out


# --------------------------------------------------------------------------
# Self-check
# --------------------------------------------------------------------------


def _selfcheck() -> None:
    """Synthesize a blob: low-entropy header, a squashfs magic, a random
    (high-entropy) region, and a known string. Assert we detect each."""
    import gzip

    blob = bytearray(b"\x00" * 4096)  # low-entropy header
    sq = bytearray(96)
    sq[0:4] = b"hsqs"
    struct.pack_into("<H", sq, 20, 4)  # xz
    struct.pack_into("<HH", sq, 28, 4, 0)
    struct.pack_into("<Q", sq, 40, 96)
    blob += sq
    blob += os.urandom(8192)  # high-entropy region
    blob += b"admin:password123" + b"\x00" * 8
    gz_at = len(blob)
    blob += gzip.compress(b"hello from the carved stream " * 20) + b"TRAILING"

    with tempfile.TemporaryDirectory() as tmp:
        f = Path(tmp) / "rewb_selfcheck.bin"
        f.write_bytes(blob)
        s = scan(str(f))
        types = {h["type"] for h in s["signature_hits"]}
        assert "squashfs" in types, f"squashfs not found: {types}"
        assert s["high_entropy_regions"], "high-entropy region missed"
        st = extract_strings(str(f), min_len=6, pattern="password")
        assert st["count"] == 1 and "admin:password123" in st["strings"][0]["s"], st
        c = carve(str(f), gz_at)
        assert c["decompressed"]["size"] == 29 * 20, c
    print("firmware selfcheck OK")


if __name__ == "__main__":
    _selfcheck()

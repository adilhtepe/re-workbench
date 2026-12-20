"""Static baseband-image parsing — no emulator, no Docker, instant.

Everything here reads a modem image with pure Python so the fast triage tools
answer "what is this image, which SoC, what is inside it" before anyone boots
FirmWire (which needs the Docker image, a JVM-sized memory budget and minutes).

Two container formats are understood:

  * Samsung Shannon ``TOC`` — a 0x20-byte-per-entry table of contents naming the
    firmware sections (BOOT, MAIN, VSS, NV, ...), each with a file offset, a
    guest load address and a size. The parser mirrors FirmWire's own
    ``firmwire/vendor/shannon/TOCFile.py`` and SoC-guess regexes so the results
    line up with what a real boot would resolve.
  * MediaTek ``md1rom`` — detected by its 32-bit magic. Full section walking
    needs FirmWire's loader, so static parsing reports the vendor and leaves the
    detail to a boot.

Shannon ``modem.bin`` is often shipped LZ4-framed or tar-wrapped; those are
detected and, when the ``lz4`` module or CLI is around, transparently
decompressed, otherwise reported so the caller can point at the raw image.
"""

from __future__ import annotations

import math
import re
import struct
import subprocess
import tempfile
from pathlib import Path
from typing import Any

# --------------------------------------------------------------------------
# SoC registry — mirrors firmwire/vendor/shannon/{lte,nr}/soc/__init__.py.
# Kept here so detect_soc() can say whether FirmWire actually supports the
# image without importing the (avatar2/panda-heavy) firmwire package.
# --------------------------------------------------------------------------
SHANNON_CORTEX_R_SOC = [
    "S318AP", "S335AP", "S337AP", "S353AP", "S355AP", "S360AP", "S5000AP",
]
SHANNON_CORTEX_A_SOC = ["S5123", "S5123AP"]
SHANNON_SOCS = SHANNON_CORTEX_R_SOC + SHANNON_CORTEX_A_SOC

TOC_MAGIC = b"TOC\x00"
MTK_MAGIC = 0x58881688
MTK_MAGIC2 = 0x58891689
LZ4_FRAME_MAGIC = b"\x04\x22\x4d\x18"
ENTRY_SIZE = 0x20


class ModemParseError(Exception):
    pass


# --------------------------------------------------------------------------
# Decompression / vendor sniffing
# --------------------------------------------------------------------------
def _looks_like_tar(head: bytes, full: bytes) -> bool:
    # ustar magic lives at offset 257 of the first block.
    return len(full) > 0x108 and full[0x101:0x106] == b"ustar"


def resolve_image(path: str) -> tuple[bytes, str, dict[str, Any]]:
    """Return (raw_bytes, container, info) for a modem file.

    ``container`` is one of ``raw``, ``lz4`` or ``tar`` and says how the bytes
    reached us. For lz4/tar we try a best-effort transparent decompression so
    static parsing still works on a shipped ``modem.bin``; if that is not
    possible the original bytes come back with ``info['decompressed'] = False``
    and the caller reports the image as still-compressed.
    """
    raw = Path(path).read_bytes()
    info: dict[str, Any] = {"decompressed": True, "stored_size": len(raw)}

    if raw[:4] == LZ4_FRAME_MAGIC:
        data = _try_lz4(raw, path)
        if data is None:
            info["decompressed"] = False
            return raw, "lz4", info
        info["decompressed_size"] = len(data)
        return data, "lz4", info

    if _looks_like_tar(raw[:8], raw):
        data = _try_tar(path)
        if data is None:
            info["decompressed"] = False
            return raw, "tar", info
        info["decompressed_size"] = len(data)
        return data, "tar", info

    return raw, "raw", info


def _try_lz4(raw: bytes, path: str) -> bytes | None:
    try:
        import lz4.frame  # type: ignore

        return lz4.frame.decompress(raw)
    except Exception:
        pass
    # Fall back to the CLI if the module is not in this interpreter.
    try:
        out = subprocess.run(
            ["lz4", "-d", "-c", path],
            capture_output=True, timeout=120, check=True,
        )
        return out.stdout
    except Exception:
        return None


def _try_tar(path: str) -> bytes | None:
    """Pull the largest member out of a Samsung CP tar (the modem image)."""
    import tarfile

    try:
        with tarfile.open(path) as tf:
            members = [m for m in tf.getmembers() if m.isfile()]
            if not members:
                return None
            biggest = max(members, key=lambda m: m.size)
            fh = tf.extractfile(biggest)
            return fh.read() if fh else None
    except Exception:
        return None


def detect_vendor(data: bytes) -> str | None:
    """Name the baseband vendor from the (decompressed) image bytes."""
    if data[:4] == TOC_MAGIC:
        return "shannon"
    if len(data) >= 4 and struct.unpack_from("<I", data, 0)[0] in (MTK_MAGIC, MTK_MAGIC2):
        return "mtk"
    # MTK magic also appears a few bytes in on some md1rom variants.
    if len(data) >= 0x18:
        for off in (0, 4, 0x14):
            if struct.unpack_from("<I", data, off)[0] in (MTK_MAGIC, MTK_MAGIC2):
                return "mtk"
    return None


# --------------------------------------------------------------------------
# Shannon TOC
# --------------------------------------------------------------------------
class TOCEntry:
    __slots__ = ("name", "offset", "load_address", "size", "crc", "id", "meta_section")

    def __init__(self, blob: bytes):
        if len(blob) != ENTRY_SIZE:
            raise ModemParseError("short TOC entry")
        self.name = blob[:12].rstrip(b"\x00").decode("ascii", "ignore")
        self.offset, self.load_address, self.size, self.crc, self.id = struct.unpack(
            "<iiiii", blob[12:32]
        )
        # A zero offset/load with a name other than BOOT is just a memory-map
        # placeholder (e.g. NV), not real file-backed data — same rule FirmWire
        # applies in TOCFile._parse.
        self.meta_section = (self.offset == 0 or self.load_address == 0) and self.name != "BOOT"

    def as_dict(self, data: bytes | None = None) -> dict[str, Any]:
        d: dict[str, Any] = {
            "name": self.name,
            "offset": self.offset,
            "load_address": self.load_address,
            "size": self.size,
            "crc": self.crc & 0xFFFFFFFF,
            "id": self.id,
            "meta": self.meta_section,
        }
        if data is not None and not self.meta_section and self.size > 0:
            chunk = data[self.offset : self.offset + self.size]
            if chunk:
                d["entropy"] = round(entropy(chunk), 3)
        return d


def parse_shannon(data: bytes) -> list[TOCEntry]:
    """Parse the Shannon table of contents. Raises ModemParseError if absent."""
    if data[:4] != TOC_MAGIC:
        raise ModemParseError("not a Shannon TOC image (bad magic)")
    header = TOCEntry(data[:ENTRY_SIZE])
    toc_size = header.size
    entries: list[TOCEntry] = []
    seen: set[str] = set()
    pos = ENTRY_SIZE
    while pos + ENTRY_SIZE <= min(toc_size, len(data)):
        entry = TOCEntry(data[pos : pos + ENTRY_SIZE])
        if not entry.name:
            break
        if entry.name in seen:
            raise ModemParseError("duplicate TOC entry name: %s" % entry.name)
        seen.add(entry.name)
        entries.append(entry)
        pos += ENTRY_SIZE
    if not entries:
        raise ModemParseError("TOC header present but no entries decoded")
    return entries


# FirmWire's three-tier SoC-version regex (guess_soc_version), most specific
# first. Applied to the MAIN section's bytes.
_SOC_RES = [
    re.compile(rb"(?P<SOC>[S][0-9]{3,}(AP)?).{,10}(?P<date>[0-9]{8})[^\x00]*", re.M | re.S),
    re.compile(rb"(?P<SOC>[S][0-9]{4,}(AP)?).{,30}(?P<date>[0-9]{6}).{,10}[^\x00]*", re.M | re.S),
    re.compile(rb"(?P<SOC>[S][0-9]{3,}(AP)?).{,10}[^\x00]*", re.M | re.S),
    re.compile(rb"\x00(?P<SOC>[S][0-9]{3,}(AP)?).{,10}[^\x00]*", re.M | re.S),
]


def guess_soc(main_data: bytes) -> dict[str, Any] | None:
    """Return {soc, date, banner} guessed from a MAIN section, or None.

    Only the first few MB of MAIN carries the version banner; bounding the
    search keeps a 40 MB section from costing a full regex sweep.
    """
    window = main_data[: 0x400000]
    for rx in _SOC_RES:
        m = rx.search(window)
        if not m:
            continue
        soc = m.group("SOC").decode("ascii", "ignore")
        groups = m.groupdict()
        date = None
        if groups.get("date"):
            try:
                date = int(groups["date"].decode())
            except Exception:
                date = None
        banner = m.group()[:64].split(b"\x00")[0].decode("ascii", "ignore")
        return {"soc": soc, "date": date, "banner": banner}
    return None


def soc_arch(soc: str) -> str | None:
    if soc in SHANNON_CORTEX_A_SOC:
        return "ARM Cortex-A78 (5G/NR)"
    if soc in SHANNON_CORTEX_R_SOC:
        return "ARM Cortex-R7 (LTE)"
    return None


# --------------------------------------------------------------------------
# Shared helpers
# --------------------------------------------------------------------------
def entropy(data: bytes) -> float:
    """Shannon entropy in bits/byte (0..8). Sampled for very large sections."""
    if not data:
        return 0.0
    if len(data) > (8 << 20):
        step = len(data) // (8 << 20) + 1
        data = data[::step]
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    total = len(data)
    acc = 0.0
    for c in counts:
        if c:
            p = c / total
            acc -= p * math.log2(p)
    return acc


_PRINTABLE = bytes(range(0x20, 0x7F)) + b"\t"

_INTERESTING = re.compile(
    r"(?i)("
    r"[A-Z]:\\|/[a-z]{2,}/|\.(c|cpp|h|S|py|bin|elf)\b|"          # paths/files
    r"version|v\d+\.\d+|build|compiled|20\d{6}|"                  # versions/dates
    r"assert|panic|fatal|error|fail|exception|crash|"            # diagnostics
    r"task|queue|mailbox|sem|mutex|SAP|NAS|RRC|EMM|ESM|GMM|MM|"  # baseband terms
    r"LTE|GSM|UMTS|WCDMA|5G|NR|SIM|USIM|IMEI|IMSI|"              # cellular
    r"http|://|secret|key|cert|debug"
    r")"
)


def iter_strings(data: bytes, minlen: int = 5):
    """Yield (offset, text) for printable ASCII runs of >= minlen."""
    run = bytearray()
    start = 0
    for i, b in enumerate(data):
        if b in _PRINTABLE:
            if not run:
                start = i
            run.append(b)
        else:
            if len(run) >= minlen:
                yield start, run.decode("ascii", "ignore")
            run = bytearray()
    if len(run) >= minlen:
        yield start, run.decode("ascii", "ignore")


def filter_strings(data: bytes, *, minlen: int, kind: str, pattern: str | None):
    rx = re.compile(pattern) if pattern else None
    for off, text in iter_strings(data, minlen):
        if rx is not None:
            if rx.search(text):
                yield off, text
        elif kind == "interesting":
            if _INTERESTING.search(text):
                yield off, text
        else:
            yield off, text

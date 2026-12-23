"""re-workbench MCP server.

Three tiers of tools:
  * Fast triage (lief + pure Python) — no JVM, instant. Format/arch/hardening,
    strings, firmware signature + entropy scan, carving, crypto constants.
  * Deep analysis (Ghidra via PyGhidra) — one JVM, analyzed programs persisted
    per file hash. Listings, decompilation with context, xrefs, call graph,
    memory search, and edits (names, prototypes, comments) that are saved.
  * Optional ranking (local decision model) — orders a candidate list by one
    question. Off by default; ordering only. See decisions.py.

Design rules that shape every tool here:
  * Results are text built for a model to read: TSV for listings, raw pseudo-C
    for code, compact JSON for records. FastMCP's default (indent=2 JSON plus a
    duplicate structuredContent copy) costs roughly 2-5x the tokens.
  * Every listing is paged and reports its total, so nothing is silently cut.
  * Tool bodies run on worker threads; the event loop stays free, so a long
    analysis never stalls the protocol.
  * Nothing but JSON-RPC reaches the real stdout (see main()).
"""

from __future__ import annotations

import atexit
import functools
import hashlib
import inspect
import json
import math
import os
import re
import sys
from contextlib import contextmanager
from pathlib import Path
from typing import Any

import anyio
from mcp.server.fastmcp import FastMCP
from mcp.types import ToolAnnotations

from . import __version__, decisions, firmware, ghidra_session, mobile

INSTRUCTIONS = """\
Reverse-engineering workbench: binary triage, firmware unpacking, Ghidra \
decompilation. Work cheapest-first; every step narrows the next.

1. triage(path) — instant: format, arch, hardening, hashes, imports grouped by \
capability. If it is not an executable: scan_firmware(path), then carve(path, \
offset) on the hits. For an APK, AAB or IPA: mobile_triage(path), then \
mobile_manifest, mobile_unpack, mobile_scan; analyze() the native libraries.
2. list_strings(path, kind="interesting") or pattern=<regex> — never dump all \
strings. find_crypto(path) names the algorithms linked in.
3. analyze(path) — boots Ghidra and auto-analyzes (first time: 10 s to minutes; \
later sessions reopen the saved analysis in seconds). If it answers \
"analyzing", call it again to keep waiting.
4. Pick targets with list_functions(sort="xrefs"|"size"), list_imports, \
search_strings (string -> the functions that use it), xrefs, callgraph.
5. decompile only the few functions that matter; it returns callers, callees \
and referenced strings with the code.
6. Record what you learn with rename_function / rename_variable / \
set_prototype / set_comment: later decompilations read in your names, and the \
edits are saved for future sessions.

Conventions: `path` is an absolute path to the file. Addresses are hex \
(0x401000 or 00401000); a function argument takes a name or an address. \
Listings are tab-separated with a first line that reports the total and the \
next offset. Tier-1 tools (triage, list_strings, scan_firmware, carve, \
find_crypto, hexdump) need no Ghidra. mobile_manifest, mobile_resources and \
mobile_unpack(decompile=True) need the Docker image from docker/mobile.\
"""

mcp = FastMCP("re-workbench", instructions=INSTRUCTIONS)

#: What replaces a non-finite float on its way out. The decision client already
#: refuses NaN/Infinity as a score, but one is cheap to produce elsewhere (a
#: ratio over zero, a value read straight from a reply) and a single one makes
#: the whole tool result unparseable for a strict JSON client.
_NOT_A_NUMBER = None


def _strict(obj: Any) -> Any:
    """Replace every non-finite float so the result is valid JSON.

    `json.dumps` defaults to allow_nan=True and emits the bare literals `NaN`,
    `Infinity` and `-Infinity`, which are not JSON: measured, one NaN in a batch
    made the whole tool output fail a strict reparse with "bare NaN".
    """
    if isinstance(obj, float):
        return obj if math.isfinite(obj) else _NOT_A_NUMBER
    if isinstance(obj, dict):
        return {key: _strict(value) for key, value in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [_strict(value) for value in obj]
    return obj


def _j(obj: Any) -> str:
    # Compact separators: the reader is a model, and indent=2 costs about a
    # third more tokens for the same data. allow_nan=False turns a missed
    # non-finite value into a loud error here rather than into a quietly
    # unparseable tool result at the client.
    return json.dumps(
        _strict(obj), separators=(",", ":"), default=str, allow_nan=False,
        ensure_ascii=False,
    )


def _score_sort_key(candidate: dict[str, Any]) -> tuple[bool, float, int]:
    """Sort key that is safe against a score that is not a number.

    A NaN comparator is not transitive, so sorting on a raw score moves the
    CORRECTLY scored items of the batch out of order too: measured ranks from
    one such batch were 0.28, nan, 0.30, nan, 0.21, 0.32. Anything that is not
    a finite number sorts after everything that is, and ties fall back to the
    deterministic rank.
    """
    score = candidate.get("score")
    if (
        isinstance(score, bool)
        or not isinstance(score, (int, float))
        or not math.isfinite(float(score))
    ):
        return (True, 0.0, candidate["deterministic_rank"])
    return (False, -float(score), candidate["deterministic_rank"])


def _apply_ranks(
    selected: list[dict[str, Any]], ranked_by_score: bool
) -> tuple[int, int]:
    """Number the ranked items 1..N and leave the unscored ones rank null.

    An item that was never asked about must not get a rank number at the bottom
    of a score-ordered list: to a reader that is indistinguishable from "the
    model ranked it last". Returns (ranked, unscored).
    """
    position = 0
    unscored = 0
    for candidate in selected:
        if ranked_by_score and candidate.get("score") is None:
            candidate["rank"] = None
            candidate["rank_note"] = (
                "not scored, so not ranked: this item was never asked about, "
                "which is not the same as scoring low"
            )
            unscored += 1
            continue
        position += 1
        candidate["rank"] = position
    return position, unscored


# --------------------------------------------------------------------------
# Tier 1 — fast triage (no JVM)


def _clip(text: str, width: int) -> str:
    text = text.replace("\t", "\\t").replace("\n", "\\n").replace("\r", "\\r")
    return text if len(text) <= width else text[: width - 1] + "…"


def _table(head: str, columns: list[str], rows: list[tuple]) -> str:
    """A TSV listing: one summary line, one header line, one line per row."""
    lines = ["# " + head, "\t".join(columns)]
    lines.extend("\t".join(str(c) for c in row) for row in rows)
    return "\n".join(lines)


def _page(total: int, offset: int, shown: int, noun: str) -> str:
    if total == 0:
        return f"0 {noun}"
    if shown == 0:
        return f"0 of {total} {noun} (offset {offset} is past the end)"
    text = f"{noun} {offset + 1}-{offset + shown} of {total}"
    if offset + shown < total:
        text += f"; more: offset={offset + shown}"
    return text


def _safe(fn, *args, **kwargs) -> str:
    """Run a tool body; turn any failure into a message the caller can act on."""
    try:
        return fn(*args, **kwargs)
    except ghidra_session.AnalysisPending as e:
        return _j({"status": "analyzing", "message": str(e)})
    except FileNotFoundError as e:
        return _j({"error": str(e), "hint": "pass an absolute path to an existing file"})
    except Exception as e:  # a tool must never take the transport down
        return _j({"error": f"{type(e).__name__}: {e}"})


def tool(title: str, *, read_only: bool = True, idempotent: bool = True):
    """Register a synchronous tool body as an MCP tool.

    The body runs on a worker thread (a sync tool would otherwise block the
    event loop for the whole of a Ghidra analysis), returns plain text with no
    duplicated structuredContent, and carries the annotations a host uses to
    decide what may run without a prompt or in parallel. The undecorated
    function stays importable and callable for tests.
    """

    def register(fn):
        @functools.wraps(fn)
        async def runner(*args, **kwargs):
            return await anyio.to_thread.run_sync(
                functools.partial(_safe, fn, *args, **kwargs)
            )

        mcp.add_tool(
            runner,
            name=fn.__name__,
            title=title,
            description=inspect.cleandoc(fn.__doc__ or ""),
            annotations=ToolAnnotations(
                title=title,
                readOnlyHint=read_only,
                destructiveHint=False,
                idempotentHint=idempotent,
                openWorldHint=False,
            ),
            structured_output=False,
        )
        return fn

    return register


def _existing(path: str) -> str:
    p = Path(path).expanduser().resolve()
    if not p.is_file():
        raise FileNotFoundError(f"file not found: {p}")
    return str(p)


# --------------------------------------------------------------------------
# Tier 1 — fast triage (no JVM)
# --------------------------------------------------------------------------

#: Import-name patterns -> what their presence implies. Applied to the import
#: table so triage answers "what can this binary do" without listing 400 names.
_CAPABILITIES: list[tuple[str, str]] = [
    ("network", r"^(socket|connect|bind|listen|accept4?|recv(from|msg)?|send(to|msg)?|getaddrinfo|gethostbyname.*|inet_.*|WSA.*|Internet(Open|Connect|Read|Write).*|Http(Send|Open|Query).*|WinHttp.*|URLDownload.*|curl_.*|SSL_(connect|read|write|accept|new)|BIO_new_(connect|socket)|DnsQuery.*)$"),
    ("crypto", r"^(Crypt[A-Z].*|BCrypt.*|NCrypt.*|EVP_(Encrypt|Decrypt|Digest|Cipher|PKEY_(en|de)crypt|Sign|Verify).*|AES_.*|DES_.*|RSA_.*|SHA\d*_.*|MD5_?.*|HMAC.*|RAND_bytes|mbedtls_.*|wc_.*|gcry_.*|crypto_(box|secretbox|sign|aead).*)$"),
    ("process", r"^(CreateProcess.*|ShellExecute.*|WinExec|system|popen|exec[lv]p?e?|fork|vfork|posix_spawnp?|CreateThread|pthread_create|TerminateProcess|OpenProcess)$"),
    ("injection", r"^(VirtualAllocEx|VirtualProtect(Ex)?|WriteProcessMemory|ReadProcessMemory|CreateRemoteThread(Ex)?|(Nt|Zw)UnmapViewOfSection|QueueUserAPC|SetWindowsHookEx.*|SetThreadContext|ptrace|mprotect|process_vm_writev)$"),
    ("persistence", r"^(Reg(Set|Create)(Key|Value).*|CreateService.*|StartService.*|OpenSCManager.*|SHGetSpecialFolder.*|SHGetFolderPath.*)$"),
    ("anti-debug", r"^(IsDebuggerPresent|CheckRemoteDebuggerPresent|NtQueryInformationProcess|OutputDebugString.*|NtSetInformationThread|ptrace)$"),
    ("dynamic-loading", r"^(LoadLibrary.*|GetProcAddress|LdrLoadDll|dlopen|dlsym|dlvsym)$"),
    ("filesystem", r"^(CreateFile.*|WriteFile|ReadFile|DeleteFile.*|CopyFile.*|MoveFile.*|FindFirstFile.*|fopen(64)?|open(at)?(64)?|unlink(at)?|remove|rename|opendir|readdir(64)?|mmap(64)?)$"),
    ("unsafe-libc", r"^(strcpy|strcat|sprintf|vsprintf|gets|scanf|sscanf|stpcpy)$"),
    ("privilege", r"^(AdjustTokenPrivileges|OpenProcessToken|LookupPrivilegeValue.*|ImpersonateLoggedOnUser|setuid|setgid|setreuid|setresuid|capset|chroot)$"),
    ("input-capture", r"^(GetAsyncKeyState|GetKeyState|GetForegroundWindow|GetClipboardData|BitBlt|SetWindowsHookEx.*)$"),
]


def _capabilities(names: list[str]) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for cap, pattern in _CAPABILITIES:
        rx = re.compile(pattern)
        hits = sorted({n for n in names if rx.search(n)})
        if hits:
            out[cap] = hits[:12] + ([f"(+{len(hits) - 12} more)"] if len(hits) > 12 else [])
    return out


def _file_hashes(path: str) -> dict[str, str]:
    md5, sha1, sha256 = hashlib.md5(), hashlib.sha1(), hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            md5.update(chunk)
            sha1.update(chunk)
            sha256.update(chunk)
    return {"md5": md5.hexdigest(), "sha1": sha1.hexdigest(), "sha256": sha256.hexdigest()}


def _enum(value: Any) -> str:
    return str(value).split(".")[-1]


def _hardening(lief, b, fmt: str, imports: list[str]) -> dict[str, Any]:
    """Exploit mitigations, each probed separately so one lief API change
    costs one field rather than the whole block."""
    out: dict[str, Any] = {}

    def probe(key: str, fn) -> None:
        try:
            out[key] = fn()
        except Exception:
            pass

    probe("nx", lambda: bool(b.has_nx))
    probe("pie", lambda: bool(b.is_pie))
    if fmt == "ELF":
        out["stack_canary"] = any(n.startswith("__stack_chk") for n in imports)
        out["fortify"] = any(n.endswith("_chk") and not n.startswith("__stack") for n in imports)

        def relro() -> str:
            types = {_enum(s.type) for s in b.segments}
            if "GNU_RELRO" not in types:
                return "none"
            tags = set()
            for e in b.dynamic_entries:
                tags.add(_enum(e.tag))
                if _enum(e.tag) in ("FLAGS", "FLAGS_1"):
                    tags.add(str(e))
            now = "BIND_NOW" in tags or any("NOW" in t for t in tags)
            return "full" if now else "partial"

        probe("relro", relro)
        probe("stripped", lambda: not any(_enum(s.type) == "SYMTAB" for s in b.sections))
        probe("interpreter", lambda: b.interpreter or None)
    elif fmt == "PE":
        try:
            flags = int(b.optional_header.dll_characteristics)
            out["aslr"] = bool(flags & 0x0040)
            out["high_entropy_va"] = bool(flags & 0x0020)
            out["nx"] = bool(flags & 0x0100)
            out["cfg"] = bool(flags & 0x4000)
        except Exception:
            pass
        probe("signed", lambda: bool(b.has_signatures))
        probe("imphash", lambda: lief.PE.get_imphash(b))
        probe("timestamp", lambda: int(b.header.time_date_stamps))
        probe("subsystem", lambda: _enum(b.optional_header.subsystem))
        probe("overlay_bytes", lambda: len(b.overlay))
    return out


@tool("Triage a binary")
def triage(path: str, all_imports: bool = False) -> str:
    """Fast static triage of an executable WITHOUT Ghidra — run this first on
    any unknown file. Returns format (PE/ELF/Mach-O), architecture, entry
    point, hashes (md5/sha1/sha256, imphash for PE), sections with entropy,
    exploit mitigations (NX, PIE/ASLR, RELRO, canary, CFG, signature), packer
    indicators, linked libraries, and the import table grouped by capability
    (network, crypto, process, injection, persistence, anti-debug, ...).
    all_imports=True adds the complete import list. For a file that is not an
    executable (firmware image, raw blob) it says so: use scan_firmware."""
    import lief

    p = _existing(path)
    size = Path(p).stat().st_size
    out: dict[str, Any] = {"path": p, "size": size, **_file_hashes(p)}
    kind = mobile.classify(p)
    if kind:
        out["format"] = kind
        out["hint"] = "Mobile app package: use mobile_triage(path)."
        return _j(out)
    b = lief.parse(p)
    if b is None:
        out["format"] = "unknown/raw"
        out["hint"] = (
            "Not a recognized executable. For a firmware image or blob use "
            "scan_firmware(path); to load raw code in Ghidra pass language= "
            "and base_address= to analyze."
        )
        return _j(out)

    fmt = _enum(b.format)
    out["format"] = fmt
    for key, getter in (
        ("architecture", lambda: _enum(b.abstract.header.architecture)),
        ("bits", lambda: 64 if b.abstract.header.is_64 else 32),
        ("endianness", lambda: _enum(b.abstract.header.endianness).lower()),
        ("file_type", lambda: _enum(b.header.file_type)),
        ("entrypoint", lambda: hex(b.entrypoint)),
        ("image_base", lambda: hex(b.imagebase)),
    ):
        try:
            out[key] = getter()
        except Exception:
            pass

    sections = []
    try:
        for s in b.sections:
            if not s.size:
                continue
            sections.append(
                {"name": s.name, "size": s.size, "vaddr": hex(s.virtual_address),
                 "entropy": round(getattr(s, "entropy", 0.0), 2)}
            )
    except Exception:
        pass
    out["sections"] = sections

    imports: list[str] = []
    try:
        imports = [str(f.name) for f in b.imported_functions if f.name]
    except Exception:
        pass
    exports = 0
    try:
        exports = sum(1 for _ in b.exported_functions)
    except Exception:
        pass
    try:
        out["libraries"] = [str(x) for x in b.libraries]
    except Exception:
        pass
    out["import_count"] = len(imports)
    out["export_count"] = exports
    out["capabilities"] = _capabilities(imports)
    if all_imports:
        out["imports"] = sorted(set(imports))
    out["hardening"] = _hardening(lief, b, fmt, imports)

    packer = []
    names = {s["name"] for s in sections}
    known = {"UPX0": "UPX", "UPX1": "UPX", ".aspack": "ASPack", ".themida": "Themida",
             ".vmp0": "VMProtect", ".vmp1": "VMProtect", ".MPRESS1": "MPRESS",
             ".petite": "Petite", ".enigma1": "Enigma"}
    packer += sorted({v for k, v in known.items() if k in names})
    hot = [s["name"] for s in sections if s["entropy"] >= 7.2 and s["size"] >= 4096]
    if hot:
        packer.append("high-entropy sections: " + ", ".join(hot[:6]))
    if fmt in ("PE", "ELF") and 0 < len(imports) <= 8 and size > 65536:
        packer.append(f"only {len(imports)} imports for a {size}-byte file")
    if packer:
        out["packer_indicators"] = packer
        out["packer_note"] = (
            "Likely packed or encrypted: the import table and strings describe "
            "the unpacking stub, not the payload. Unpack before decompiling."
        )
    return _j(out)


# --------------------------------------------------------------------------
# Mobile apps (APK / AAB / IPA)
# --------------------------------------------------------------------------


@tool("Triage a mobile app package")
def mobile_triage(path: str) -> str:
    """First step for an APK, AAB, split-APK bundle, IPA or DEX file, without
    Docker: kind (decided by content), hashes, DEX files, native libraries per
    ABI, app framework (Flutter, React Native, Unity, Xamarin, Cordova), packer
    indicators, key/certificate files. For an IPA also bundle id, URL schemes,
    permission strings, App Transport Security, FairPlay encryption and the
    provisioning profile's entitlements."""
    return _j(mobile.triage(_existing(path)))


@tool("Read an app's manifest and signature", read_only=False)
def mobile_manifest(path: str) -> str:
    """APK/AAB: package, SDK levels, permissions, exported components (with the
    permission guarding each), deep links, debuggable / backup / cleartext
    flags, meta-data (secrets masked) and the signing certificate. IPA: the
    Info.plist and entitlement summary. APK/AAB need the Docker toolbox; the
    decoded files (manifest, res/xml) are left under decoded_dir to read."""
    return _j(mobile.manifest(_existing(path)))


@tool("Search app resources", read_only=False)
def mobile_resources(path: str, pattern: str = "", offset: int = 0, limit: int = 200) -> str:
    """Resource table of an APK/AAB (`aapt2 dump`) as `name value` rows, secrets
    masked. `pattern` is a regex over name or value (e.g. "(?i)url|key|host").
    Needs the Docker toolbox."""
    rows = mobile.resources(_existing(path), pattern)
    limit = max(1, min(int(limit), 2000))
    page = rows[max(0, offset) : max(0, offset) + limit]
    return _table(
        _page(len(rows), max(0, offset), len(page), "resource values"),
        ["name", "value"], [(n, _clip(v, 240)) for n, v in page],
    )


@tool("Unpack and decompile an app", read_only=False)
def mobile_unpack(path: str, decompile: bool = True, timeout: int = 900) -> str:
    """Extract code, assets and config from an APK/AAB/IPA/split bundle into
    `<file>.extracted/mobile-<hash>/` and, for APK/AAB/DEX, decompile to Java
    with jadx (Docker toolbox; a large app takes minutes, result is reused).
    Returns the directories and native library paths: read the Java with your
    file tools, pass each .so or Mach-O to triage / analyze."""
    return _j(mobile.unpack(_existing(path), decompile=decompile, timeout=max(30, int(timeout))))


@tool("Scan an app for endpoints and secrets")
def mobile_scan(path: str, kind: str = "", offset: int = 0, limit: int = 150) -> str:
    """URLs, IP addresses, API keys, tokens, private keys and certificate files
    anywhere in the package, plus the jadx sources once mobile_unpack has run
    (run it first for file:line locations). Secret values are masked. `kind`
    filters by type (url, url-cleartext, ipv4, assigned-secret, private-key,
    aws-access-key, google-api-key, jwt, key-or-cert-file, ...). No Docker."""
    items = mobile.scan(_existing(path))
    if kind:
        items = [i for i in items if i["type"] == kind]
    limit = max(1, min(int(limit), 2000))
    page = items[max(0, offset) : max(0, offset) + limit]
    return _table(
        _page(len(items), max(0, offset), len(page), "findings"),
        ["type", "value", "hits", "first_seen"],
        [(i["type"], _clip(i["value"], 200), i["hits"], _clip(i["where"], 160)) for i in page],
    )


@tool("List strings in a file")
def list_strings(
    path: str,
    pattern: str = "",
    kind: str = "",
    min_len: int = 5,
    encoding: str = "both",
    offset: int = 0,
    limit: int = 200,
) -> str:
    """Printable strings (ASCII and UTF-16LE) with their file offsets, for any
    file — binary or firmware image, no Ghidra needed. Filter instead of
    dumping: `pattern` is a regex (e.g. "https?://", "(?i)passw"), `kind`
    keeps only one class: interesting (any class below), url, ipv4, host,
    credential, key_material, unix_path, windows_path, command, config_key,
    format_string. Returns tab-separated `offset enc string` rows (enc a=ASCII,
    w=UTF-16) and the total; page with `offset`. To learn which function uses a
    string, use search_strings after analyze."""
    p = _existing(path)
    try:
        if pattern:
            re.compile(pattern)
    except re.error as e:
        return _j({"error": f"bad pattern {pattern!r}: {e}"})
    limit = max(1, min(int(limit), 2000))
    classes = [name for name, _ in decisions.DEFAULT_STRING_PATTERNS]
    if kind and kind != "interesting" and kind not in classes:
        return _j({"error": f"unknown kind {kind!r}", "kinds": ["interesting"] + classes})

    data = firmware.extract_strings(
        p, min_len=min_len, encoding=encoding, limit=10**9, pattern=pattern
    )
    strings = data["strings"]
    if kind:
        kept = []
        for s in strings:
            found = decisions.classify_string(s["s"])
            if (kind == "interesting" and found) or kind in found:
                kept.append({**s, "classes": found})
        strings = kept
    total = len(strings)
    page = strings[max(0, offset) : max(0, offset) + limit]
    cols = ["offset", "enc", "string"] + (["classes"] if kind else [])
    rows = []
    for s in page:
        row = [hex(s["offset"]), "a" if s["enc"] == "ascii" else "w", _clip(s["s"], 240)]
        if kind:
            row.append(",".join(s["classes"]))
        rows.append(tuple(row))
    return _table(_page(total, max(0, offset), len(page), "strings"), cols, rows)


@tool("Scan a firmware image")
def scan_firmware(path: str) -> str:
    """Map a firmware image, flash dump or unknown blob without binwalk:
    validated signatures for filesystems (squashfs, jffs2, cramfs, ubi, ext,
    romfs), boot images (uImage with decoded header, device tree, TRX, Android
    boot, kernel/U-Boot banners), compressed streams (gzip, xz, lzma, bzip2,
    zlib, zstd, lz4), archives, embedded ELF/PE and PEM keys — each with its
    offset and, where the header carries it, its size. Also an entropy map
    (merged high-entropy regions, a 32-slice profile) and a verdict on whether
    the image is plaintext, compressed or encrypted. Follow with carve()."""
    return _j(firmware.scan(_existing(path)))


@tool("Carve and decompress a region", read_only=False)
def carve(
    path: str, offset: str, size: int = 0, out_dir: str = "", decompress: bool = True
) -> str:
    """Cut the object at `offset` (hex like 0x1a0000, or decimal) out of a
    file and write it to disk. size=0 uses the object's own header size when
    known (squashfs, cramfs, ext, uImage, device tree, TRX), else carves to end
    of file. gzip/xz/lzma/bzip2/zlib streams are also decompressed in-process
    and the result identified (`looks_like`). For filesystems it returns the
    exact extraction command for whichever tool is installed (unsquashfs,
    jefferson, 7z, unblob, binwalk). Files go to `<input>.extracted/` next to
    the input unless out_dir is given. Returns paths, sizes and sha256."""
    try:
        off = int(str(offset), 0)
    except ValueError:
        return _j({"error": f"bad offset {offset!r}: use hex (0x1a0000) or decimal"})
    return _j(firmware.carve(_existing(path), off, int(size), out_dir, decompress))


@tool("Find cryptographic constants")
def find_crypto(path: str) -> str:
    """Locate well-known cryptographic constants in any file by byte
    signature, both endiannesses: AES S-boxes and T-tables, SHA-1/256/512,
    MD5, SM3/SM4, DES, Blowfish, ChaCha/Salsa20 sigma, CRC-32 tables,
    Base64/Base32 alphabets, bcrypt, P-256. Returns the algorithms present and
    file offsets. Tells you which algorithms are linked in before you
    decompile anything; follow an offset with xrefs to find the code using it."""
    p = _existing(path)
    result = firmware.find_crypto(p)
    ranges = _section_ranges(p)
    if ranges:
        for hit in result["hits"]:
            secs = {_section_at(int(o, 16), ranges) for o in hit["offsets"]}
            secs.discard(None)
            if secs:
                hit["sections"] = sorted(secs)
    return _j(result)


@tool("Hex dump of a file region")
def hexdump(path: str, offset: str = "0", length: int = 256) -> str:
    """Hex + ASCII dump of `length` bytes (max 4096) at a FILE offset (hex or
    decimal) of any file, with the format detected at that offset if one is
    recognized. Use it to inspect a header, a signature hit from scan_firmware,
    or a string's surroundings. For bytes at a virtual ADDRESS of an analyzed
    program use read_memory."""
    try:
        off = int(str(offset), 0)
    except ValueError:
        return _j({"error": f"bad offset {offset!r}: use hex (0x200) or decimal"})
    d = firmware.hexdump(_existing(path), off, length)
    head = f"# {d['length']} bytes at {off:#x} of {d['file_size']}"
    if d.get("detected"):
        head += " — detected: " + _j(d["detected"])
    return head + "\n" + d["hexdump"]


# --------------------------------------------------------------------------
# Tier 2 — deep analysis (Ghidra / PyGhidra)
# --------------------------------------------------------------------------

_ADDRESS_RE = re.compile(r"^(?:0x)?[0-9a-fA-F]{4,16}$")


def _program(path: str):
    """(FlatProgramAPI, Program) for an analyzed file. Used by the ranking tier."""
    sess = ghidra_session.get_session(path)
    return sess.flat, sess.program


@contextmanager
def _ghidra(path: str):
    """An analyzed session, held under its lock for the duration of a query."""
    sess = ghidra_session.get_session(path)
    with sess.lock:
        yield sess


@contextmanager
def _transaction(sess, what: str):
    tx = sess.program.startTransaction(f"re-workbench {what}")
    ok = False
    try:
        yield
        ok = True
    finally:
        sess.program.endTransaction(tx, ok)


def _commit(sess, what: str, result: dict[str, Any]) -> str:
    """After an edit: drop caches, save to the project, report honestly."""
    sess.invalidate()
    err = ghidra_session.save(sess, what)
    result["saved"] = err is None
    if err:
        result["save_error"] = err
    return _j(result)


def _addr(prog, text: str):
    """Parse a hex address ('0x401000', '00401000', 'ram:00401000') or None."""
    t = str(text).strip()
    if not t:
        return None
    try:
        return prog.getAddressFactory().getAddress(t)
    except Exception:
        return None


def _find_function(prog, flat, target: str):
    """Resolve a function by address (containing it) or by name.

    Name lookup goes through the symbol table index instead of scanning every
    function, and accepts a namespaced name ('Class::method')."""
    fm = prog.getFunctionManager()
    t = str(target).strip()
    if _ADDRESS_RE.match(t):
        addr = _addr(prog, t)
        if addr is not None:
            f = fm.getFunctionContaining(addr)
            if f is not None:
                return f
    leaf = t.split("::")[-1]
    try:
        candidates = []
        for sym in prog.getSymbolTable().getSymbols(leaf):
            f = fm.getFunctionAt(sym.getAddress())
            if f is not None:
                candidates.append(f)
        for f in candidates:
            if "::" not in t or str(f.getName(True)) == t:
                return f
    except Exception:
        pass
    tl = t.lower()
    for f in fm.getFunctions(True):
        if str(f.getName()).lower() == tl:
            return f
    return None


def _need_function(sess, target: str):
    f = _find_function(sess.program, sess.flat, target)
    if f is None:
        raise LookupError(
            f"function not found: {target!r}. Use a name from list_functions "
            "or a hex address inside the function."
        )
    return f


def _function_table(sess) -> list[tuple[int, str, str, int, int, bool]]:
    """(offset, entry, name, size, xrefs, is_thunk) for every function, built
    once per session: listing, sorting and paging then cost no JVM calls."""
    if sess.func_table is None:
        prog = sess.program
        rm = prog.getReferenceManager()
        rows = []
        for f in prog.getFunctionManager().getFunctions(True):
            entry = f.getEntryPoint()
            body = f.getBody()
            rows.append(
                (int(entry.getOffset()), str(entry), str(f.getName()),
                 int(body.getNumAddresses()) if body else 0,
                 int(rm.getReferenceCountTo(entry)), bool(f.isThunk()))
            )
        sess.func_table = rows
    return sess.func_table


def _string_table(sess) -> list[tuple[str, str, int]]:
    """(address, text, xref count) for every string Ghidra defined."""
    if sess.string_table is None:
        prog = sess.program
        rm = prog.getReferenceManager()
        rows = []
        try:
            from ghidra.program.util import DefinedDataIterator

            items = DefinedDataIterator.definedStrings(prog)
        except Exception:
            items = (d for d in prog.getListing().getDefinedData(True) if d.hasStringValue())
        for d in items:
            try:
                value = d.getValue()
                if value is None:
                    continue
                addr = d.getAddress()
                rows.append((str(addr), str(value), int(rm.getReferenceCountTo(addr))))
            except Exception:
                continue
        sess.string_table = rows
    return sess.string_table


@tool("Analyze a binary with Ghidra", read_only=False)
def analyze(
    path: str,
    language: str = "",
    compiler: str = "",
    base_address: str = "",
    profile: str = "default",
    wait: int = 90,
) -> str:
    """Load a binary into Ghidra and auto-analyze it; required once per file
    before list_functions / decompile / xrefs and the other deep tools. The
    first call boots the JVM and analyzes (seconds to minutes); the result is
    saved per file hash, so later sessions reopen it in seconds with all
    renames and comments. Waits up to `wait` seconds: if analysis is still
    running it returns status "analyzing" — call analyze again to keep waiting.
    profile="fast" skips the slow decompiler-driven analyzers for a quicker
    first pass on large binaries. For a RAW blob with no file format (carved
    firmware code) give language (a Ghidra language id such as
    ARM:LE:32:Cortex, ARM:LE:32:v8, AARCH64:LE:64:v8A, MIPS:BE:32:default,
    x86:LE:32:default) and base_address (hex load address). Returns language,
    compiler, image base, function count and timings."""
    if profile not in ("default", "fast"):
        return _j({"error": f"unknown profile {profile!r}", "profiles": ["default", "fast"]})
    if base_address and not re.fullmatch(r"(0x)?[0-9a-fA-F]+", base_address.strip()):
        return _j({"error": f"bad base_address {base_address!r}: use hex like 0x8000000"})
    sess = ghidra_session.open_session(
        _existing(path), language.strip(), compiler.strip(),
        base_address.strip().lower().removeprefix("0x"),
    )
    done = ghidra_session.ensure_analysis(sess, profile, max(0, min(int(wait), 600)))
    out: dict[str, Any] = {"path": sess.path, "sha256": sess.sha256}
    if not done:
        import time

        out["status"] = "analyzing"
        out["elapsed_s"] = round(time.monotonic() - sess.analysis_started)
        out["message"] = (
            "Auto-analysis is still running. Call analyze(path) again to wait; "
            "triage, list_strings and the firmware tools work meanwhile."
        )
        return _j(out)
    with sess.lock:
        prog = sess.program
        out.update(
            status="analyzed",
            language=str(prog.getLanguageID()),
            compiler=str(prog.getCompilerSpec().getCompilerSpecID()),
            image_base=str(prog.getImageBase()),
            function_count=int(prog.getFunctionManager().getFunctionCount()),
            reused_saved_analysis=sess.reused and sess.analysis_seconds is None,
        )
        if sess.analysis_seconds is not None:
            out["analysis_s"] = sess.analysis_seconds
            out["profile"] = sess.profile
        if sess.analysis_error:
            out["warning"] = sess.analysis_error
        if out["function_count"] == 0:
            out["hint"] = (
                "No functions found. For a raw blob, check language and "
                "base_address; for a packed file, unpack it first."
            )
    return _j(out)


@tool("List functions")
def list_functions(
    path: str,
    name_filter: str = "",
    min_size: int = 0,
    sort: str = "address",
    include_thunks: bool = False,
    offset: int = 0,
    limit: int = 100,
) -> str:
    """Functions Ghidra found, as tab-separated `entry size xrefs name` rows
    with the total. sort is address, size (largest first), xrefs (most
    referenced first — the hubs) or name. name_filter is a case-insensitive
    regex/substring; min_size (bytes) drops stubs; thunks are hidden unless
    include_thunks. Page with offset/limit (max 500). Use this to choose what
    to decompile; imported functions are in list_imports."""
    if sort not in ("address", "size", "xrefs", "name"):
        return _j({"error": f"unknown sort {sort!r}", "sorts": ["address", "size", "xrefs", "name"]})
    with _ghidra(path) as sess:
        rows = _function_table(sess)
    if not include_thunks:
        rows = [r for r in rows if not r[5]]
    if min_size > 0:
        rows = [r for r in rows if r[3] >= min_size]
    if name_filter:
        try:
            rx = re.compile(name_filter, re.IGNORECASE)
            rows = [r for r in rows if rx.search(r[2])]
        except re.error:
            nf = name_filter.lower()
            rows = [r for r in rows if nf in r[2].lower()]
    if sort == "size":
        rows = sorted(rows, key=lambda r: (-r[3], r[0]))
    elif sort == "xrefs":
        rows = sorted(rows, key=lambda r: (-r[4], r[0]))
    elif sort == "name":
        rows = sorted(rows, key=lambda r: r[2].lower())
    total = len(rows)
    offset = max(0, int(offset))
    page = rows[offset : offset + max(1, min(int(limit), 500))]
    return _table(
        _page(total, offset, len(page), "functions"),
        ["entry", "size", "xrefs", "name"],
        [(r[1], r[3], r[4], r[2]) for r in page],
    )


def _decompile_text(sess, f, timeout: int) -> str:
    key = (str(f.getEntryPoint()), 0)
    hit = ghidra_session.cache_get(sess, key)
    if hit is not None:
        return hit
    ifc = ghidra_session.decompiler(sess)
    res = ifc.decompileFunction(f, int(timeout), ghidra_session.monitor())
    if res is None or not res.decompileCompleted():
        msg = str(res.getErrorMessage()) if res is not None else "no result"
        raise RuntimeError(
            f"decompilation of {f.getName()} failed or timed out after {timeout}s "
            f"({msg.strip() or 'no message'}). Try a larger timeout, or disassemble."
        )
    code = str(res.getDecompiledFunction().getC()).strip()
    ghidra_session.cache_put(sess, key, code)
    return code


def _names(functions, cap: int) -> str:
    names = sorted({str(x.getName()) for x in functions})
    more = f" (+{len(names) - cap} more)" if len(names) > cap else ""
    return f"({len(names)}) " + ", ".join(names[:cap]) + more if names else "none"


@tool("Decompile a function")
def decompile(
    path: str,
    function: str,
    include_callers: bool = True,
    include_callees: bool = True,
    include_strings: bool = True,
    max_lines: int = 300,
    start_line: int = 1,
    timeout: int = 60,
) -> str:
    """Decompile a function to C pseudocode. `function` is a name or a hex
    address inside it; up to 6 comma-separated functions decompile in one
    call. The code comes with a comment header giving the signature, callers,
    callees (internal and imported) and the string literals it references —
    that context is what makes pseudocode interpretable. Long functions are cut
    at max_lines; continue with start_line. Results are cached until an edit.
    Decompile targeted functions, not the whole binary; choose them with
    list_functions, search_strings, xrefs or callgraph."""
    targets = [t.strip() for t in function.split(",") if t.strip()][:6]
    if not targets:
        return _j({"error": "no function given"})
    chunks = []
    with _ghidra(path) as sess:
        prog = sess.program
        for target in targets:
            f = _find_function(prog, sess.flat, target)
            if f is None:
                chunks.append(f"// {target}: function not found (use list_functions)")
                continue
            try:
                code = _decompile_text(sess, f, timeout)
            except Exception as e:
                chunks.append(f"// {target}: {e}")
                continue
            body = f.getBody()
            head = [
                f"// {f.getName(True)} @ {f.getEntryPoint()}  "
                f"size={int(body.getNumAddresses()) if body else 0}"
            ]
            mon = ghidra_session.monitor()
            if include_callers:
                head.append("// callers: " + _names(f.getCallingFunctions(mon), 20))
            if include_callees:
                called = list(f.getCalledFunctions(mon))
                ext = [c for c in called if c.isExternal() or c.isThunk()]
                own = [c for c in called if not (c.isExternal() or c.isThunk())]
                head.append("// calls: " + _names(own, 30))
                head.append("// imports: " + _names(ext, 30))
            if include_strings:
                strings = _function_strings(prog, f, 40)
                if strings:
                    head.append(
                        "// strings: " + " | ".join(json.dumps(_clip(s, 100), ensure_ascii=False) for s in strings)
                    )
            lines = code.split("\n")
            first = max(1, int(start_line))
            shown = lines[first - 1 : first - 1 + max(1, int(max_lines))]
            if first > 1 or first - 1 + len(shown) < len(lines):
                last = first - 1 + len(shown)
                note = f"// lines {first}-{last} of {len(lines)}"
                if last < len(lines):
                    note += f"; more: start_line={last + 1}"
                head.append(note)
            chunks.append("\n".join(head + shown))
    return "\n\n".join(chunks)


@tool("Disassemble instructions")
def disassemble(path: str, address: str, count: int = 60) -> str:
    """Disassemble `count` instructions (max 400) starting at a hex address,
    or at the entry of a named function. Use it when pseudocode hides the
    mechanism: an exact comparison, a jump table, an anti-debug timing check,
    self-modifying code, a tight crypto loop. Returns `address  instruction`
    lines; flow references are appended as `; -> target`."""
    with _ghidra(path) as sess:
        prog = sess.program
        addr = _addr(prog, address) if _ADDRESS_RE.match(address.strip()) else None
        if addr is None:
            f = _find_function(prog, sess.flat, address)
            if f is None:
                return _j({"error": f"bad address or unknown function: {address!r}"})
            addr = f.getEntryPoint()
        listing = prog.getListing()
        ins = listing.getInstructionAt(addr) or listing.getInstructionContaining(addr)
        if ins is None:
            ins = listing.getInstructionAfter(addr)
            if ins is None:
                return _j({"error": f"no instructions at or after {address}"})
        fm = prog.getFunctionManager()
        st = prog.getSymbolTable()
        lines = []
        current = None
        n = max(1, min(int(count), 400))
        while ins is not None and len(lines) < n + 8:
            a = ins.getAddress()
            fn = fm.getFunctionContaining(a)
            name = str(fn.getName()) if fn is not None else None
            if name != current:
                lines.append(f"; --- {name or '(no function)'} ---")
                current = name
            text = f"{a}  {ins}"
            for flow in ins.getFlows():
                sym = st.getPrimarySymbol(flow)
                text += f"  ; -> {sym.getName() if sym is not None else flow}"
            lines.append(text)
            n -= 1
            if n <= 0:
                break
            ins = ins.getNext()
        return "\n".join(lines)


@tool("Cross-references to a target")
def xrefs(path: str, target: str, offset: int = 0, limit: int = 100) -> str:
    """Who references a function (by name) or an address (hex) — callers,
    jumps, data pointers and reads/writes — as tab-separated `from type
    in_function` rows with the total. Use it to trace how a suspicious
    function, an import, a string or a constant is reached. The address of a
    string comes from search_strings; an import's name from list_imports."""
    with _ghidra(path) as sess:
        prog = sess.program
        f = _find_function(prog, sess.flat, target)
        if f is not None:
            addr, label = f.getEntryPoint(), str(f.getName())
        else:
            addr = _addr(prog, target)
            if addr is None:
                return _j({"error": f"target not found: {target!r} (function name or hex address)"})
            sym = prog.getSymbolTable().getPrimarySymbol(addr)
            label = str(sym.getName()) if sym is not None else str(addr)
        rm = prog.getReferenceManager()
        fm = prog.getFunctionManager()
        total = int(rm.getReferenceCountTo(addr))
        rows = []
        offset = max(0, int(offset))
        limit = max(1, min(int(limit), 500))
        for i, r in enumerate(rm.getReferencesTo(addr)):
            if i < offset:
                continue
            if len(rows) >= limit:
                break
            frm = r.getFromAddress()
            inside = fm.getFunctionContaining(frm)
            rows.append((str(frm), str(r.getReferenceType()), str(inside.getName()) if inside else "-"))
        head = f"{label} @ {addr}: " + _page(total, offset, len(rows), "references")
        if f is not None and f.isExternal() and total == 0:
            head += " (external symbol: its callers go through a thunk — see list_imports refs)"
        return _table(head, ["from", "type", "in_function"], rows)


def _import_refs(prog, f) -> int:
    """References to an imported function, counting the thunks that front it."""
    rm = prog.getReferenceManager()
    n = int(f.getSymbol().getReferenceCount())
    try:
        thunks = f.getFunctionThunkAddresses(True)
    except TypeError:
        thunks = f.getFunctionThunkAddresses()
    for t in thunks or []:
        n += int(rm.getReferenceCountTo(t))
    return n


@tool("List imports")
def list_imports(path: str, name_filter: str = "", offset: int = 0, limit: int = 300) -> str:
    """Imported (external) functions as Ghidra resolved them: tab-separated
    `library name refs` rows, where refs counts references including through
    thunks — an import with 0 refs is linked but unused. name_filter is a
    case-insensitive regex/substring (e.g. "recv|send|socket"). Pass a name to
    xrefs or callgraph(direction="callers") to find the code that uses it."""
    with _ghidra(path) as sess:
        prog = sess.program
        rows = []
        for f in prog.getFunctionManager().getExternalFunctions():
            try:
                lib = str(f.getParentNamespace().getName())
            except Exception:
                lib = "?"
            try:
                refs = _import_refs(prog, f)
            except Exception:
                refs = -1
            rows.append((lib, str(f.getName()), refs))
    if name_filter:
        try:
            rx = re.compile(name_filter, re.IGNORECASE)
            rows = [r for r in rows if rx.search(r[1])]
        except re.error:
            rows = [r for r in rows if name_filter.lower() in r[1].lower()]
    rows.sort(key=lambda r: (r[0].lower(), r[1].lower()))
    total = len(rows)
    offset = max(0, int(offset))
    page = rows[offset : offset + max(1, min(int(limit), 1000))]
    return _table(_page(total, offset, len(page), "imports"), ["library", "name", "refs"], page)


@tool("List exports and entry points")
def list_exports(path: str, name_filter: str = "", offset: int = 0, limit: int = 300) -> str:
    """Exported symbols and entry points of an analyzed program (the attack
    surface of a library, the start of an executable): tab-separated `address
    name` rows. name_filter is a case-insensitive regex/substring."""
    with _ghidra(path) as sess:
        st = sess.program.getSymbolTable()
        rows = []
        for addr in st.getExternalEntryPointIterator():
            sym = st.getPrimarySymbol(addr)
            rows.append((str(addr), str(sym.getName()) if sym is not None else "?"))
    if name_filter:
        try:
            rx = re.compile(name_filter, re.IGNORECASE)
            rows = [r for r in rows if rx.search(r[1])]
        except re.error:
            rows = [r for r in rows if name_filter.lower() in r[1].lower()]
    total = len(rows)
    offset = max(0, int(offset))
    page = rows[offset : offset + max(1, min(int(limit), 1000))]
    return _table(_page(total, offset, len(page), "exports"), ["address", "name"], page)


@tool("Memory map")
def list_segments(path: str) -> str:
    """Memory blocks of an analyzed program: tab-separated `start end size
    perms name` rows (perms r/w/x; `u` marks uninitialized). Shows where code
    and data live, and writable+executable regions worth a second look."""
    with _ghidra(path) as sess:
        rows = []
        for b in sess.program.getMemory().getBlocks():
            perms = ("r" if b.isRead() else "-") + ("w" if b.isWrite() else "-") + ("x" if b.isExecute() else "-")
            if not b.isInitialized():
                perms += "u"
            rows.append((str(b.getStart()), str(b.getEnd()), int(b.getSize()), perms, str(b.getName())))
    return _table(f"{len(rows)} memory blocks", ["start", "end", "size", "perms", "name"], rows)


@tool("Search strings and who uses them")
def search_strings(
    path: str, pattern: str = "", min_refs: int = 0, offset: int = 0, limit: int = 50
) -> str:
    """Strings Ghidra defined in an analyzed program, with their ADDRESS, the
    number of references and the FUNCTIONS that reference them — the one-call
    answer to "which code uses this string". `pattern` is a regex (e.g.
    "(?i)passw|token", "https?://"); min_refs=1 drops unreferenced strings.
    Returns tab-separated `address refs functions string` rows. Unlike
    list_strings (file offsets, no Ghidra) this maps strings to code; pass an
    address to xrefs for the full reference list."""
    try:
        rx = re.compile(pattern) if pattern else None
    except re.error as e:
        return _j({"error": f"bad pattern {pattern!r}: {e}"})
    with _ghidra(path) as sess:
        prog = sess.program
        rows = _string_table(sess)
        if rx is not None:
            rows = [r for r in rows if rx.search(r[1])]
        if min_refs > 0:
            rows = [r for r in rows if r[2] >= min_refs]
        total = len(rows)
        offset = max(0, int(offset))
        page = rows[offset : offset + max(1, min(int(limit), 300))]
        rm = prog.getReferenceManager()
        fm = prog.getFunctionManager()
        out = []
        for address, text, refs in page:
            users: list[str] = []
            if refs:
                seen = set()
                for i, r in enumerate(rm.getReferencesTo(_addr(prog, address))):
                    if i >= 40:
                        break
                    fn = fm.getFunctionContaining(r.getFromAddress())
                    if fn is not None:
                        seen.add(str(fn.getName()))
                users = sorted(seen)
            shown = ",".join(users[:5]) + (f",+{len(users) - 5}" if len(users) > 5 else "")
            out.append((address, refs, shown or "-", _clip(text, 200)))
    return _table(_page(total, offset, len(out), "strings"), ["address", "refs", "functions", "string"], out)


def _parse_hex_pattern(text: str) -> tuple[list[int], list[int]]:
    tokens = text.replace(",", " ").split()
    if len(tokens) == 1 and len(tokens[0]) > 2:
        t = tokens[0]
        if len(t) % 2:
            raise ValueError("odd number of hex digits")
        tokens = [t[i : i + 2] for i in range(0, len(t), 2)]
    values, masks = [], []
    for tok in tokens:
        if tok in ("??", "?", ".."):
            values.append(0)
            masks.append(0)
        else:
            values.append(int(tok, 16))
            masks.append(0xFF)
    if not values or not any(masks):
        raise ValueError("pattern needs at least one concrete byte")
    return values, masks


@tool("Search memory for bytes")
def search_bytes(path: str, hex_pattern: str, limit: int = 20) -> str:
    """Find a byte pattern in the memory of an analyzed program. hex_pattern
    is hex bytes with ?? wildcards: "DE AD BE EF", "48 8b ?? ?? e8", or
    "deadbeef". Returns tab-separated `address block in_function` rows. Use it
    for magic numbers, opcode sequences, a key or table found by find_crypto,
    or an immediate value."""
    try:
        values, masks = _parse_hex_pattern(hex_pattern)
    except ValueError as e:
        return _j({"error": f"bad hex pattern {hex_pattern!r}: {e}", "example": "48 8b ?? ?? e8"})
    import jpype

    signed = lambda xs: [x - 256 if x > 127 else x for x in xs]  # noqa: E731
    needle = jpype.JArray(jpype.JByte)(signed(values))
    mask = jpype.JArray(jpype.JByte)(signed(masks))
    with _ghidra(path) as sess:
        prog = sess.program
        mem = prog.getMemory()
        fm = prog.getFunctionManager()
        rows = []
        addr = mem.getMinAddress()
        end = mem.getMaxAddress()
        limit = max(1, min(int(limit), 200))
        truncated = False
        while addr is not None:
            hit = mem.findBytes(addr, end, needle, mask, True, ghidra_session.monitor())
            if hit is None:
                break
            if len(rows) >= limit:
                truncated = True
                break
            block = mem.getBlock(hit)
            fn = fm.getFunctionContaining(hit)
            rows.append((str(hit), str(block.getName()) if block else "-", str(fn.getName()) if fn else "-"))
            if hit.equals(end):
                break
            addr = hit.next()
    head = f"{len(rows)} matches" + (f" (stopped at limit={limit}; more exist)" if truncated else "")
    return _table(head, ["address", "block", "in_function"], rows)


@tool("Read memory at an address")
def read_memory(path: str, address: str, length: int = 128) -> str:
    """Hex + ASCII dump of `length` bytes (max 2048) at a virtual ADDRESS of
    an analyzed program — a global, a table, a key, an encoded buffer a
    function reads. For bytes at a FILE offset (no Ghidra) use hexdump."""
    with _ghidra(path) as sess:
        prog = sess.program
        addr = _addr(prog, address)
        if addr is None:
            return _j({"error": f"bad address: {address!r}"})
        n = max(1, min(int(length), 2048))
        try:
            raw = sess.flat.getBytes(addr, n)
        except Exception as e:
            return _j({"error": f"cannot read {n} bytes at {addr}: {e}",
                       "hint": "the range may be unmapped or uninitialized; see list_segments"})
        blob = bytes(b & 0xFF for b in raw)
        block = prog.getMemory().getBlock(addr)
        sym = prog.getSymbolTable().getPrimarySymbol(addr)
    head = f"# {len(blob)} bytes at {addr}"
    if block is not None:
        head += f" in {block.getName()}"
    if sym is not None:
        head += f" ({sym.getName()})"
    return head + "\n" + firmware.format_hexdump(blob, int(addr.getOffset()))


@tool("Call graph around a function")
def callgraph(
    path: str, function: str, direction: str = "callees", depth: int = 2, limit: int = 150
) -> str:
    """The call tree around a function, indented one level per call:
    direction="callees" (what it calls, down to imports) or "callers" (how it
    is reached, up to the entry points). depth 1-6. Imports are marked [import];
    a function already expanded above is marked [seen]. Use callers to trace
    from a dangerous import or sink back to an input handler, callees to see
    what a handler ultimately does, before decompiling the nodes that matter."""
    if direction not in ("callees", "callers"):
        return _j({"error": f"unknown direction {direction!r}", "directions": ["callees", "callers"]})
    depth = max(1, min(int(depth), 6))
    limit = max(1, min(int(limit), 500))
    with _ghidra(path) as sess:
        root = _need_function(sess, function)
        mon = ghidra_session.monitor()
        lines = [f"{root.getName()} @ {root.getEntryPoint()}"]
        seen = {str(root.getEntryPoint())}
        truncated = False

        def walk(f, level: int) -> None:
            nonlocal truncated
            nxt = f.getCalledFunctions(mon) if direction == "callees" else f.getCallingFunctions(mon)
            for g in sorted(nxt, key=lambda x: str(x.getName())):
                if len(lines) > limit:
                    truncated = True
                    return
                key = str(g.getEntryPoint())
                ext = g.isExternal() or g.isThunk()
                tag = " [import]" if ext else (" [seen]" if key in seen else "")
                lines.append("  " * level + f"{g.getName()}" + ("" if ext else f" @ {key}") + tag)
                if ext or key in seen:
                    continue
                seen.add(key)
                if level < depth:
                    walk(g, level + 1)

        walk(root, 1)
    head = f"# {direction} of {root.getName()}, depth {depth}, {len(lines) - 1} nodes"
    if truncated:
        head += f" (cut at limit={limit}; lower depth or start deeper)"
    return head + "\n" + "\n".join(lines)


@tool("Rename a function", read_only=False)
def rename_function(path: str, target: str, new_name: str) -> str:
    """Rename a function (by current name or hex address) and save it to the
    Ghidra project. Record what you have established — `FUN_00401abc` becomes
    `decrypt_config` — so later decompilations, xrefs and call graphs read in
    your names, in this session and the next."""
    from ghidra.program.model.symbol import SourceType

    with _ghidra(path) as sess:
        f = _need_function(sess, target)
        old = str(f.getName())
        with _transaction(sess, "rename function"):
            f.setName(new_name, SourceType.USER_DEFINED)
        return _commit(sess, "rename", {"renamed": old, "to": new_name, "entry": str(f.getEntryPoint())})


@tool("Rename a local variable or parameter", read_only=False)
def rename_variable(path: str, function: str, old_name: str, new_name: str) -> str:
    """Rename a local variable or parameter as it appears in the decompiled
    code of a function (e.g. `local_28` -> `key_len`, `param_1` -> `packet`)
    and save it. Makes the next decompile of that function read in your terms."""
    from ghidra.program.model.pcode import HighFunctionDBUtil
    from ghidra.program.model.symbol import SourceType

    with _ghidra(path) as sess:
        f = _need_function(sess, function)
        res = ghidra_session.decompiler(sess).decompileFunction(f, 60, ghidra_session.monitor())
        high = res.getHighFunction() if res is not None else None
        if high is None:
            return _j({"error": f"could not decompile {f.getName()} to resolve its variables"})
        symbols = list(high.getLocalSymbolMap().getSymbols())
        match = [s for s in symbols if str(s.getName()) == old_name]
        if not match:
            return _j({"error": f"no variable {old_name!r} in {f.getName()}",
                       "variables": sorted(str(s.getName()) for s in symbols)[:60]})
        with _transaction(sess, "rename variable"):
            HighFunctionDBUtil.updateDBVariable(match[0], new_name, None, SourceType.USER_DEFINED)
        return _commit(sess, "rename variable",
                       {"function": str(f.getName()), "renamed": old_name, "to": new_name})


@tool("Set a function prototype", read_only=False)
def set_prototype(path: str, function: str, prototype: str) -> str:
    """Apply a C prototype to a function and save it, e.g.
    "int parse_packet(char *buf, unsigned int len)". Sets the return type,
    name, parameter names and types in one step; the decompiler then
    propagates the types into this function and its callers. Types must exist
    in the program (C base types, or types Ghidra already knows)."""
    from ghidra.app.cmd.function import ApplyFunctionSignatureCmd
    from ghidra.app.util.parser import FunctionSignatureParser
    from ghidra.program.model.symbol import SourceType

    with _ghidra(path) as sess:
        prog = sess.program
        f = _need_function(sess, function)
        old = str(f.getPrototypeString(True, False))
        try:
            parser = FunctionSignatureParser(prog.getDataTypeManager(), None)
            sig = parser.parse(f.getSignature(), prototype.strip().rstrip(";"))
        except Exception as e:
            return _j({"error": f"could not parse prototype: {e}",
                       "hint": "use C syntax with known types, e.g. 'int f(char *buf, int len)'"})
        with _transaction(sess, "set prototype"):
            cmd = ApplyFunctionSignatureCmd(f.getEntryPoint(), sig, SourceType.USER_DEFINED)
            if not cmd.applyTo(prog):
                raise RuntimeError(f"Ghidra rejected the prototype: {cmd.getStatusMsg()}")
        return _commit(sess, "set prototype",
                       {"entry": str(f.getEntryPoint()), "was": old,
                        "now": str(f.getPrototypeString(True, False))})


@tool("Name an address", read_only=False)
def set_label(path: str, address: str, name: str) -> str:
    """Give a data address a name (a global, a table, a key buffer, a string)
    and save it — `DAT_0040c010` becomes `xor_key`. For functions use
    rename_function."""
    from ghidra.program.model.symbol import SourceType

    with _ghidra(path) as sess:
        prog = sess.program
        addr = _addr(prog, address)
        if addr is None:
            return _j({"error": f"bad address: {address!r}"})
        with _transaction(sess, "label"):
            sym = prog.getSymbolTable().createLabel(addr, name, SourceType.USER_DEFINED)
            sym.setPrimary()
        return _commit(sess, "label", {"address": str(addr), "name": name})


@tool("Attach a comment", read_only=False)
def set_comment(path: str, address: str, comment: str, kind: str = "plate") -> str:
    """Attach a comment at a hex address and save it. kind is plate (block
    header, the default — shown above a function in decompiled output), pre
    (line above an instruction) or eol (end of line). Record what a block or
    function does and the evidence for it."""
    if kind not in ("plate", "pre", "eol"):
        return _j({"error": f"unknown kind {kind!r}", "kinds": ["plate", "pre", "eol"]})
    with _ghidra(path) as sess:
        prog = sess.program
        addr = _addr(prog, address)
        if addr is None:
            return _j({"error": f"bad address: {address!r}"})
        if prog.getListing().getCodeUnitAt(addr) is None:
            return _j({"error": f"no instruction or data starts at {address}"})
        setter = {"plate": sess.flat.setPlateComment, "pre": sess.flat.setPreComment,
                  "eol": sess.flat.setEOLComment}[kind]
        with _transaction(sess, "comment"):
            setter(addr, comment)
        return _commit(sess, "comment", {"address": str(addr), "kind": kind})


@tool("Server and session status")
def session_status() -> str:
    """What the server has loaded: whether the Ghidra JVM is running, each open
    program with its state (imported / analyzing with elapsed seconds /
    analyzed), whether saved analysis was reused, where projects are stored,
    and the server version. Use it to check on a running analysis or to see
    why a deep tool is not answering."""
    out = ghidra_session.status()
    out["version"] = __version__
    return _j(out)


@tool("Close a program", read_only=False)
def close_program(path: str) -> str:
    """Save and close an analyzed program, freeing its memory and decompiler
    process. The saved analysis stays on disk and reopens quickly. Use it when
    working through many binaries (e.g. every ELF in a firmware rootfs)."""
    closed = ghidra_session.close(path)
    return _j({"closed": closed, "open_programs": ghidra_session.open_paths()})


# --------------------------------------------------------------------------
# Tier 3 — optional ranking against a local decision model
# --------------------------------------------------------------------------
#
# Ordering help only. These tools never drop, filter or hide a candidate, never
# return a verdict, and never feed a persistent write (rename_function /
# set_comment). They work with no decision server configured, in which case the
# same full list comes back in deterministic order. See decisions.py for the
# measurements that forced this shape.


def _xref_count(prog, addr) -> int:
    rm = prog.getReferenceManager()
    n = 0
    for _ in rm.getReferencesTo(addr):
        n += 1
    return n


def _imported_calls(f, limit: int = 8) -> list[str]:
    """Names of imported/thunked functions this function calls, sorted.

    Raises on an API failure instead of returning []: an empty list renders as
    "imported calls: none", which a reader cannot tell apart from a function
    that genuinely calls nothing. The caller counts the failures and says so.
    """
    names = set()
    for callee in f.getCalledFunctions(None):
        try:
            if callee.isExternal() or callee.isThunk():
                names.add(callee.getName())
        except Exception:
            continue
    return sorted(names)[:limit]


def _function_strings(prog, f, limit: int) -> list[str]:
    """String literals referenced from inside a function body, sorted.

    Iterating `body.getAddresses(True)` walks every BYTE of the function and
    issues getReferencesFrom + getDataAt per address: for 50 functions
    averaging 1 KB that is ~100k JVM round-trips in one call, dwarfing the
    decision requests it exists to feed. References hang off instructions, so
    iterate the instructions in the body instead.

    Raises on an API failure; see _imported_calls.
    """
    listing = prog.getListing()
    body = f.getBody()
    if body is None:
        return []
    found = set()
    for insn in listing.getInstructions(body, True):
        for ref in insn.getReferencesFrom():
            data = listing.getDataAt(ref.getToAddress())
            if data is not None and data.hasStringValue():
                found.add(str(data.getValue()))
    return sorted(found)[:limit]


def _section_ranges(path: str) -> list[tuple[int, int, str]]:
    """(file_offset_start, end, name) per section, for locating a string."""
    try:
        import lief

        b = lief.parse(str(Path(path).resolve()))
        if b is None:
            return []
        out: list[tuple[int, int, str]] = []
        for s in b.sections:
            try:
                start = int(s.offset)
                out.append((start, start + int(s.size), str(s.name)))
            except Exception:
                continue
        return out
    except Exception:
        return []


def _section_at(offset: int, ranges: list[tuple[int, int, str]]) -> str | None:
    for start, end, name in ranges:
        if start <= offset < end and name:
            return name
    return None


def _rank_envelope(
    scoring: dict[str, Any], question: str, question_id: str, extra: dict[str, Any]
) -> dict[str, Any]:
    """Shared head of a ranking result, decision server present or not."""
    out: dict[str, Any] = {
        "status": scoring.get("status", "unavailable"),
        "ranking": (
            "decision_score"
            if scoring.get("status") in ("ok", "partial")
            else "deterministic_fallback"
        ),
        "question": question,
        "question_id": question_id,
        "template_version": decisions.EVIDENCE_TEMPLATE_VERSION,
        "model": scoring.get("model"),
        "decision_url": scoring.get("url"),
    }
    if scoring.get("reason"):
        out["reason"] = scoring["reason"]
    out.update(extra)
    for field in (
        "scored",
        "unscored",
        "clamped_evidence",
        "evidence_shapes_sent",
        "evidence_shape_warning",
        "max_items",
        "max_seconds",
        "aborted",
        "usage",
        "elapsed_s",
        "errors",
    ):
        if field in scoring:
            out[field] = scoring[field]
    if scoring.get("usage", {}).get("requests"):
        # Only claim a cost once one has actually been paid. The estimate used
        # to be emitted with the result even when no request had been sent.
        out["estimated_seconds_for_this_batch"] = extra.get("_estimate")
    out.pop("_estimate", None)
    out["caveats"] = list(decisions.CAVEATS)
    return out


#: One sentence, shared by both ranking tools, about how to see the cost first.
_COST_NOTE = (
    "This number is a measurement AFTER the fact. To see the cost before "
    "paying it, call the same tool with dry_run=True (deterministic list plus "
    "the estimate, no request sent) or decision_status() for the per-batch "
    "estimate."
)


def _dry_run(
    question: str,
    question_id: str,
    item_count: int,
    estimate: float,
    extra: dict[str, Any],
) -> dict[str, Any]:
    """Pre-flight result: the deterministic list and the cost, nothing asked.

    This sends NO request, not even a probe: a pre-flight that costs a round
    trip to report what a round trip costs is the thing it is meant to replace.
    So it reports the configuration only; call decision_status() separately if
    reachability matters.
    """
    try:
        config = decisions.DecisionConfig.from_env()
        server_info: dict[str, Any] = {
            "configured": config is not None,
            "reachable": "not checked: a dry run sends no request",
            "model": config.model if config else None,
            "url": config.url if config else None,
            "max_items": config.max_items if config else None,
            "max_seconds": config.max_seconds if config else None,
        }
    except decisions.DecisionConfigError as exc:
        server_info = {"configured": True, "reachable": False, "reason": str(exc)}
    out: dict[str, Any] = {
        "status": "dry_run",
        "ranking": "deterministic_fallback",
        "question": question,
        "question_id": question_id,
        "template_version": decisions.EVIDENCE_TEMPLATE_VERSION,
        "decision_server": server_info,
        "requests_planned": item_count,
        "estimated_seconds": estimate,
        "note": (
            "DRY RUN: no request was sent and no item was scored. The list below "
            "is in deterministic order. Re-run with dry_run=False to spend the "
            f"estimated {estimate}s."
        ),
    }
    extra.pop("_estimate", None)
    out.update(extra)
    out["caveats"] = list(decisions.CAVEATS)
    return out


@tool("Rank functions by a question")
def rank_functions(
    path: str,
    question: str,
    min_size: int = 0,
    limit: int = 50,
    dry_run: bool = False,
) -> str:
    """ORDER a function list by one question, using the optional local decision
    model. SCORING drops nothing: every candidate that reaches the scoring step
    is returned with its score, and no suspicious/clean or
    important/unimportant label is produced. Candidate SELECTION, however, is a
    filter: `limit` (default 50) and `min_size` cut the list deterministically
    before any scoring, and `functions_total` vs `candidates_total` vs
    `candidates_selected` in the result say how many functions each step left
    behind — absent from the output does NOT mean unimportant. This is a sort
    key, not a judgement. A LOW SCORE IS NOT A NEGATIVE ANSWER and is never a
    reason to skip a function — a measured true positive (96 bytes, 14 inbound
    refs, only memcpy) scored 0.1790 and came last of nine candidates.

    `question` must be ONE concrete condition ("Does this function read data
    from the network?"), not a compound sentence: measured, a multi-clause
    question collapsed the score spread of an 8-function set to 0.0047, which
    is inside paraphrase noise, while a single condition spread it over 0.63.
    Evidence is generated by code from one fixed template (name, size, inbound
    reference count, imported calls, referenced strings), so scores are
    comparable only against the other items of the same call.

    `min_size` and `limit` select candidates DETERMINISTICALLY before any
    scoring (by inbound reference count, then size, then name); the counts are
    reported. Each item also carries `fallback_rank_key` (inbound reference
    count) and its deterministic rank, so you can see where the model disagrees
    with plain reference counting. With no decision server configured the same
    full list is returned in deterministic order and status is "unavailable".

    `dry_run=True` returns that deterministic list and the wall-clock estimate
    WITHOUT sending a single request, so the cost can be read before it is
    paid. Scores must be calibrated on your own labelled data
    (eval/calibrate.py) before the order is worth anything; treat it as a hint,
    never as evidence.
    """
    try:
        _, prog = _program(path)
    except Exception as e:
        return _j({"error": str(e)})

    fm = prog.getFunctionManager()
    candidates = []
    functions_total = 0
    excluded_external = 0
    excluded_min_size = 0
    for f in fm.getFunctions(True):
        functions_total += 1
        body = f.getBody()
        size = body.getNumAddresses() if body else 0
        if size < min_size:
            excluded_min_size += 1
            continue
        try:
            if f.isExternal():
                excluded_external += 1
                continue
        except Exception:
            pass
        candidates.append(
            {
                "name": f.getName(),
                "entry": str(f.getEntryPoint()),
                "size": size,
                "xref_count": _xref_count(prog, f.getEntryPoint()),
                "_f": f,
            }
        )

    total = len(candidates)
    # Deterministic candidate selection and deterministic fallback order.
    candidates.sort(key=lambda c: (-c["xref_count"], -c["size"], c["name"]))
    selected = candidates[: max(0, limit)]

    enrichment_errors: list[dict[str, str]] = []

    def enrich(candidate, field, getter):
        """Run one enrichment step, counting a failure instead of hiding it."""
        try:
            return getter()
        except Exception as exc:  # a Ghidra API failure, not a missing value
            enrichment_errors.append(
                {"entry": candidate["entry"], "field": field,
                 "error": f"{type(exc).__name__}: {exc}"}
            )
            candidate["enrichment_error"] = (
                f"{field}: {type(exc).__name__}: {exc}"
            )
            return []

    items = []
    for position, c in enumerate(selected, start=1):
        c["deterministic_rank"] = position
        c["fallback_rank_key"] = c["xref_count"]
        c["imported_calls"] = enrich(
            c, "imported calls", lambda f=c["_f"]: _imported_calls(f)
        )
        c["referenced_strings"] = enrich(
            c, "referenced strings", lambda f=c["_f"]: _function_strings(prog, f, 4)
        )
        evidence, clamped = decisions.function_evidence(
            c["name"],
            c["size"],
            c["xref_count"],
            c["imported_calls"],
            c["referenced_strings"],
        )
        c["evidence"] = evidence
        c["evidence_clamped"] = clamped
        c.pop("_f", None)
        items.append({"key": c["entry"], "evidence": evidence})

    tokens = max(
        (decisions.estimate_tokens(i["evidence"]) for i in items), default=0
    )
    announced = decisions.estimate_batch_seconds(len(items), tokens)

    extra = {
        "path": str(Path(path).resolve()),
        "functions_total": functions_total,
        "excluded_external": excluded_external,
        "excluded_below_min_size": excluded_min_size,
        "candidates_total": total,
        "candidates_selected": len(selected),
        "not_selected": total - len(selected),
        "min_size": min_size,
        "limit": limit,
        "selection": (
            "deterministic: external stubs excluded, size >= min_size, then "
            "ordered by inbound reference count, size, name; first `limit` "
            "kept. functions_total is every function in the program, "
            "candidates_total what survived min_size and the external filter, "
            "candidates_selected what `limit` kept and the only ones scored"
        ),
        "_estimate": announced,
    }
    if enrichment_errors:
        extra["enrichment_failed"] = len(enrichment_errors)
        extra["enrichment_errors"] = enrichment_errors[:20]
        extra["enrichment_warning"] = (
            f"{len(enrichment_errors)} evidence field(s) could not be read from "
            "Ghidra and render as 'none', which is indistinguishable from "
            "genuinely having none. The order of this call is not meaningful "
            "for the affected items."
        )

    if dry_run:
        out = _dry_run(question, "rank_functions", len(items), announced, extra)
        _apply_ranks(selected, ranked_by_score=False)
        out["functions"] = selected
        return _j(out)

    scoring = decisions.score_items(
        items,
        "rank_functions",
        question,
        config=None,
    )
    scores = scoring.get("scores") or {}
    for c in selected:
        entry = scores.get(c["entry"]) or {}
        c["score"] = entry.get("score")
        c["score_raw"] = entry.get("raw")
        if entry.get("error"):
            c["score_error"] = entry["error"]

    ranked_by_score = scoring.get("status") in ("ok", "partial")
    if ranked_by_score:
        selected.sort(key=_score_sort_key)
    ranked, unranked = _apply_ranks(selected, ranked_by_score)
    extra["ranked"] = ranked
    extra["unranked"] = unranked
    if unranked:
        extra["unranked_note"] = (
            f"{unranked} item(s) carry rank null: they were never asked about "
            "(see each one's score_error), which is not the same as ranking low"
        )

    out = _rank_envelope(scoring, question, "rank_functions", extra)
    if "estimated_seconds_for_this_batch" in out:
        out["cost_note"] = _COST_NOTE
    out["functions"] = selected
    return _j(out)


@tool("Rank strings by a question")
def rank_strings(
    path: str,
    question: str,
    pattern: str = "",
    limit: int = 150,
    dry_run: bool = False,
) -> str:
    """ORDER interesting strings by one question. Same contract as
    rank_functions: a sort key, not a judgement; every candidate that passed
    the pre-filter is returned; nothing is filtered out by score and a low
    score is not a negative answer.

    Candidate selection is DETERMINISTIC and happens before any scoring: the
    `pattern` regex (case-sensitive, Python syntax) applied to the extracted
    strings, or, when `pattern` is empty, a named default pattern set for the
    classic classes of an embedded image (urls, IPv4, hostnames, credential
    words, key material, unix/windows paths, shell commands, config keys,
    format strings). The number of strings extracted, the number that passed
    the pre-filter and the number actually scored are all reported, as is the
    per-item evidence. Runs without Ghidra (lief + pure Python), so inbound
    reference counts are reported as unknown here; use xrefs(path, string) to
    resolve one.

    `matched_classes` and `fallback_rank_key` mean the same thing whether or
    not a custom `pattern` is given: the named classes are always computed as a
    description of the string, and the fallback key is always the number of
    matched classes, then length. `pattern` only decides which strings are
    candidates.

    Keep `question` to ONE concrete condition. With no decision server
    configured the same full list comes back ordered by the deterministic
    fallback key and status is "unavailable". `dry_run=True` returns that list
    and the wall-clock estimate without sending a request, so the cost can be
    read before it is paid. Calibrate with eval/calibrate.py before trusting
    the order.
    """
    p = Path(path)
    if not p.exists():
        return _j({"error": f"file not found: {p}"})

    try:
        matcher = re.compile(pattern) if pattern else re.compile(
            decisions.default_string_pattern()
        )
    except re.error as e:
        return _j({"error": f"bad pattern {pattern!r}: {e}"})

    min_len = 5
    extract_limit = 200000
    extracted = firmware.extract_strings(
        str(p), min_len=min_len, encoding="both", limit=extract_limit
    )
    ranges = _section_ranges(str(p))

    # `count` is the untruncated total; `strings` is cut to extract_limit. The
    # pre-filter only ever sees the truncated list, so reporting `count` as the
    # number examined would claim the tail of a large image was looked at.
    examined = extracted.get("strings", [])
    truncated = bool(extracted.get("truncated"))

    candidates = []
    for s in examined:
        text = s["s"]
        if not matcher.search(text):
            continue
        # Always computed: the classes describe the string, they do not select
        # it. Forcing them to [] under a custom pattern silently turned
        # fallback_rank_key into plain string length and collapsed the first two
        # keys of the deterministic sort into the same value.
        classes = decisions.classify_string(text)
        candidates.append(
            {
                "string": text,
                "offset": s["offset"],
                "hex_offset": hex(s["offset"]),
                "encoding": s["enc"],
                "section": _section_at(s["offset"], ranges),
                "matched_classes": classes,
                "fallback_rank_key": len(classes),
            }
        )

    matched = len(candidates)
    candidates.sort(
        key=lambda c: (-c["fallback_rank_key"], -len(c["string"]), c["offset"])
    )
    selected = candidates[: max(0, limit)]

    items = []
    for position, c in enumerate(selected, start=1):
        c["deterministic_rank"] = position
        evidence, clamped = decisions.string_evidence(
            c["string"],
            section=c["section"],
            xref_count=None,
            offset=c["offset"],
            encoding=c["encoding"],
        )
        c["evidence"] = evidence
        c["evidence_clamped"] = clamped
        items.append({"key": f"{c['offset']}:{c['encoding']}", "evidence": evidence})

    tokens = max(
        (decisions.estimate_tokens(i["evidence"]) for i in items), default=0
    )
    announced = decisions.estimate_batch_seconds(len(items), tokens)

    extra = {
        "path": str(p.resolve()),
        "strings_extracted": extracted.get("count", 0),
        "strings_examined": len(examined),
        "strings_truncated": truncated,
        "extract_limit": extract_limit,
        "min_len": min_len,
        "prefilter_matched": matched,
        "candidates_selected": len(selected),
        "not_selected": matched - len(selected),
        "limit": limit,
        "pattern": pattern or "<default pattern set>",
        "pattern_classes": [name for name, _ in decisions.DEFAULT_STRING_PATTERNS],
        "selection": (
            "deterministic regex pre-filter over the extracted strings, then by "
            "matched class count, length, offset; first `limit` kept"
        ),
        "_estimate": announced,
    }
    if truncated:
        extra["truncation_warning"] = (
            f"string extraction stopped at extract_limit={extract_limit}: "
            f"{extracted.get('count', 0)} strings were found but only the first "
            f"{len(examined)} (by file offset) reached the pre-filter, so the "
            "tail of the file was not examined at all"
        )

    if dry_run:
        out = _dry_run(question, "rank_strings", len(items), announced, extra)
        _apply_ranks(selected, ranked_by_score=False)
        out["strings"] = selected
        return _j(out)

    scoring = decisions.score_items(items, "rank_strings", question, config=None)
    scores = scoring.get("scores") or {}
    for c in selected:
        entry = scores.get(f"{c['offset']}:{c['encoding']}") or {}
        c["score"] = entry.get("score")
        c["score_raw"] = entry.get("raw")
        if entry.get("error"):
            c["score_error"] = entry["error"]

    ranked_by_score = scoring.get("status") in ("ok", "partial")
    if ranked_by_score:
        selected.sort(key=_score_sort_key)
    ranked, unranked = _apply_ranks(selected, ranked_by_score)
    extra["ranked"] = ranked
    extra["unranked"] = unranked
    if unranked:
        extra["unranked_note"] = (
            f"{unranked} item(s) carry rank null: they were never asked about "
            "(see each one's score_error), which is not the same as ranking low"
        )

    out = _rank_envelope(scoring, question, "rank_strings", extra)
    if "estimated_seconds_for_this_batch" in out:
        out["cost_note"] = _COST_NOTE
    out["strings"] = selected
    return _j(out)


@tool("Ranking layer status")
def decision_status() -> str:
    """Report whether the optional decision-ranking layer is configured and
    reachable, which model answers, and the measured limits that constrain how
    its output may be used. Call this before rank_functions / rank_strings to
    know whether you will get scores or the deterministic fallback order, and
    what a batch will cost in wall-clock seconds. The repository works fully
    without a decision server."""
    status = decisions.probe()
    status["env"] = {
        "RE_WORKBENCH_DECISION_URL": "loopback only (127.0.0.1 / localhost / ::1)",
        "RE_WORKBENCH_DECISION_MODEL": decisions.DEFAULT_MODEL,
        "RE_WORKBENCH_DECISION_TIMEOUT": decisions.DEFAULT_TIMEOUT,
        "RE_WORKBENCH_DECISION_MAX_ITEMS": decisions.DEFAULT_MAX_ITEMS,
        "RE_WORKBENCH_DECISION_MAX_SECONDS": decisions.DEFAULT_MAX_SECONDS,
        "RE_WORKBENCH_DECISION_MAX_CONSECUTIVE_ERRORS": (
            decisions.DEFAULT_MAX_CONSECUTIVE_ERRORS
        ),
    }
    status["evidence"] = {
        "template_version": decisions.EVIDENCE_TEMPLATE_VERSION,
        "max_tokens_per_item": decisions.MAX_EVIDENCE_TOKENS,
        "generated_by": "code, from one fixed template per item type",
    }
    status["cost"] = {
        "measured_latency_tokens_to_seconds": [
            list(pair) for pair in decisions.MEASURED_LATENCY
        ],
        "one_request_per_item": True,
        "estimated_seconds_for_50_items": decisions.estimate_batch_seconds(50),
        "estimated_seconds_for_150_items": decisions.estimate_batch_seconds(150),
        "batch_deadline_seconds": decisions.DEFAULT_MAX_SECONDS,
        "per_batch_estimate_before_running": (
            "call rank_functions / rank_strings with dry_run=True: it returns "
            "the deterministic list and this batch's estimate without sending "
            "a single request"
        ),
    }
    status["measured_limits"] = [
        "Latency is super-linear in state length: 76 tokens 0.57 s, 241 tokens "
        "1.61 s, 961 tokens 7.08 s, 3061 tokens 30.6 s.",
        "Scores are banded: all 41 measurements fell inside [0.1774, 0.8384], "
        "so absolute thresholds cannot fire.",
        "A low score is not a negative answer; a measured true positive scored "
        "0.1790 and ranked last of nine.",
        "An absolute flag rule (>= 0.80) flagged 7 of 7 files in a real set.",
        "Class margin (0.0015) measured smaller than paraphrase noise (0.0041), "
        "hence code-generated evidence and single-condition questions.",
        "Ranking several candidates in one call inverted the order, hence one "
        "request per item.",
        "Role labelling did not generalise, hence no persistent write "
        "(rename_function / set_comment) is ever derived from a score.",
        "Per-request timeouts are additive: 5 items against a sleeping server "
        "with a 1 s per-request timeout took 5.03 s, so every batch runs under "
        f"one wall-clock deadline ({decisions.DEFAULT_MAX_SECONDS}s by default).",
    ]
    status["caveats"] = list(decisions.CAVEATS)
    return _j(status)


def _apply_plugin_options() -> None:
    """Fold the plugin's options into the variables Ghidra and JPype read.

    A plugin option wins over the inherited environment. A host substitutes an
    unset option or variable with an empty string, and an empty JAVA_HOME is
    worse than none (it stops the JDK being found at all), so empty values are
    removed rather than passed on.
    """
    for option, variable in (
        ("RE_WORKBENCH_GHIDRA_DIR", "GHIDRA_INSTALL_DIR"),
        ("RE_WORKBENCH_JAVA_HOME", "JAVA_HOME"),
    ):
        value = os.environ.get(option, "").strip()
        if value and not value.startswith("${"):
            os.environ[variable] = str(Path(value).expanduser())
        current = os.environ.get(variable)
        if current is not None and (not current.strip() or current.startswith("${")):
            del os.environ[variable]


def main() -> None:
    """Serve over stdio, keeping the protocol stream clean.

    The JVM, Ghidra's loggers and native libraries write to file descriptor 1
    whenever they like, and one stray line there corrupts the JSON-RPC stream.
    So the real stdout is duplicated for MCP's exclusive use and fd 1 is
    pointed at stderr before anything else can write to it.
    """
    import logging
    from io import TextIOWrapper

    from mcp.server.stdio import stdio_server

    logging.getLogger("mcp").setLevel(logging.WARNING)

    _apply_plugin_options()
    protocol_fd = os.dup(1)
    os.dup2(2, 1)
    sys.stdout = sys.stderr
    atexit.register(ghidra_session.close_all)

    async def serve() -> None:
        out = anyio.wrap_file(TextIOWrapper(os.fdopen(protocol_fd, "wb"), encoding="utf-8"))
        async with stdio_server(stdout=out) as (reader, writer):
            await mcp._mcp_server.run(
                reader, writer, mcp._mcp_server.create_initialization_options()
            )

    anyio.run(serve)


if __name__ == "__main__":
    main()

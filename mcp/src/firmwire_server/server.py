"""FirmWire MCP server.

A companion to the Ghidra-backed re-workbench server, aimed at cellular
baseband firmware: Samsung Shannon and MediaTek modem images, driven through
FirmWire (https://github.com/FirmWire/FirmWire).

Two tiers, cheapest first:

  * Static (pure Python, instant, no Docker): identify the vendor and SoC, walk
    the Shannon TOC / detect MediaTek md1rom, list sections with entropy and
    load addresses, pull filtered strings, and enumerate the SoCs, loaders and
    injectable modkit modules FirmWire supports. These never boot anything.
  * Dynamic (shells out to the FirmWire Docker images): boot an image and read
    the result, snapshot at an address, triage a single fuzz input with
    coverage, run AFL campaigns as background jobs, replay crash logs, and read
    back snapshots, coverage, crashes and guest logs.

Design, matching re-workbench: results are text built for a model (compact JSON
for records, TSV for listings, every listing paged with a total); tool bodies
run on worker threads so a long boot never stalls the protocol; a failure comes
back as an actionable message, never as a dropped connection; and nothing but
JSON-RPC reaches the real stdout (see main()).
"""

from __future__ import annotations

import atexit
import functools
import inspect
import json
import math
import os
import sys
from pathlib import Path
from typing import Any

import anyio
from mcp.server.fastmcp import FastMCP
from mcp.types import ToolAnnotations

from . import __version__, artifacts, modem, runner

INSTRUCTIONS = """\
Baseband firmware analysis with FirmWire: Samsung Shannon and MediaTek modem \
images. Work cheapest-first — the static tools need nothing installed; the \
dynamic ones shell out to the FirmWire Docker images.

1. inspect_modem(path) — instant, no emulator: vendor, detected SoC (and \
whether FirmWire supports it), arch, and every firmware section with its load \
address, size and entropy. Run this first on any modem.bin / CP image.
2. list_sections / modem_strings(section="MAIN") / read_section — drill into \
the table of contents; detect_soc(path) is the one-line SoC check.
3. list_socs / list_loaders / list_modules — what FirmWire supports and which \
injectable task + fuzzer modules (modkit) are built in the tree.
4. firmwire_status() — is the dynamic tier wired up (FIRMWIRE_DIR, Docker, \
images)? Run it before the dynamic tools and when one reports a config gap.
5. boot(path, timeout=...) — emulate the modem and read back whether it \
initialized and reached its task loop (emulation runs until the timeout; that \
is normal). snapshot_at=ADDR saves a restore point.
6. fuzz_triage(path, module, input_file) — run one input through a fuzzer \
module headlessly and get crash/coverage. start_fuzz(...) launches a full AFL \
campaign as a background job; track it with list_fuzz_jobs / fuzz_job_status \
and stop it with stop_fuzz_job.
7. list_snapshots / read_coverage / list_crashes / fuzzer_stats / read_guestlog \
— read what a run left in its workspace or AFL output directory.

Conventions: `path` is an absolute path to a modem image; set FIRMWIRE_MODEM to \
make it default. Addresses are hex. Module names come from list_modules \
(e.g. a shannon fuzzer like `lte_rrc` or `gsm_sm`). Listings are TSV with a \
first line giving the total and the next offset.\
"""

mcp = FastMCP("firmwire", instructions=INSTRUCTIONS)


# --------------------------------------------------------------------------
# Output helpers (compact JSON / TSV, strict against non-finite floats)
# --------------------------------------------------------------------------
def _strict(obj: Any) -> Any:
    if isinstance(obj, float):
        return obj if math.isfinite(obj) else None
    if isinstance(obj, dict):
        return {k: _strict(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [_strict(v) for v in obj]
    return obj


def _j(obj: Any) -> str:
    return json.dumps(
        _strict(obj), separators=(",", ":"), default=str, allow_nan=False, ensure_ascii=False
    )


def _page_header(noun: str, total: int, offset: int, shown: int) -> str:
    if shown == 0:
        return f"0 of {total} {noun} (offset {offset} is past the end)"
    text = f"{noun} {offset + 1}-{offset + shown} of {total}"
    if offset + shown < total:
        text += f"; more: offset={offset + shown}"
    return text


def _safe(fn, *args, **kwargs) -> str:
    try:
        return fn(*args, **kwargs)
    except FileNotFoundError as e:
        return _j({"error": str(e), "hint": "pass an absolute path to an existing file"})
    except modem.ModemParseError as e:
        return _j({"error": f"parse: {e}",
                   "hint": "is this a Shannon TOC or MTK md1rom image? Try inspect_modem."})
    except RuntimeError as e:
        return _j({"error": str(e)})
    except Exception as e:  # a tool must never take the transport down
        return _j({"error": f"{type(e).__name__}: {e}"})


def tool(title: str, *, read_only: bool = True, idempotent: bool = True,
         destructive: bool = False, open_world: bool = False):
    """Register a sync tool body as an MCP tool (runs on a worker thread)."""

    def register(fn):
        @functools.wraps(fn)
        async def runner_(*args, **kwargs):
            return await anyio.to_thread.run_sync(
                functools.partial(_safe, fn, *args, **kwargs)
            )

        mcp.add_tool(
            runner_,
            name=fn.__name__,
            title=title,
            description=inspect.cleandoc(fn.__doc__ or ""),
            annotations=ToolAnnotations(
                title=title,
                readOnlyHint=read_only,
                destructiveHint=destructive,
                idempotentHint=idempotent,
                openWorldHint=open_world,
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


def _modem_path(path: str | None) -> str:
    """Resolve the modem image: the given path, else $FIRMWIRE_MODEM."""
    if not path:
        default = runner.config()["default_modem"]
        if not default:
            raise RuntimeError("no modem path given and FIRMWIRE_MODEM is not set")
        path = default
    return _existing(path)


def _shannon_sections(path: str) -> tuple[bytes, str, dict[str, Any], list[modem.TOCEntry]]:
    data, container, cinfo = modem.resolve_image(path)
    if not cinfo["decompressed"]:
        raise modem.ModemParseError(
            f"image is {container}-compressed and could not be decompressed here; "
            "point at the raw/decompressed modem image, or install the 'lz4' tool"
        )
    vendor = modem.detect_vendor(data)
    if vendor != "shannon":
        raise modem.ModemParseError(
            f"not a Shannon TOC image (detected vendor: {vendor or 'unknown'})"
        )
    return data, container, cinfo, modem.parse_shannon(data)


# --------------------------------------------------------------------------
# Tier 1 — static inspection (no emulator, no Docker)
# --------------------------------------------------------------------------
@tool("Inspect a modem image")
def inspect_modem(path: str) -> str:
    """Static, instant identification of a baseband firmware image WITHOUT
    booting FirmWire — run this first on any modem.bin / CP image.

    Detects the vendor (Samsung Shannon or MediaTek), transparently handles an
    LZ4-framed or tar-wrapped container, and for Shannon walks the TOC: the
    guessed SoC (with the version banner and whether FirmWire has a SoC
    definition for it), the CPU architecture, and every section with its file
    offset, guest load address, size, CRC and entropy. Returns compact JSON.
    """
    path = _existing(path)
    data, container, cinfo = modem.resolve_image(path)
    result: dict[str, Any] = {
        "path": path,
        "file_size": cinfo["stored_size"],
        "container": container,
    }
    if not cinfo["decompressed"]:
        result["vendor"] = "unknown"
        result["note"] = (
            f"{container}-compressed; could not decompress here. Point at the raw "
            "modem image or install the 'lz4' tool for full static parsing. "
            "The dynamic boot tool can load a compressed image directly."
        )
        return _j(result)

    vendor = modem.detect_vendor(data)
    result["vendor"] = vendor or "unknown"
    if cinfo.get("decompressed_size"):
        result["decompressed_size"] = cinfo["decompressed_size"]

    if vendor == "shannon":
        entries = modem.parse_shannon(data)
        soc = None
        main = next((e for e in entries if e.name == "MAIN"), None)
        if main is not None and not main.meta_section:
            soc = modem.guess_soc(data[main.offset : main.offset + main.size])
        if soc:
            result["soc"] = soc["soc"]
            result["soc_banner"] = soc["banner"]
            if soc["date"]:
                result["soc_date"] = soc["date"]
            result["firmwire_supported"] = soc["soc"] in modem.SHANNON_SOCS
            result["arch"] = modem.soc_arch(soc["soc"])
        result["section_count"] = len(entries)
        result["sections"] = [e.as_dict(data) for e in entries]
    elif vendor == "mtk":
        result["note"] = (
            "MediaTek md1rom detected by magic. Full section/symbol walking needs "
            "FirmWire's loader — use boot() or list it via a dynamic run."
        )
    else:
        result["note"] = "unrecognized container (neither Shannon TOC nor MTK md1rom magic)"
    return _j(result)


@tool("List modem sections")
def list_sections(path: str, offset: int = 0, limit: int = 100) -> str:
    """TSV of the firmware sections in a Shannon TOC image: name, file offset,
    size, guest load address, entropy and whether the entry is a memory-map
    placeholder (meta). Columns are tab-separated; the first line gives the
    total and the next offset. Use inspect_modem for the full picture.
    """
    path = _existing(path)
    data, _, _, entries = _shannon_sections(path)
    total = len(entries)
    rows = entries[offset : offset + limit]
    out = [_page_header("sections", total, offset, len(rows))]
    out.append("name\toffset\tsize\tload_address\tentropy\tmeta")
    for e in rows:
        d = e.as_dict(data)
        out.append("\t".join([
            e.name, f"0x{e.offset:x}", f"0x{e.size:x}",
            f"0x{e.load_address & 0xFFFFFFFF:x}",
            str(d.get("entropy", "")), "yes" if e.meta_section else "no",
        ]))
    return "\n".join(out)


@tool("Detect the SoC")
def detect_soc(path: str) -> str:
    """One-line Shannon SoC identification from the MAIN section's version
    banner: the SoC id (e.g. S318AP), its build date if present, whether
    FirmWire has a SoC definition for it, and the implied CPU family.
    """
    path = _existing(path)
    data, _, _, entries = _shannon_sections(path)
    main = next((e for e in entries if e.name == "MAIN"), None)
    if main is None or main.meta_section:
        return _j({"error": "no MAIN section to read a SoC banner from"})
    soc = modem.guess_soc(data[main.offset : main.offset + main.size])
    if not soc:
        return _j({"soc": None, "note": "could not match a Shannon SoC version banner"})
    return _j({
        "soc": soc["soc"],
        "banner": soc["banner"],
        "date": soc["date"],
        "firmwire_supported": soc["soc"] in modem.SHANNON_SOCS,
        "arch": modem.soc_arch(soc["soc"]),
    })


@tool("Strings from a modem image")
def modem_strings(
    path: str, section: str | None = None, kind: str = "interesting",
    pattern: str | None = None, minlen: int = 5, offset: int = 0, limit: int = 200,
) -> str:
    """Extract printable strings from a Shannon image, filtered — never a raw
    dump. Scope to one section with section="MAIN" (far smaller than the whole
    file). kind="interesting" keeps baseband/version/diagnostic strings;
    pass a regex `pattern` to hunt specifically (it overrides kind). Output is
    TSV: file offset (hex) and text, paged with a total.
    """
    path = _existing(path)
    data, _, _, entries = _shannon_sections(path)
    base = 0
    blob = data
    if section:
        entry = next((e for e in entries if e.name == section), None)
        if entry is None:
            return _j({"error": f"no section named {section}",
                       "sections": [e.name for e in entries]})
        if entry.meta_section:
            return _j({"error": f"{section} is a memory-map placeholder with no file data"})
        base = entry.offset
        blob = data[entry.offset : entry.offset + entry.size]

    hits = list(modem.filter_strings(blob, minlen=minlen, kind=kind, pattern=pattern))
    total = len(hits)
    rows = hits[offset : offset + limit]
    out = [_page_header("strings", total, offset, len(rows))]
    for off, text in rows:
        out.append(f"0x{base + off:x}\t{text}")
    return "\n".join(out)


@tool("Read raw bytes of a section")
def read_section(path: str, section: str, offset: int = 0, length: int = 256) -> str:
    """Hexdump bytes from a named Shannon section — for peeking at a header or
    a specific structure. `offset` is relative to the section start. Returns a
    classic offset / hex / ASCII dump (length capped at 4096).
    """
    path = _existing(path)
    data, _, _, entries = _shannon_sections(path)
    entry = next((e for e in entries if e.name == section), None)
    if entry is None:
        return _j({"error": f"no section named {section}",
                   "sections": [e.name for e in entries]})
    if entry.meta_section:
        return _j({"error": f"{section} is a memory-map placeholder with no file data"})
    length = max(1, min(length, 4096))
    chunk = data[entry.offset + offset : entry.offset + offset + length]
    lines = []
    for i in range(0, len(chunk), 16):
        row = chunk[i : i + 16]
        hexpart = " ".join(f"{b:02x}" for b in row).ljust(47)
        asc = "".join(chr(b) if 0x20 <= b < 0x7F else "." for b in row)
        guest = (entry.load_address & 0xFFFFFFFF) + offset + i
        lines.append(f"{guest:08x}  {hexpart}  {asc}")
    return "\n".join(lines) if lines else _j({"note": "no bytes at that offset"})


# --------------------------------------------------------------------------
# Enumeration (static registries + the FirmWire tree)
# --------------------------------------------------------------------------
@tool("List supported SoCs")
def list_socs() -> str:
    """The baseband SoCs FirmWire has definitions for, by family. Shannon
    Cortex-R SoCs are LTE modems; Cortex-A are the 5G/NR ones. MediaTek is
    detected generically from md1rom rather than per-SoC.
    """
    return _j({
        "shannon_cortex_r_lte": modem.SHANNON_CORTEX_R_SOC,
        "shannon_cortex_a_5g": modem.SHANNON_CORTEX_A_SOC,
        "mediatek": "generic md1rom (no per-SoC table)",
    })


@tool("List loaders")
def list_loaders() -> str:
    """The firmware loaders FirmWire ships and their loader-specific arguments
    (passed to the dynamic tools as e.g. shannon-loader-nv-data). Static info;
    it does not read the tree.
    """
    return _j({
        "loaders": [
            {"name": "shannon", "detects": "Shannon TOC (magic 'TOC'); .bin, LZ4 or tar",
             "args": {"nv_data": "path to an NV_DATA.bin file"}},
            {"name": "mtk", "detects": "MediaTek md1rom (magic 0x58881688); .img or tar",
             "args": {"nv_data": "path to an MTK vendor data directory (default ./mnt)"}},
        ]
    })


@tool("List modkit modules")
def list_modules() -> str:
    """Enumerate the injectable modkit modules in the FirmWire tree (needs
    FIRMWIRE_DIR): per vendor, the task module sources (-t / --module), the
    fuzzer modules (--fuzz), and which have been built (the .bin/.elf in
    modkit/<vendor>/build). Use these names with fuzz_triage / start_fuzz.
    """
    return _j(artifacts.list_modules(runner.config()))


@tool("FirmWire dynamic-tier status")
def firmwire_status() -> str:
    """Report the resolved configuration and whether the dynamic tier is ready:
    FIRMWIRE_DIR is a real FirmWire tree, the Docker runner works, and the boot
    and fuzz images exist. Lists actionable gaps. Run this before the dynamic
    tools or when one reports a configuration problem. The static tools work
    regardless of what this reports.
    """
    return _j(runner.doctor(runner.config()))


# --------------------------------------------------------------------------
# Tier 2 — dynamic (shells out to the FirmWire Docker images)
# --------------------------------------------------------------------------
def _summarize_run(res: dict[str, Any]) -> dict[str, Any]:
    """Pull the signal out of a FirmWire run's combined output."""
    text = (res.get("stdout", "") + "\n" + res.get("stderr", ""))
    markers = {
        "loaded": "get_machine" in text or "initializing" in text.lower(),
        "initialized": "initialization time took" in text.lower(),
        "started": "Starting emulator" in text,
        "load_failed": "Failed to load firmware" in text,
        "init_failed": "Machine failed to initialize" in text,
        "task_inject_failed": "Unable to load task" in text,
    }
    soc = None
    for line in text.splitlines():
        if "SoC" in line or "modem_soc" in line:
            soc = line.strip()[:160]
            break
    return {
        "returncode": res["returncode"],
        "timed_out": res["timed_out"],
        "elapsed": res["elapsed"],
        "signals": {k: v for k, v in markers.items() if v},
        "soc_line": soc,
    }


def _tail(text: str, n: int = 60) -> list[str]:
    return text.splitlines()[-n:]


@tool("Boot a modem image", read_only=False, idempotent=False, open_world=True)
def boot(
    path: str | None = None, timeout: int = 240, workspace: str | None = None,
    snapshot_at: str | None = None, stop: bool = False, extra_args: str | None = None,
) -> str:
    """Boot a baseband image in FirmWire and report what happened — did the
    loader identify it, did the machine initialize, did it reach its task loop.

    Emulation does not exit on its own, so unless you pass stop=True the run
    ends at `timeout` seconds (that is expected, not a failure). snapshot_at is
    "ADDR,name" to save a restore point when an address is first reached;
    workspace is a host directory to persist snapshots into (otherwise
    ephemeral). extra_args is a raw string of extra FirmWire flags. Returns a
    summary plus the tail of the boot log. Needs the dynamic tier
    (firmwire_status).
    """
    import shlex

    cfg = runner.config()
    modem_path = _modem_path(path)
    fw_args: list[str] = []
    if stop:
        fw_args.append("-S")
    if snapshot_at:
        fw_args += ["--snapshot-at", snapshot_at]
    if extra_args:
        fw_args += shlex.split(extra_args)
    res = runner.run_bounded(cfg, modem_path, fw_args, timeout=timeout, ws_host=workspace)
    summary = _summarize_run(res)
    summary["workspace"] = workspace
    summary["log_tail"] = _tail(res["stdout"] + "\n" + res["stderr"])
    summary["command"] = res["argv"]
    return _j(summary)


@tool("Triage one fuzz input", read_only=False, idempotent=False, open_world=True)
def fuzz_triage(
    module: str, input_file: str, path: str | None = None,
    timeout: int = 300, workspace: str | None = None,
) -> str:
    """Run a single test case through a fuzzer module headlessly (FirmWire
    --fuzz-triage), with debug hooks on and coverage saved. Reports whether the
    input crashed the baseband (and where), plus the coverage CSV written to
    the workspace. `module` is a fuzzer from list_modules (e.g. lte_rrc);
    `input_file` is an absolute path to one test case. Use this to reproduce
    and localize a crash found by start_fuzz. Needs the dynamic tier.
    """
    cfg = runner.config()
    modem_path = _modem_path(path)
    input_file = _existing(input_file)
    inp = Path(input_file)
    # FirmWire reads --fuzz-input as a path it can open. The local runner uses
    # it as-is; the docker runner only sees files it mounts, so the input must
    # sit beside the modem (mounted read-only at /modem) and is passed from there.
    if cfg["runner"] == "docker":
        if inp.parent != Path(modem_path).parent:
            return _j({"error": "with the docker runner, place the fuzz input in the same "
                                "directory as the modem image so it is mounted",
                       "input_dir": str(inp.parent), "modem_dir": str(Path(modem_path).parent)})
        fw_args = ["--fuzz-triage", module, "--fuzz-input", f"/modem/{inp.name}"]
    else:
        fw_args = ["--fuzz-triage", module, "--fuzz-input", str(inp)]
    res = runner.run_bounded(cfg, modem_path, fw_args, timeout=timeout, ws_host=workspace)
    text = res["stdout"] + "\n" + res["stderr"]
    crashed = any(m in text for m in ("CRASH", "Crash", "SIGSEGV", "abort", "PREFETCH ABORT",
                                      "DATA ABORT", "exception", "panic"))
    summary = _summarize_run(res)
    summary["module"] = module
    summary["input"] = input_file
    summary["crash_detected"] = crashed
    summary["workspace"] = workspace
    summary["log_tail"] = _tail(text, 80)
    return _j(summary)


@tool("Start an AFL fuzz campaign", read_only=False, idempotent=False, open_world=True)
def start_fuzz(
    module: str, input_dir: str, path: str | None = None, ws_name: str | None = None,
    role: str | None = None, afl_timeout_ms: int = 5000,
    env: str | None = None, extra_args: str | None = None,
) -> str:
    """Launch a full AFL fuzzing campaign against a fuzzer module as a detached
    background job (uses the fuzz Docker image). Returns a job id; the campaign
    keeps running after this call. Track it with list_fuzz_jobs /
    fuzz_job_status and end it with stop_fuzz_job.

    `module` is a fuzzer from list_modules; `input_dir` is a host directory of
    seed test cases (mounted read-only). AFL drives FirmWire with the standard
    campaign flags; `afl_timeout_ms` is AFL's per-exec -t. `role` is "main" or
    "secondary" for a multi-core fleet. `env` passes extra container env as
    "K=V,K=V" — use it for a harness-specific variable (e.g.
    FW_S318_FORCE_HARNESS=1). `extra_args` are extra FirmWire flags. Output
    (queue, crashes, hangs, fuzzer_stats) lands under the job's workspace
    (/fuzz/out) for the artifact tools. Needs the docker runner. For a single
    input, use fuzz_triage instead.
    """
    import shlex

    cfg = runner.config()
    modem_path = _modem_path(path)
    env_map: dict[str, str] = {}
    if env:
        for pair in env.split(","):
            pair = pair.strip()
            if "=" in pair:
                k, _, v = pair.partition("=")
                env_map[k.strip()] = v.strip()
    rec = runner.start_fuzz_job(
        cfg, modem_path, input_dir, module,
        ws_name=ws_name, role=role, afl_timeout_ms=afl_timeout_ms,
        env=env_map or None, extra_fw_args=shlex.split(extra_args) if extra_args else None,
    )
    return _j({
        "job_id": rec["id"],
        "container": rec["container"],
        "module": module,
        "workspace": rec["workspace"],
        "out_dir": rec["out_dir"],
        "note": "campaign running in the background; use fuzz_job_status(job_id) to check it",
    })


@tool("List fuzz jobs")
def list_fuzz_jobs() -> str:
    """List the background fuzz jobs this server has started, with each one's
    container state (running / exited / gone). Details and AFL stats come from
    fuzz_job_status.
    """
    cfg = runner.config()
    jobs = runner.load_jobs(cfg)
    out = []
    for j in jobs:
        state = runner.container_state(cfg, j["container"])
        out.append({
            "job_id": j["id"],
            "kind": j["kind"],
            "module": j.get("module"),
            "status": state.get("Status", "gone"),
            "workspace": j["workspace"],
        })
    return _j({"count": len(out), "jobs": out})


@tool("Fuzz job status")
def fuzz_job_status(job_id: str) -> str:
    """Full status of one background fuzz job: its container state, the tail of
    its log, and the AFL fuzzer_stats (execs, speed, crashes, hangs, coverage)
    read from its workspace.
    """
    cfg = runner.config()
    job = runner.get_job(cfg, job_id)
    state = runner.container_state(cfg, job["container"])
    result: dict[str, Any] = {
        "job_id": job_id,
        "container_status": state.get("Status", "gone"),
        "exit_code": state.get("ExitCode"),
        "started": job["started"],
        "workspace": job["workspace"],
        "log_tail": runner.container_logs(cfg, job["container"], 40).splitlines()[-40:],
    }
    try:
        result["afl"] = artifacts.read_fuzzer_stats(job["workspace"])
    except RuntimeError as e:
        result["afl"] = {"note": str(e)}
    return _j(result)


@tool("Stop a fuzz job", read_only=False, idempotent=True, destructive=True, open_world=True)
def stop_fuzz_job(job_id: str) -> str:
    """Stop a background fuzz job's container and drop its record. The workspace
    (corpus, crashes, stats) is left on disk for the artifact tools.
    """
    return _j(runner.stop_job(runner.config(), job_id))


@tool("Replay a crash log", read_only=False, idempotent=False, open_world=True)
def replay_crash(
    crashlog: str, module: str, path: str | None = None, timeout: int = 300,
    workspace: str | None = None,
) -> str:
    """Replay a persistent-mode crash log written during fuzzing
    (--fuzz-crashlog-replay) to reproduce the crashing input sequence against a
    fuzzer module. Reports whether the crash reproduced and the log tail.
    """
    cfg = runner.config()
    modem_path = _modem_path(path)
    crashlog = _existing(crashlog)
    cl = Path(crashlog)
    if cfg["runner"] == "docker" and cl.parent != Path(modem_path).parent:
        return _j({"error": "with the docker runner, place the crash log in the modem's "
                            "directory so it is mounted"})
    cl_arg = f"/modem/{cl.name}" if cfg["runner"] == "docker" else str(cl)
    fw_args = ["--fuzz", module, "--fuzz-crashlog-replay", cl_arg]
    res = runner.run_bounded(cfg, modem_path, fw_args, timeout=timeout, ws_host=workspace)
    text = res["stdout"] + "\n" + res["stderr"]
    summary = _summarize_run(res)
    summary["module"] = module
    summary["crashlog"] = crashlog
    summary["crash_reproduced"] = any(
        m in text for m in ("CRASH", "SIGSEGV", "ABORT", "abort", "exception", "panic")
    )
    summary["log_tail"] = _tail(text, 80)
    return _j(summary)


# --------------------------------------------------------------------------
# Tier 3 — artifacts (read what a run produced)
# --------------------------------------------------------------------------
@tool("List workspace snapshots")
def list_snapshots(workspace: str) -> str:
    """List the QEMU snapshots saved in a workspace (its snapshots.qcow2): each
    one's name, id and VM state size. Uses qemu-img (locally, or inside the
    FirmWire image).
    """
    return _j(artifacts.list_snapshots(runner.config(), workspace))


@tool("Read coverage")
def read_coverage(workspace: str, input_name: str | None = None) -> str:
    """Summarize the basic-block coverage CSVs a --fuzz-triage run wrote to a
    workspace (coverage/coverage_<input>.csv): rows and unique blocks per file.
    Optionally filter to CSVs whose name contains `input_name`.
    """
    return _j(artifacts.read_coverage(workspace, input_name))


@tool("List crashes and hangs")
def list_crashes(fuzz_dir: str, limit: int = 100) -> str:
    """Scan an AFL output directory (recursively) for crash and hang test cases
    and list them with their instance, filename, path and size, plus totals.
    Point `fuzz_dir` at a job workspace or an AFL output tree.
    """
    return _j(artifacts.list_crashes(fuzz_dir, limit))


@tool("Read AFL fuzzer stats")
def fuzzer_stats(fuzz_dir: str) -> str:
    """Parse the AFL fuzzer_stats file(s) under a directory: execs done and per
    second, corpus/paths, unique crashes and hangs, cycles, coverage and
    stability — per fuzzer instance.
    """
    return _j(artifacts.read_fuzzer_stats(fuzz_dir))


@tool("Read a guest log")
def read_guestlog(path: str, grep: str | None = None, tail: int | None = None) -> str:
    """Read a FirmWire guest log (the baseband's own log stream), from a file
    or a workspace directory. Filter lines with a regex `grep` and/or keep only
    the last `tail` lines. Reports totals so nothing is silently cut.
    """
    return _j(artifacts.read_guestlog(path, grep, tail))


# --------------------------------------------------------------------------
def main() -> None:
    """Serve over stdio, keeping the protocol stream clean.

    Subprocesses (docker, qemu-img) and any stray library write could land on
    file descriptor 1 and corrupt the JSON-RPC stream, so the real stdout is
    duplicated for MCP's exclusive use and fd 1 is pointed at stderr first.
    """
    import logging
    from io import TextIOWrapper

    from mcp.server.stdio import stdio_server

    logging.getLogger("mcp").setLevel(logging.WARNING)

    protocol_fd = os.dup(1)
    os.dup2(2, 1)
    sys.stdout = sys.stderr

    async def serve() -> None:
        out = anyio.wrap_file(TextIOWrapper(os.fdopen(protocol_fd, "wb"), encoding="utf-8"))
        async with stdio_server(stdout=out) as (reader, writer):
            await mcp._mcp_server.run(
                reader, writer, mcp._mcp_server.create_initialization_options()
            )

    anyio.run(serve)


if __name__ == "__main__":
    main()

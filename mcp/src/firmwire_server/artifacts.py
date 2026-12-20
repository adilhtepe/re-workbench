"""Read what a FirmWire run leaves behind — all host-side file reads.

A boot, triage or fuzz campaign writes into its workspace / AFL output
directory on the host (the Docker container mounts them in). These helpers turn
that output into compact structured data: injectable modkit modules, QEMU
snapshots in a workspace, basic-block coverage CSVs, AFL crash/hang corpora and
their stats, and guest log streams.
"""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any


# --------------------------------------------------------------------------
# modkit — the injectable task modules FirmWire can load (-t / --fuzz)
# --------------------------------------------------------------------------
def list_modules(cfg: dict[str, Any]) -> dict[str, Any]:
    fw = cfg["firmwire_dir"]
    if not fw:
        raise RuntimeError("FIRMWIRE_DIR is not set.")
    modkit = Path(fw) / "modkit"
    if not modkit.is_dir():
        raise RuntimeError(f"no modkit/ under FIRMWIRE_DIR={fw}")

    out: dict[str, Any] = {}
    for vendor_dir in sorted(p for p in modkit.iterdir() if p.is_dir()):
        vendor = vendor_dir.name
        sources = sorted(p.stem for p in vendor_dir.glob("*.c"))
        fuzzers = sorted(p.stem for p in (vendor_dir / "fuzzers").glob("*.c")) \
            if (vendor_dir / "fuzzers").is_dir() else []
        built = sorted(
            p.name for p in (vendor_dir / "build").glob("*")
            if p.suffix in (".bin", ".elf")
        ) if (vendor_dir / "build").is_dir() else []
        out[vendor] = {"modules": sources, "fuzzers": fuzzers, "built": built}
    return out


# --------------------------------------------------------------------------
# Snapshots — QEMU internal snapshots in <workspace>/snapshots.qcow2
# --------------------------------------------------------------------------
def list_snapshots(cfg: dict[str, Any], workspace: str) -> dict[str, Any]:
    ws = Path(workspace)
    qcow = ws / "snapshots.qcow2"
    if not qcow.is_file():
        raise RuntimeError(f"no snapshots.qcow2 in workspace {workspace}")

    info = _qemu_img_info(cfg, qcow)
    snaps = []
    for s in info.get("snapshots", []):
        snaps.append({
            "name": s.get("name"),
            "id": s.get("id"),
            "vm_state_size": s.get("vm-state-size"),
            "date": f"{s.get('date-sec', 0)}",
        })
    return {"workspace": workspace, "count": len(snaps), "snapshots": snaps}


def _qemu_img_info(cfg: dict[str, Any], qcow: Path) -> dict[str, Any]:
    """qemu-img info --output=json, locally if possible, else via the image."""
    local = cfg["qemu_img"]
    try:
        r = subprocess.run(
            [local, "info", "-f", "qcow2", "--output=json", str(qcow)],
            capture_output=True, text=True, timeout=30,
        )
        if r.returncode == 0:
            return json.loads(r.stdout)
    except FileNotFoundError:
        pass
    except Exception:
        pass

    # Fall back to qemu-img inside the FirmWire image.
    if cfg["runner"] == "docker":
        from . import runner

        docker = (["sudo"] if runner._need_sudo(cfg) else []) + ["docker"]
        r = subprocess.run(
            docker + ["run", "--rm", "-v", f"{qcow.parent}:/ws:ro", cfg["docker_image"],
                      "qemu-img", "info", "-f", "qcow2", "--output=json", f"/ws/{qcow.name}"],
            capture_output=True, text=True, timeout=60,
        )
        if r.returncode == 0:
            return json.loads(r.stdout)
        raise RuntimeError(f"qemu-img failed: {r.stderr.strip()}")
    raise RuntimeError("qemu-img not found on PATH (set FIRMWIRE_QEMU_IMG).")


# --------------------------------------------------------------------------
# Coverage — <workspace>/coverage/coverage_<input>.csv (from --fuzz-triage)
# --------------------------------------------------------------------------
def read_coverage(workspace: str, input_name: str | None = None) -> dict[str, Any]:
    cov = Path(workspace) / "coverage"
    if not cov.is_dir():
        raise RuntimeError(f"no coverage/ in workspace {workspace}")
    files = sorted(cov.glob("coverage_*.csv"))
    if input_name:
        files = [f for f in files if input_name in f.name]
    if not files:
        raise RuntimeError("no matching coverage CSV found")

    results = []
    for f in files[:20]:
        addrs: set[str] = set()
        rows = 0
        with f.open(errors="replace") as fh:
            for line in fh:
                line = line.strip()
                if not line or line.lower().startswith(("addr", "pc", "#")):
                    continue
                rows += 1
                addrs.add(line.split(",")[0])
        results.append({
            "file": f.name,
            "rows": rows,
            "unique_blocks": len(addrs),
            "size": f.stat().st_size,
        })
    return {"workspace": workspace, "files": results}


# --------------------------------------------------------------------------
# AFL output — crashes, hangs, fuzzer_stats
# --------------------------------------------------------------------------
def _afl_stat_files(root: Path) -> list[Path]:
    return list(root.rglob("fuzzer_stats"))[:16]


def read_fuzzer_stats(fuzz_dir: str) -> dict[str, Any]:
    root = Path(fuzz_dir)
    if not root.exists():
        raise RuntimeError(f"path does not exist: {fuzz_dir}")
    stats_files = _afl_stat_files(root)
    if not stats_files:
        raise RuntimeError(f"no AFL fuzzer_stats under {fuzz_dir}")
    out = []
    keep = {
        "start_time", "last_update", "fuzzer_pid", "execs_done", "execs_per_sec",
        "corpus_count", "paths_total", "pending_total", "unique_crashes",
        "saved_crashes", "unique_hangs", "saved_hangs", "cycles_done",
        "stability", "bitmap_cvg", "afl_banner",
    }
    for sf in stats_files:
        d: dict[str, str] = {}
        for line in sf.read_text(errors="replace").splitlines():
            if ":" in line:
                k, _, v = line.partition(":")
                k, v = k.strip(), v.strip()
                if k in keep:
                    d[k] = v
        out.append({"instance": str(sf.parent.relative_to(root)) or ".", "stats": d})
    return {"fuzz_dir": fuzz_dir, "instances": out}


def list_crashes(fuzz_dir: str, limit: int = 100) -> dict[str, Any]:
    root = Path(fuzz_dir)
    if not root.exists():
        raise RuntimeError(f"path does not exist: {fuzz_dir}")
    found: dict[str, list[dict[str, Any]]] = {"crashes": [], "hangs": []}
    totals = {"crashes": 0, "hangs": 0}
    for kind in ("crashes", "hangs"):
        for d in root.rglob(kind):
            if not d.is_dir():
                continue
            for item in sorted(d.iterdir()):
                if item.name in ("README.txt", "README.md") or not item.is_file():
                    continue
                totals[kind] += 1
                if len(found[kind]) < limit:
                    found[kind].append({
                        "instance": str(d.parent.relative_to(root)) or ".",
                        "file": item.name,
                        "path": str(item),
                        "size": item.stat().st_size,
                    })
    return {"fuzz_dir": fuzz_dir, "totals": totals, "items": found}


# --------------------------------------------------------------------------
# Guest logs
# --------------------------------------------------------------------------
def read_guestlog(path: str, grep: str | None = None, tail: int | None = None) -> dict[str, Any]:
    import re

    p = Path(path)
    # Allow passing a workspace dir; look for a conventional guestlog file.
    if p.is_dir():
        candidates = list(p.glob("*guestlog*")) + list(p.glob("*.guestlog")) + list(p.glob("guest*.log"))
        if not candidates:
            raise RuntimeError(f"no guest log file found in {path}")
        p = candidates[0]
    if not p.is_file():
        raise RuntimeError(f"not a file: {path}")

    lines = p.read_text(errors="replace").splitlines()
    total = len(lines)
    if grep:
        rx = re.compile(grep)
        lines = [ln for ln in lines if rx.search(ln)]
    matched = len(lines)
    if tail:
        lines = lines[-tail:]
    return {
        "file": str(p),
        "total_lines": total,
        "matched": matched,
        "shown": len(lines),
        "lines": lines,
    }

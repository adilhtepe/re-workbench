"""Run FirmWire — bounded foreground runs and detached fuzzing jobs.

The MCP server process is light (stdlib + mcp) and never imports FirmWire,
whose avatar2/PANDA stack only exists inside the ``firmwire`` Docker images.
So every dynamic operation shells out: by default ``docker run`` against those
images (the same recipe as the repo's ``run_firmwire.sh``), or — when
``FIRMWIRE_RUNNER=local`` — ``python3 firmwire.py`` in a tree that already has
the dependencies.

Configuration is all environment, resolved once in :func:`config`:

  FIRMWIRE_DIR          FirmWire source tree (has firmwire.py + modkit/). Needed
                        for every dynamic tool and for list_modules.
  FIRMWIRE_RUNNER       "docker" (default) or "local".
  FIRMWIRE_DOCKER_IMAGE boot/triage image. Default "firmwire-dev:latest"
                        (set "firmwire:latest" for an upstream FirmWire tree).
  FIRMWIRE_FUZZ_IMAGE   AFL campaign image. Default "firmwire-fuzz:latest".
  FIRMWIRE_USE_SUDO     "1", "0" or "auto" (default) — whether docker needs sudo.
  FIRMWIRE_WORKSPACES   where workspaces + job records live. Default
                        $FIRMWIRE_DIR/.mcp-workspaces, else ~/.firmwire-mcp.
  FIRMWIRE_QEMU_IMG     qemu-img binary for snapshot listing. Default "qemu-img".

Foreground runs are time-boxed and their combined output is captured. Fuzzing
is detached: a named container writes AFL output into a host-side workspace that
the artifact tools then read, so a campaign outlives the tool call.
"""

from __future__ import annotations

import json
import os
import shlex
import subprocess
import time
import uuid
from pathlib import Path
from typing import Any

_sudo_decision: bool | None = None


def _env(name: str, default: str = "") -> str:
    v = os.environ.get(name, "")
    return v.strip() if v and not v.startswith("${") else default


def config() -> dict[str, Any]:
    fw_dir = _env("FIRMWIRE_DIR")
    workspaces = _env("FIRMWIRE_WORKSPACES") or (
        str(Path(fw_dir) / ".mcp-workspaces") if fw_dir else str(Path.home() / ".firmwire-mcp")
    )
    return {
        "firmwire_dir": fw_dir,
        "runner": _env("FIRMWIRE_RUNNER", "docker"),
        "docker_image": _env("FIRMWIRE_DOCKER_IMAGE", "firmwire-dev:latest"),
        "fuzz_image": _env("FIRMWIRE_FUZZ_IMAGE", "firmwire-fuzz:latest"),
        "use_sudo": _env("FIRMWIRE_USE_SUDO", "auto"),
        "workspaces": workspaces,
        "qemu_img": _env("FIRMWIRE_QEMU_IMG", "qemu-img"),
        "default_modem": _env("FIRMWIRE_MODEM"),
    }


def _need_sudo(cfg: dict[str, Any]) -> bool:
    global _sudo_decision
    setting = cfg["use_sudo"]
    if setting == "1":
        return True
    if setting == "0":
        return False
    if _sudo_decision is None:
        try:
            r = subprocess.run(
                ["docker", "info"], capture_output=True, timeout=20
            )
            _sudo_decision = r.returncode != 0
        except Exception:
            _sudo_decision = False
    return _sudo_decision


def _docker(cfg: dict[str, Any]) -> list[str]:
    return (["sudo"] if _need_sudo(cfg) else []) + ["docker"]


def require_firmwire_dir(cfg: dict[str, Any]) -> str:
    fw = cfg["firmwire_dir"]
    if not fw:
        raise RuntimeError(
            "FIRMWIRE_DIR is not set. Point it at a FirmWire source tree "
            "(the folder containing firmwire.py and modkit/)."
        )
    if not (Path(fw) / "firmwire.py").is_file():
        raise RuntimeError(f"FIRMWIRE_DIR={fw} has no firmwire.py — not a FirmWire tree.")
    return fw


def workspaces_dir(cfg: dict[str, Any]) -> Path:
    p = Path(cfg["workspaces"])
    p.mkdir(parents=True, exist_ok=True)
    (p / "jobs").mkdir(exist_ok=True)
    return p


# --------------------------------------------------------------------------
# Command assembly
# --------------------------------------------------------------------------
def _build_firmwire_argv(
    cfg: dict[str, Any],
    modem_host: str,
    fw_args: list[str],
    *,
    image: str,
    ws_host: str | None,
    detach: bool = False,
    name: str | None = None,
) -> tuple[list[str], str]:
    """Return (argv, workspace_arg) for one FirmWire invocation.

    docker: mount the FirmWire tree at /firmwire (its cwd, so relative modkit
    paths resolve), the modem's directory read-only at /modem, and — for a
    persistent workspace — a host dir at /ws.
    """
    fw_dir = require_firmwire_dir(cfg)
    modem = Path(modem_host).resolve()
    base = modem.name

    if cfg["runner"] == "local":
        ws_arg = ws_host or "SCRATCH"
        argv = ["python3", "firmwire.py", str(modem), "-w", ws_arg] + fw_args
        return argv, ws_arg

    container_modem = f"/modem/{base}"
    mounts = [
        "-v", f"{fw_dir}:/firmwire",
        "-v", f"{modem.parent}:/modem:ro",
    ]
    if ws_host:
        Path(ws_host).mkdir(parents=True, exist_ok=True)
        mounts += ["-v", f"{ws_host}:/ws"]
        ws_arg = "/ws"
    else:
        ws_arg = "SCRATCH"

    run_flags = ["--rm"]
    if detach:
        run_flags += ["-d"]
    if name:
        run_flags += ["--name", name]

    argv = (
        _docker(cfg)
        + ["run"]
        + run_flags
        + mounts
        + ["-w", "/firmwire", image, "python3", "firmwire.py", container_modem, "-w", ws_arg]
        + fw_args
    )
    return argv, ws_arg


def run_bounded(
    cfg: dict[str, Any],
    modem_host: str,
    fw_args: list[str],
    *,
    timeout: int,
    image: str | None = None,
    ws_host: str | None = None,
) -> dict[str, Any]:
    """Run FirmWire to completion or until ``timeout`` seconds elapse.

    Emulation does not exit on its own, so a boot normally ends at the timeout.
    Killing the ``docker run`` client would otherwise leave the container alive,
    so the container is named and force-removed on timeout.
    """
    image = image or cfg["docker_image"]
    name = f"firmwire-mcp-run-{uuid.uuid4().hex[:10]}" if cfg["runner"] == "docker" else None
    argv, ws_arg = _build_firmwire_argv(
        cfg, modem_host, fw_args, image=image, ws_host=ws_host, name=name
    )
    cwd = cfg["firmwire_dir"] if cfg["runner"] == "local" else None
    started = time.time()
    timed_out = False
    try:
        proc = subprocess.run(
            argv, capture_output=True, timeout=timeout, cwd=cwd, text=True, errors="replace"
        )
        rc = proc.returncode
        out, err = proc.stdout, proc.stderr
    except subprocess.TimeoutExpired as e:
        timed_out = True
        rc = None
        out = e.stdout.decode("utf-8", "replace") if isinstance(e.stdout, bytes) else (e.stdout or "")
        err = e.stderr.decode("utf-8", "replace") if isinstance(e.stderr, bytes) else (e.stderr or "")
        if name:
            subprocess.run(_docker(cfg) + ["rm", "-f", name], capture_output=True, timeout=30)
    return {
        "argv": " ".join(shlex.quote(a) for a in argv),
        "returncode": rc,
        "timed_out": timed_out,
        "elapsed": round(time.time() - started, 2),
        "stdout": out,
        "stderr": err,
        "workspace_arg": ws_arg,
    }


# --------------------------------------------------------------------------
# Detached jobs (fuzzing)
# --------------------------------------------------------------------------
def _job_record_path(cfg: dict[str, Any], job_id: str) -> Path:
    return workspaces_dir(cfg) / "jobs" / f"{job_id}.json"


# Standard AFL knobs for a FirmWire campaign (from the repo's own launch
# scripts). Target-specific variables (e.g. FW_S318_FORCE_HARNESS) are left to
# the caller's `env`, since they vary per harness.
_AFL_DEFAULT_ENV = {
    "AFL_SKIP_BIN_CHECK": "1",
    "AFL_SKIP_CPUFREQ": "1",
    "AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES": "1",
    "AFL_NO_AFFINITY": "1",
    "AFL_NO_UI": "1",
    "AFL_FORKSRV_INIT_TMOUT": "120000",
    "AFL_AUTORESUME": "1",
}


def start_fuzz_job(
    cfg: dict[str, Any],
    modem_host: str,
    input_dir: str,
    module: str,
    *,
    ws_name: str | None = None,
    role: str | None = None,
    afl_timeout_ms: int = 5000,
    env: dict[str, str] | None = None,
    extra_fw_args: list[str] | None = None,
) -> dict[str, Any]:
    """Launch a detached AFL campaign against a fuzzer module and record it.

    Mirrors the project's launch recipe: afl-fuzz drives python3 firmwire.py
    with @@ as the test-case placeholder, inside the fuzz image, with the seeds
    mounted read-only at /seeds, the FirmWire tree at /firmwire, the modem's
    directory at /modem, and a per-job directory at /fuzz holding the AFL output
    (/fuzz/out) and the FirmWire workspace (/fuzz/ws).
    """
    if cfg["runner"] != "docker":
        raise RuntimeError("Background fuzz jobs require the docker runner (FIRMWIRE_RUNNER=docker).")
    fw_dir = require_firmwire_dir(cfg)
    modem = Path(modem_host).resolve()
    seeds = Path(input_dir).resolve()
    if not seeds.is_dir():
        raise RuntimeError(f"input_dir is not a directory: {input_dir}")

    job_id = uuid.uuid4().hex[:12]
    name = f"firmwire-mcp-{job_id}"
    image = cfg["fuzz_image"]
    job_dir = workspaces_dir(cfg) / (ws_name or job_id)
    job_dir.mkdir(parents=True, exist_ok=True)

    env_flags: list[str] = []
    merged_env = dict(_AFL_DEFAULT_ENV)
    merged_env.update(env or {})
    for k, v in merged_env.items():
        env_flags += ["-e", f"{k}={v}"]

    role_flag = ""
    if role == "main":
        role_flag = "-M main"
    elif role == "secondary":
        role_flag = f"-S {job_id[:6]}"

    fw_tail = " ".join(shlex.quote(a) for a in (extra_fw_args or []))
    inner = (
        f"afl-fuzz -i /seeds -o /fuzz/out {role_flag} -m none -t {int(afl_timeout_ms)} -- "
        f"python3 firmwire.py /modem/{modem.name} -w /fuzz/ws "
        f"--fuzz {shlex.quote(module)} --fuzz-input @@ {fw_tail}"
    ).strip()

    argv = (
        _docker(cfg)
        + ["run", "-d", "--name", name]
        + ["-v", f"{fw_dir}:/firmwire", "-v", f"{modem.parent}:/modem:ro",
           "-v", f"{seeds}:/seeds:ro", "-v", f"{job_dir}:/fuzz"]
        + env_flags
        + ["-w", "/firmwire", image, "bash", "-lc", inner]
    )
    proc = subprocess.run(argv, capture_output=True, text=True, timeout=120, errors="replace")
    if proc.returncode != 0:
        raise RuntimeError(f"docker run failed: {proc.stderr.strip() or proc.stdout.strip()}")

    record = {
        "id": job_id,
        "container": name,
        "container_id": proc.stdout.strip(),
        "kind": "fuzz",
        "module": module,
        "modem": str(modem),
        "image": image,
        "seeds": str(seeds),
        "workspace": str(job_dir),
        "out_dir": str(job_dir / "out"),
        "started": time.time(),
        "argv": " ".join(shlex.quote(a) for a in argv),
    }
    _job_record_path(cfg, job_id).write_text(json.dumps(record))
    return record


def load_jobs(cfg: dict[str, Any]) -> list[dict[str, Any]]:
    jobs = []
    for rec in sorted((workspaces_dir(cfg) / "jobs").glob("*.json")):
        try:
            jobs.append(json.loads(rec.read_text()))
        except Exception:
            continue
    return jobs


def get_job(cfg: dict[str, Any], job_id: str) -> dict[str, Any]:
    path = _job_record_path(cfg, job_id)
    if not path.is_file():
        raise RuntimeError(f"no such job: {job_id}")
    return json.loads(path.read_text())


def container_state(cfg: dict[str, Any], container: str) -> dict[str, Any]:
    """docker inspect a job's container; {} if it is already gone."""
    try:
        r = subprocess.run(
            _docker(cfg) + ["inspect", "--format", "{{json .State}}", container],
            capture_output=True, text=True, timeout=30,
        )
        if r.returncode != 0:
            return {}
        return json.loads(r.stdout.strip())
    except Exception:
        return {}


def container_logs(cfg: dict[str, Any], container: str, tail: int = 40) -> str:
    try:
        r = subprocess.run(
            _docker(cfg) + ["logs", "--tail", str(tail), container],
            capture_output=True, text=True, timeout=30,
        )
        return (r.stdout + r.stderr)[-4000:]
    except Exception:
        return ""


def stop_job(cfg: dict[str, Any], job_id: str) -> dict[str, Any]:
    rec = get_job(cfg, job_id)
    out = subprocess.run(
        _docker(cfg) + ["stop", rec["container"]],
        capture_output=True, text=True, timeout=60,
    )
    _job_record_path(cfg, job_id).unlink(missing_ok=True)
    return {"stopped": rec["container"], "message": out.stdout.strip() or out.stderr.strip()}


def doctor(cfg: dict[str, Any]) -> dict[str, Any]:
    """Report whether the dynamic tier is usable, with actionable gaps."""
    report: dict[str, Any] = {"config": cfg, "ok": True, "issues": []}

    fw = cfg["firmwire_dir"]
    if not fw or not (Path(fw) / "firmwire.py").is_file():
        report["ok"] = False
        report["issues"].append("FIRMWIRE_DIR unset or not a FirmWire tree (no firmwire.py).")

    if cfg["runner"] == "docker":
        try:
            r = subprocess.run(_docker(cfg) + ["version", "--format", "{{.Server.Version}}"],
                               capture_output=True, text=True, timeout=20)
            if r.returncode == 0:
                report["docker"] = r.stdout.strip()
            else:
                report["ok"] = False
                report["issues"].append(f"docker not runnable: {r.stderr.strip()}")
        except Exception as e:
            report["ok"] = False
            report["issues"].append(f"docker not runnable: {e}")

        for key in ("docker_image", "fuzz_image"):
            img = cfg[key]
            try:
                r = subprocess.run(_docker(cfg) + ["image", "inspect", img],
                                   capture_output=True, text=True, timeout=30)
                report[f"{key}_present"] = r.returncode == 0
                if r.returncode != 0:
                    report["issues"].append(f"image missing: {img}")
            except Exception as e:
                report["issues"].append(f"could not inspect {img}: {e}")
    return report

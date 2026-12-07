"""One JVM, many queries, and analysis that survives a restart.

PyGhidra boots slowly (10-60 s) and auto-analysis is the most expensive thing
this server does, so:

  * the JVM starts once per process, lazily, on the first deep-analysis call;
  * every binary gets its own Ghidra project, named after the SHA-256 of its
    CONTENT. The imported program is saved into that project straight away and
    saved again after analysis and after every edit, so a later session opens
    the analyzed program in seconds, with its renames and comments intact. A
    changed file hashes differently and is analyzed afresh instead of silently
    reusing a stale database;
  * each open program carries its own lock, one reusable decompiler process and
    a small cache of decompiled text;
  * analysis runs on a worker thread. A caller waits a bounded time and is told
    "still analyzing" rather than holding a tool call open for ten minutes.

The project layer talks to ghidra.base.project.GhidraProject directly — the
same calls PyGhidra's own (now deprecated) open_program() makes — because that
helper never looks an existing program up unless it is given a name, which is
why earlier versions of this server re-imported and re-analyzed on every start.
"""

from __future__ import annotations

import hashlib
import os
import sys
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

PROGRAM_NAME = "program"

#: Analyzers skipped by profile="fast". They are the ones that run the
#: decompiler over every function; listing, xrefs and on-demand decompilation
#: work without them. Names differ between Ghidra versions, so each is only
#: switched off if the running Ghidra actually has an option by that name.
FAST_PROFILE_OFF = (
    "Decompiler Parameter ID",
    "Decompiler Switch Analysis",
    "Stack",
    "Aggressive Instruction Finder",
    "Embedded Media",
    "Condense Filler Bytes",
)

DECOMPILE_CACHE_SIZE = 256


class AnalysisPending(RuntimeError):
    """Raised when a query arrives while auto-analysis is still running."""


def project_root() -> Path:
    explicit = os.environ.get("RE_WORKBENCH_PROJECTS", "").strip()
    if explicit:
        return Path(explicit).expanduser()
    if sys.platform == "win32":
        base = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
    elif sys.platform == "darwin":
        base = str(Path.home() / "Library" / "Caches")
    else:
        base = os.environ.get("XDG_CACHE_HOME") or str(Path.home() / ".cache")
    return Path(base) / "re-workbench" / "ghidra-projects"


@dataclass
class Session:
    path: str
    sha256: str
    project: Any
    program: Any
    flat: Any
    project_name: str
    reused: bool
    lock: threading.RLock = field(default_factory=threading.RLock)
    analyzed: bool = False
    analysis_thread: threading.Thread | None = None
    analysis_started: float = 0.0
    analysis_seconds: float | None = None
    analysis_error: str | None = None
    profile: str = "default"
    decompiler: Any = None
    decomp_cache: "OrderedDict[tuple[str, int], Any]" = field(default_factory=OrderedDict)
    func_table: list | None = None
    string_table: list | None = None

    @property
    def analyzing(self) -> bool:
        t = self.analysis_thread
        return t is not None and t.is_alive()

    def invalidate(self) -> None:
        """Drop derived state after an edit (names, prototypes, comments)."""
        self.decomp_cache.clear()
        self.func_table = None
        self.string_table = None


_lock = threading.Lock()
_started = False
_start_seconds: float | None = None
_sessions: dict[str, Session] = {}
_hash_cache: dict[tuple[str, int, int], str] = {}


def file_sha256(path: str) -> str:
    st = os.stat(path)
    key = (path, st.st_size, st.st_mtime_ns)
    cached = _hash_cache.get(key)
    if cached:
        return cached
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    _hash_cache[key] = h.hexdigest()
    return _hash_cache[key]


def started() -> bool:
    return _started


def start() -> None:
    """Boot the JVM once. Raises with a fixable message when Ghidra is absent."""
    global _started, _start_seconds
    with _lock:
        if _started:
            return
        install = os.environ.get("GHIDRA_INSTALL_DIR", "").strip()
        if not install or not Path(install).exists():
            raise RuntimeError(
                "GHIDRA_INSTALL_DIR is not set or does not exist "
                f"({install!r}). Set it to a Ghidra 12.x install directory "
                "(plugin option 'ghidra_install_dir', or the GHIDRA_INSTALL_DIR "
                "environment variable) and restart. The triage, strings, "
                "firmware, carve and crypto tools work without Ghidra."
            )
        t0 = time.monotonic()
        import pyghidra
        from pyghidra.launcher import HeadlessPyGhidraLauncher

        launcher = HeadlessPyGhidraLauncher(verbose=False, install_dir=Path(install))
        heap = os.environ.get("RE_WORKBENCH_JVM_HEAP", "").strip()
        if heap:
            launcher.add_vmargs(f"-Xmx{heap}")
        launcher.start()
        del pyghidra
        _started = True
        _start_seconds = round(time.monotonic() - t0, 1)


def _open(path: str, sha: str, language: str, compiler: str, base_address: str) -> Session:
    from ghidra.base.project import GhidraProject
    from ghidra.framework.model import ProjectLocator
    from ghidra.program.flatapi import FlatProgramAPI
    from java.io import File  # type: ignore

    root = project_root()
    root.mkdir(parents=True, exist_ok=True)
    stem = "".join(c if c.isalnum() or c in "-_." else "_" for c in Path(path).stem)[:40]
    # A raw blob loaded as two different processors is two different programs.
    variant = hashlib.sha1(f"{language}|{compiler}|{base_address}".encode()).hexdigest()[:6]
    name = f"{stem}_{sha[:12]}" + (f"_{variant}" if language else "")
    location = root / name
    location.mkdir(parents=True, exist_ok=True)

    try:
        if ProjectLocator(str(location), name).exists():
            project = GhidraProject.openProject(str(location), name, True)
        else:
            project = GhidraProject.createProject(str(location), name, False)
    except Exception as e:
        raise RuntimeError(
            f"could not open the Ghidra project for this file ({e}). If another "
            "re-workbench server or a Ghidra GUI has the same file open, close "
            f"it; a stale lock can be cleared by deleting {location}/*.lock"
        ) from e

    program = None
    reused = False
    try:
        if project.getRootFolder().getFile(PROGRAM_NAME) is not None:
            program = project.openProgram("/", PROGRAM_NAME, False)
            reused = True
        else:
            if language:
                from ghidra.program.model.lang import CompilerSpecID, LanguageID
                from ghidra.program.util import DefaultLanguageService

                try:
                    lang = DefaultLanguageService.getLanguageService().getLanguage(
                        LanguageID(language)
                    )
                    comp = (
                        lang.getCompilerSpecByID(CompilerSpecID(compiler))
                        if compiler else lang.getDefaultCompilerSpec()
                    )
                except Exception as e:
                    raise ValueError(
                        f"unknown language/compiler {language!r} / {compiler or 'default'!r} "
                        f"({e}). Language ids look like ARM:LE:32:Cortex, "
                        "MIPS:BE:32:default, x86:LE:64:default."
                    ) from e
                program = project.importProgram(File(path), lang, comp)
            else:
                program = project.importProgram(File(path))
            if program is None:
                raise RuntimeError(
                    "Ghidra could not import this file: no loader recognized it. "
                    "For a raw firmware/code blob pass language= (for example "
                    "'ARM:LE:32:Cortex', 'ARM:LE:32:v8', 'MIPS:BE:32:default', "
                    "'AARCH64:LE:64:v8A', 'x86:LE:32:default') and "
                    "base_address= (the address the blob is loaded at)."
                )
            if base_address:
                tx = program.startTransaction("re-workbench image base")
                ok = False
                try:
                    space = program.getAddressFactory().getDefaultAddressSpace()
                    program.setImageBase(space.getAddress(int(base_address, 16)), True)
                    ok = True
                finally:
                    program.endTransaction(tx, ok)
            project.saveAs(program, "/", PROGRAM_NAME, True)
    except Exception:
        try:
            project.close()
        except Exception:
            pass
        raise

    from ghidra.program.util import GhidraProgramUtilities

    sess = Session(
        path=path, sha256=sha, project=project, program=program,
        flat=FlatProgramAPI(program), project_name=name, reused=reused,
    )
    sess.analyzed = not bool(GhidraProgramUtilities.shouldAskToAnalyze(program))
    return sess


def save(sess: Session, why: str = "re-workbench") -> str | None:
    """Persist the program to its project. Returns an error string or None."""
    try:
        sess.project.save(sess.program)
        return None
    except Exception as e:  # reported to the caller, never swallowed
        return f"not saved ({why}): {e}"


def _run_analysis(sess: Session, profile: str) -> None:
    from ghidra.app.script import GhidraScriptUtil
    from ghidra.program.model.listing import Program
    from ghidra.program.util import GhidraProgramUtilities

    t0 = time.monotonic()
    try:
        with sess.lock:
            program = sess.program
            if profile == "fast":
                tx = program.startTransaction("re-workbench analysis options")
                try:
                    opts = program.getOptions(Program.ANALYSIS_PROPERTIES)
                    for name in FAST_PROFILE_OFF:
                        if opts.contains(name):
                            opts.setBoolean(name, False)
                finally:
                    program.endTransaction(tx, True)
            GhidraScriptUtil.acquireBundleHostReference()
            try:
                sess.flat.analyzeAll(program)
                tx = program.startTransaction("re-workbench mark analyzed")
                try:
                    GhidraProgramUtilities.markProgramAnalyzed(program)
                finally:
                    program.endTransaction(tx, True)
            finally:
                GhidraScriptUtil.releaseBundleHostReference()
            sess.analyzed = True
            sess.profile = profile
            sess.invalidate()
            err = save(sess, "after analysis")
            if err:
                sess.analysis_error = err
    except Exception as e:
        sess.analysis_error = f"analysis failed: {e}"
    finally:
        sess.analysis_seconds = round(time.monotonic() - t0, 1)


def open_session(
    path: str,
    language: str = "",
    compiler: str = "",
    base_address: str = "",
) -> Session:
    """Open (or reuse) the program for `path` without analyzing it."""
    start()
    p = str(Path(path).expanduser().resolve())
    if not Path(p).is_file():
        raise FileNotFoundError(f"file not found: {p}")
    sha = file_sha256(p)
    with _lock:
        sess = _sessions.get(p)
        if sess is not None and sess.sha256 != sha:
            _close_locked(p)  # the file changed on disk
            sess = None
        if sess is None:
            sess = _open(p, sha, language, compiler, base_address)
            _sessions[p] = sess
        return sess


def ensure_analysis(sess: Session, profile: str = "default", wait: float = 90.0) -> bool:
    """Start analysis if needed and wait up to `wait` seconds. True when done."""
    with _lock:
        if not sess.analyzed and not sess.analyzing:
            sess.analysis_error = None
            sess.analysis_started = time.monotonic()
            sess.analysis_thread = threading.Thread(
                target=_run_analysis, args=(sess, profile), daemon=True,
                name="re-workbench-analysis",
            )
            sess.analysis_thread.start()
        thread = sess.analysis_thread
    if thread is not None and thread.is_alive():
        thread.join(max(0.0, wait))
    if sess.analysis_error and not sess.analyzed:
        raise RuntimeError(sess.analysis_error)
    return sess.analyzed


def get_session(path: str, wait: float = 20.0) -> Session:
    """A ready-to-query session, or AnalysisPending with what to do next."""
    sess = open_session(path)
    if not ensure_analysis(sess, wait=wait):
        elapsed = round(time.monotonic() - sess.analysis_started)
        raise AnalysisPending(
            f"Ghidra is still analyzing this file ({elapsed} s so far). Call "
            "analyze(path) to wait for it; triage, list_strings and the "
            "firmware tools work meanwhile."
        )
    return sess


def get_program(path: str, analyze: bool = True):
    """Back-compat: a FlatProgramAPI for `path`, analyzed."""
    return (get_session(path, wait=3600.0) if analyze else open_session(path)).flat


def decompiler(sess: Session):
    """The session's reusable DecompInterface (one decompiler process)."""
    if sess.decompiler is None:
        from ghidra.app.decompiler import DecompInterface, DecompileOptions

        ifc = DecompInterface()
        opts = DecompileOptions()
        try:
            opts.grabFromProgram(sess.program)
        except Exception:
            pass
        ifc.setOptions(opts)
        if not ifc.openProgram(sess.program):
            raise RuntimeError(f"decompiler failed to start: {ifc.getLastMessage()}")
        sess.decompiler = ifc
    return sess.decompiler


def cache_get(sess: Session, key: tuple[str, int]):
    hit = sess.decomp_cache.get(key)
    if hit is not None:
        sess.decomp_cache.move_to_end(key)
    return hit


def cache_put(sess: Session, key: tuple[str, int], value: Any) -> None:
    sess.decomp_cache[key] = value
    while len(sess.decomp_cache) > DECOMPILE_CACHE_SIZE:
        sess.decomp_cache.popitem(last=False)


def _close_locked(p: str) -> bool:
    sess = _sessions.pop(p, None)
    if sess is None:
        return False
    with sess.lock:
        if sess.decompiler is not None:
            try:
                sess.decompiler.dispose()
            except Exception:
                pass
        try:
            sess.project.save(sess.program)
        except Exception:
            pass
        try:
            sess.project.close()
        except Exception:
            pass
    return True


def close(path: str) -> bool:
    p = str(Path(path).expanduser().resolve())
    with _lock:
        sess = _sessions.get(p)
        if sess is not None and sess.analyzing:
            raise RuntimeError("analysis is still running for this file; wait for it first")
        return _close_locked(p)


def close_all() -> None:
    with _lock:
        for p in list(_sessions):
            if not _sessions[p].analyzing:
                _close_locked(p)


def open_paths() -> list[str]:
    with _lock:
        return list(_sessions)


def status() -> dict[str, Any]:
    with _lock:
        sessions = list(_sessions.values())
    programs = []
    for s in sessions:
        entry: dict[str, Any] = {
            "path": s.path,
            "sha256": s.sha256[:16],
            "state": "analyzing" if s.analyzing else ("analyzed" if s.analyzed else "imported"),
            "reused_saved_analysis": s.reused,
        }
        if s.analyzing:
            entry["elapsed_s"] = round(time.monotonic() - s.analysis_started)
        if s.analysis_seconds is not None:
            entry["analysis_s"] = s.analysis_seconds
        if s.analysis_error:
            entry["error"] = s.analysis_error
        programs.append(entry)
    return {
        "jvm_started": _started,
        "jvm_boot_s": _start_seconds,
        "ghidra_install_dir": os.environ.get("GHIDRA_INSTALL_DIR") or None,
        "project_root": str(project_root()),
        "open_programs": programs,
    }


def monitor():
    """A TaskMonitor for save/analysis calls (Ghidra classes exist after start())."""
    from ghidra.util.task import TaskMonitor

    return TaskMonitor.DUMMY

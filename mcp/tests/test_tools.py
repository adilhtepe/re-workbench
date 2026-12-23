"""Tests for the triage / firmware / Ghidra tool tiers.

The Ghidra tier is exercised against small Python fakes of the Ghidra objects
it touches. That checks this server's own logic — paging, sorting, formatting,
caching, transactions and save reporting — but NOT that the Java API calls are
spelled right for a given Ghidra release; only a run against a real install
(set RE_WORKBENCH_TEST_BINARY and GHIDRA_INSTALL_DIR) covers that, and the
integration test at the bottom is skipped without one.

    uv run --directory mcp python -m unittest discover -s tests -v
"""

from __future__ import annotations

import asyncio
import gzip
import json
import lzma
import os
import struct
import sys
import tempfile
import threading
import unittest
import zlib
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from re_workbench_server import firmware, ghidra_session, server  # noqa: E402


def squashfs_header(size: int = 96) -> bytes:
    sq = bytearray(96)
    sq[0:4] = b"hsqs"
    struct.pack_into("<H", sq, 20, 4)  # xz
    struct.pack_into("<HH", sq, 28, 4, 0)
    struct.pack_into("<Q", sq, 40, size)
    return bytes(sq)


def uimage(payload: bytes, name: bytes = b"Linux-5.10") -> bytes:
    hdr = bytearray(64)
    struct.pack_into(">I", hdr, 0, 0x27051956)
    struct.pack_into(">III", hdr, 12, len(payload), 0x80008000, 0x80008000)
    hdr[28:32] = bytes([5, 2, 2, 1])  # linux, arm, kernel, gzip
    hdr[32 : 32 + len(name)] = name
    struct.pack_into(">I", hdr, 4, zlib.crc32(bytes(hdr)) & 0xFFFFFFFF)
    return bytes(hdr) + payload


class FirmwareImage(unittest.TestCase):
    """One synthetic image shared by the firmware-tier tests."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        kernel = gzip.compress(b"\x7fELF\x02\x01\x01" + b"\x00" * 9 + b"kernel code " * 400)
        blob = bytearray()
        cls.uimage_at = 0
        blob += uimage(kernel)
        blob += b"\xff" * (0x2000 - len(blob))
        cls.sqfs_at = len(blob)
        blob += squashfs_header(4096) + os.urandom(4000)
        blob += b"\x00" * (0x4000 - len(blob))
        cls.xz_at = len(blob)
        blob += lzma.compress(b"http://update.example.com/fw.bin\n" * 50)
        blob += b"\x00" * 64
        blob += b"admin:Sup3rSecret!\x00-----BEGIN RSA PRIVATE KEY-----\x00\x01\x01"
        blob += "wide string here".encode("utf-16le") + b"\x00\x00"
        # Bare two-byte magics in random data: must NOT become hits.
        blob += (b"MZ" + os.urandom(62)) * 8 + (b"\x53\xef" + os.urandom(30)) * 8
        cls.aes_at = len(blob)
        blob += bytes.fromhex("637c777bf26b6fc53001672bfed7ab76")
        cls.path = str(Path(cls.tmp.name) / "fw.bin")
        Path(cls.path).write_bytes(blob)
        cls.size = len(blob)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_scan_validates_and_decodes(self):
        s = firmware.scan(self.path)
        by_type = {h["type"]: h for h in s["signature_hits"]}
        self.assertEqual(by_type["uImage"]["offset"], self.uimage_at)
        self.assertEqual(by_type["uImage"]["arch"], "arm")
        self.assertEqual(by_type["uImage"]["compression"], "gzip")
        self.assertEqual(by_type["squashfs"]["offset"], self.sqfs_at)
        self.assertEqual(by_type["squashfs"]["size"], 4096)
        self.assertEqual(by_type["xz"]["offset"], self.xz_at)
        self.assertEqual(by_type["pem"]["label"], "RSA PRIVATE KEY")
        self.assertNotIn("pe", s["type_counts"], "bare MZ must be rejected")
        self.assertNotIn("ext", s["type_counts"], "bare 53 ef must be rejected")
        self.assertEqual(s["hits_omitted"], 0)
        self.assertEqual(len(s["entropy_profile"]), min(32, -(-self.size // 4096)))

    def test_noisy_type_cannot_starve_the_rest(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "many.bin"
            gz = gzip.compress(b"x" * 64)
            p.write_bytes(gz * 300 + squashfs_header())
            s = firmware.scan(str(p), max_per_type=5)
        self.assertEqual(s["type_counts"]["gzip"], 300)
        self.assertEqual(sum(h["type"] == "gzip" for h in s["signature_hits"]), 5)
        self.assertIn("squashfs", {h["type"] for h in s["signature_hits"]})
        self.assertEqual(s["hits_omitted"], 295)

    def test_strings_filter_and_paging(self):
        every = firmware.extract_strings(self.path, limit=10**6)
        self.assertFalse(every["truncated"])
        texts = [s["s"] for s in every["strings"]]
        self.assertIn("admin:Sup3rSecret!", texts)
        self.assertIn(("utf16le", "wide string here"), [(s["enc"], s["s"]) for s in every["strings"]])
        one = firmware.extract_strings(self.path, pattern="Sup3r")
        self.assertEqual(one["count"], 1)
        page = firmware.extract_strings(self.path, limit=2, offset=1, min_len=4)
        self.assertEqual([s["s"] for s in page["strings"]],
                         [s["s"] for s in firmware.extract_strings(self.path, limit=10**6, min_len=4)["strings"][1:3]])
        self.assertTrue(page["truncated"])
        self.assertEqual(page["next_offset"], 3)

    def test_carve_uses_header_size_and_decompresses(self):
        out = str(Path(self.tmp.name) / "out")
        sq = firmware.carve(self.path, self.sqfs_at, out_dir=out)
        self.assertEqual(sq["carved"]["size"], 4096)
        self.assertEqual(sq["carved"]["size_from"], "squashfs header")
        self.assertEqual(Path(sq["carved"]["path"]).read_bytes()[:4], b"hsqs")
        xz = firmware.carve(self.path, self.xz_at, out_dir=out)
        data = Path(xz["decompressed"]["path"]).read_bytes()
        self.assertEqual(data, b"http://update.example.com/fw.bin\n" * 50)
        self.assertNotIn("note", xz["decompressed"], "a complete stream needs no caveat")
        ui = firmware.carve(self.path, self.uimage_at, out_dir=out)
        self.assertIn("payload starts at 0x40", ui["hint"])
        gz = firmware.carve(self.path, 0x40, out_dir=out)
        self.assertEqual(gz["decompressed"]["looks_like"], "elf")
        with self.assertRaises(ValueError):
            firmware.carve(self.path, self.size + 5, out_dir=out)

    def test_carve_tool_and_default_directory(self):
        res = json.loads(server.carve(self.path, hex(self.xz_at)))
        self.assertTrue(res["carved"]["path"].startswith(self.path + ".extracted"))
        self.assertIn("error", json.loads(server.carve(self.path, "zz")))

    def test_crypto_and_hexdump(self):
        c = firmware.find_crypto(self.path)
        self.assertIn("AES", c["algorithms"])
        self.assertIn(hex(self.aes_at), c["hits"][0]["offsets"])
        dump = server.hexdump(self.path, hex(self.sqfs_at), 32)
        self.assertIn("68 73 71 73", dump)
        self.assertIn('"type":"squashfs"', dump.splitlines()[0])

    def test_tools_on_the_image(self):
        t = json.loads(server.triage(self.path))
        self.assertEqual(t["format"], "unknown/raw")
        self.assertEqual(len(t["sha256"]), 64)
        listing = server.list_strings(self.path, kind="config_key")
        self.assertIn("admin:Sup3rSecret!", listing)
        self.assertTrue(listing.startswith("# strings 1-"))
        self.assertIn("error", json.loads(server.list_strings(self.path, kind="nope")))
        self.assertIn("error", json.loads(server.list_strings(self.path, pattern="(")))
        self.assertEqual(server.list_strings(self.path, pattern="no-such-thing").splitlines()[0], "# 0 strings")

    def test_empty_file(self):
        p = Path(self.tmp.name) / "empty.bin"
        p.write_bytes(b"")
        self.assertEqual(firmware.scan(str(p))["size"], 0)
        self.assertEqual(firmware.extract_strings(str(p))["count"], 0)


class TriageExecutable(unittest.TestCase):
    def test_elf_or_native_binary(self):
        t = json.loads(server.triage(sys.executable))
        self.assertIn(t["format"], ("ELF", "PE", "MACHO"))
        self.assertIn("hardening", t)
        self.assertIn("capabilities", t)
        self.assertNotIn("imports", t, "the full import list is opt-in")
        self.assertIn("imports", json.loads(server.triage(sys.executable, all_imports=True)))

    def test_missing_file_is_an_actionable_error(self):
        out = json.loads(server._safe(server.triage, "/no/such/file"))
        self.assertIn("file not found", out["error"])

    def test_output_is_compact_json(self):
        self.assertNotIn("\n", server._j({"a": [1, 2], "b": {"c": float("nan")}}))
        self.assertEqual(json.loads(server._j({"x": float("inf")})), {"x": None})

    def test_hex_pattern(self):
        self.assertEqual(server._parse_hex_pattern("DE ad ?? ef"), ([0xDE, 0xAD, 0, 0xEF], [255, 255, 0, 255]))
        self.assertEqual(server._parse_hex_pattern("deadbeef")[0], [0xDE, 0xAD, 0xBE, 0xEF])
        for bad in ("", "?? ??", "abc", "zz"):
            with self.assertRaises(ValueError):
                server._parse_hex_pattern(bad)


# --------------------------------------------------------------------------
# Fakes for the Ghidra tier
# --------------------------------------------------------------------------


class Addr:
    def __init__(self, off):
        self.off = off

    def getOffset(self):
        return self.off

    def __str__(self):
        return f"{self.off:08x}"

    def __eq__(self, other):
        return isinstance(other, Addr) and other.off == self.off

    def __hash__(self):
        return hash(self.off)


class Body:
    def __init__(self, n):
        self.n = n

    def getNumAddresses(self):
        return self.n


class Func:
    def __init__(self, name, off, size, thunk=False, external=False):
        self.name, self.entry, self.size = name, Addr(off), size
        self.thunk, self.external = thunk, external
        self.calls, self.callers = [], []

    def getName(self, _ns=False):
        return self.name

    def setName(self, name, _src):
        self.name = name

    def getEntryPoint(self):
        return self.entry

    def getBody(self):
        return Body(self.size)

    def isThunk(self):
        return self.thunk

    def isExternal(self):
        return self.external

    def getCalledFunctions(self, _mon):
        return set(self.calls)

    def getCallingFunctions(self, _mon):
        return set(self.callers)


class Ref:
    def __init__(self, frm, kind="UNCONDITIONAL_CALL"):
        self.frm, self.kind = Addr(frm), kind

    def getFromAddress(self):
        return self.frm

    def getReferenceType(self):
        return self.kind


class Sym:
    def __init__(self, name, addr):
        self.name, self.addr = name, addr

    def getName(self):
        return self.name

    def getAddress(self):
        return self.addr


class Program:
    def __init__(self, funcs, refs):
        self.funcs, self.refs = funcs, refs
        self.tx_open = 0
        self.tx_log = []

    # managers are this object: enough for the calls the server makes
    def getFunctionManager(self):
        return self

    def getReferenceManager(self):
        return self

    def getSymbolTable(self):
        return self

    def getAddressFactory(self):
        return self

    def getListing(self):
        return self

    def getFunctions(self, _fwd):
        return iter(sorted(self.funcs, key=lambda f: f.entry.off))

    def getFunctionAt(self, addr):
        return next((f for f in self.funcs if f.entry == addr), None)

    def getFunctionContaining(self, addr):
        return next((f for f in self.funcs if f.entry.off <= addr.off < f.entry.off + f.size), None)

    def getSymbols(self, name):
        return iter(Sym(f.name, f.entry) for f in self.funcs if f.name == name)

    def getPrimarySymbol(self, addr):
        f = self.getFunctionAt(addr)
        return Sym(f.name, addr) if f else None

    def getAddress(self, text):
        return Addr(int(text, 16))

    def getReferenceCountTo(self, addr):
        return len(self.refs.get(addr.off, []))

    def getReferencesTo(self, addr):
        return iter(self.refs.get(addr.off, []))

    def getInstructions(self, _body, _fwd):
        return iter(())

    def startTransaction(self, what):
        self.tx_open += 1
        self.tx_log.append(what)
        return len(self.tx_log)

    def endTransaction(self, _tx, ok):
        self.tx_open -= 1
        self.tx_log.append("commit" if ok else "rollback")


class Project:
    def __init__(self, fail=False):
        self.saves, self.fail = 0, fail

    def save(self, _program):
        if self.fail:
            raise OSError("disk full")
        self.saves += 1


class Result:
    def __init__(self, code):
        self.code = code

    def decompileCompleted(self):
        return self.code is not None

    def getErrorMessage(self):
        return "timeout"

    def getDecompiledFunction(self):
        return self

    def getC(self):
        return self.code


class Decompiler:
    def __init__(self):
        self.calls = 0

    def decompileFunction(self, f, _timeout, _mon):
        self.calls += 1
        if f.name == "broken":
            return Result(None)
        return Result("\n".join([f"void {f.name}(void)", "{"] + [f"  line{i}();" for i in range(20)] + ["}"]))


class GhidraTier(unittest.TestCase):
    def setUp(self):
        main = Func("main", 0x1000, 300)
        parse = Func("parse_packet", 0x2000, 900)
        helper = Func("FUN_00003000", 0x3000, 12)
        thunk = Func("recv", 0x4000, 6, thunk=True)
        broken = Func("broken", 0x5000, 50)
        main.calls, parse.calls = [parse, helper], [thunk, helper]
        parse.callers, helper.callers, thunk.callers = [main], [main, parse], [parse]
        refs = {0x2000: [Ref(0x1010)], 0x3000: [Ref(0x1020), Ref(0x2040), Ref(0x9999, "DATA")],
                0x4000: [Ref(0x2010)]}
        self.prog = Program([main, parse, helper, thunk, broken], refs)
        self.sess = ghidra_session.Session(
            path="/x/sample", sha256="ab" * 32, project=Project(), program=self.prog,
            flat=None, project_name="p", reused=False,
        )
        self.sess.analyzed = True
        self.sess.decompiler = Decompiler()
        import types

        fake = types.ModuleType("ghidra.program.model.symbol")
        fake.SourceType = types.SimpleNamespace(USER_DEFINED="USER_DEFINED")
        self._modules = ["ghidra", "ghidra.program", "ghidra.program.model", "ghidra.program.model.symbol"]
        self._modules = [m for m in self._modules if m not in sys.modules]
        for name in self._modules:
            sys.modules[name] = fake if name.endswith(".symbol") else types.ModuleType(name)
        self._saved = (ghidra_session.get_session, ghidra_session.monitor)
        ghidra_session.get_session = lambda path, wait=20.0: self.sess
        ghidra_session.monitor = lambda: None

    def tearDown(self):
        ghidra_session.get_session, ghidra_session.monitor = self._saved
        for name in self._modules:
            sys.modules.pop(name, None)

    def test_list_functions_sorting_paging_filtering(self):
        out = server.list_functions("/x/sample").splitlines()
        self.assertEqual(out[0], "# functions 1-4 of 4")
        self.assertEqual(out[1], "entry\tsize\txrefs\tname")
        self.assertNotIn("recv", "\n".join(out), "thunks are hidden by default")
        by_xrefs = server.list_functions("/x/sample", sort="xrefs").splitlines()
        self.assertTrue(by_xrefs[2].endswith("FUN_00003000"))
        by_size = server.list_functions("/x/sample", sort="size", limit=1).splitlines()
        self.assertEqual(by_size[0], "# functions 1-1 of 4; more: offset=1")
        self.assertTrue(by_size[2].endswith("parse_packet"))
        self.assertEqual(server.list_functions("/x/sample", min_size=100, name_filter="PARSE").count("\n"), 2)
        self.assertIn("recv", server.list_functions("/x/sample", include_thunks=True))
        self.assertIn("past the end", server.list_functions("/x/sample", offset=99))
        self.assertIn("error", json.loads(server.list_functions("/x/sample", sort="bogus")))

    def test_function_lookup_by_name_address_and_case(self):
        find = lambda t: server._find_function(self.prog, None, t)  # noqa: E731
        self.assertEqual(find("parse_packet").name, "parse_packet")
        self.assertEqual(find("0x2010").name, "parse_packet")
        self.assertEqual(find("00002010").name, "parse_packet")
        self.assertEqual(find("PARSE_PACKET").name, "parse_packet")
        self.assertEqual(find("FUN_00003000").name, "FUN_00003000")
        self.assertIsNone(find("nope"))

    def test_decompile_context_truncation_cache_and_batch(self):
        out = server.decompile("/x/sample", "parse_packet", max_lines=5)
        lines = out.splitlines()
        self.assertEqual(lines[0], "// parse_packet @ 00002000  size=900")
        self.assertIn("// callers: (1) main", lines)
        self.assertIn("// calls: (1) FUN_00003000", lines)
        self.assertIn("// imports: (1) recv", lines)
        self.assertIn("// lines 1-5 of 23; more: start_line=6", lines)
        self.assertEqual(lines[-1], "  line2();")
        server.decompile("/x/sample", "parse_packet", start_line=6)
        self.assertEqual(self.sess.decompiler.calls, 1, "second read must come from the cache")
        both = server.decompile("/x/sample", "main, broken, missing")
        self.assertIn("void main(void)", both)
        self.assertIn("// broken: decompilation of broken failed", both)
        self.assertIn("// missing: function not found", both)

    def test_xrefs_and_callgraph(self):
        out = server.xrefs("/x/sample", "FUN_00003000", limit=2).splitlines()
        self.assertEqual(out[0], "# FUN_00003000 @ 00003000: references 1-2 of 3; more: offset=2")
        self.assertEqual(out[2], "00001020\tUNCONDITIONAL_CALL\tmain")
        tail = server.xrefs("/x/sample", "0x3000", offset=2).splitlines()
        self.assertEqual(tail[2], "00009999\tDATA\t-")
        down = server.callgraph("/x/sample", "main", depth=3)
        self.assertIn("  parse_packet @ 00002000\n    FUN_00003000 @ 00003000 [seen]\n    recv [import]", down)
        up = server.callgraph("/x/sample", "recv", direction="callers", depth=3)
        self.assertIn("  parse_packet @ 00002000\n    main @ 00001000", up)
        self.assertIn("function not found", server._safe(server.callgraph, "/x/sample", "nope"))

    def test_rename_commits_saves_and_invalidates(self):
        server.decompile("/x/sample", "FUN_00003000")
        server.list_functions("/x/sample")
        out = json.loads(server.rename_function("/x/sample", "0x3000", "checksum"))
        self.assertEqual(out, {"renamed": "FUN_00003000", "to": "checksum", "entry": "00003000", "saved": True})
        self.assertEqual(self.prog.tx_log[-1], "commit")
        self.assertEqual(self.prog.tx_open, 0)
        self.assertEqual(self.sess.project.saves, 1)
        self.assertIsNone(self.sess.func_table)
        self.assertEqual(len(self.sess.decomp_cache), 0)
        self.assertIn("checksum", server.list_functions("/x/sample"))

    def test_failed_save_is_reported_not_swallowed(self):
        self.sess.project = Project(fail=True)
        out = json.loads(server.rename_function("/x/sample", "main", "entry_main"))
        self.assertFalse(out["saved"])
        self.assertIn("disk full", out["save_error"])

    def test_pending_analysis_is_a_status_not_an_error(self):
        def pending(path, wait=20.0):
            raise ghidra_session.AnalysisPending("Ghidra is still analyzing this file (42 s so far).")

        ghidra_session.get_session = pending
        out = json.loads(server._safe(server.list_functions, "/x/sample"))
        self.assertEqual(out["status"], "analyzing")


class SessionStore(unittest.TestCase):
    def test_project_root_env_override(self):
        old = os.environ.get("RE_WORKBENCH_PROJECTS")
        os.environ["RE_WORKBENCH_PROJECTS"] = "/tmp/rewb-projects"
        try:
            self.assertEqual(ghidra_session.project_root(), Path("/tmp/rewb-projects"))
        finally:
            if old is None:
                del os.environ["RE_WORKBENCH_PROJECTS"]
            else:
                os.environ["RE_WORKBENCH_PROJECTS"] = old

    def test_hash_follows_content(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "a.bin"
            p.write_bytes(b"one")
            first = ghidra_session.file_sha256(str(p))
            p.write_bytes(b"two!")
            self.assertNotEqual(first, ghidra_session.file_sha256(str(p)))

    def test_missing_ghidra_message_names_the_fix(self):
        old = os.environ.pop("GHIDRA_INSTALL_DIR", None)
        try:
            if not ghidra_session.started():
                out = json.loads(server._safe(server.analyze, sys.executable))
                self.assertIn("GHIDRA_INSTALL_DIR", out["error"])
                self.assertIn("work without Ghidra", out["error"])
        finally:
            if old is not None:
                os.environ["GHIDRA_INSTALL_DIR"] = old

    def test_decompile_cache_is_bounded(self):
        sess = ghidra_session.Session("/p", "0" * 64, None, None, None, "n", False)
        for i in range(ghidra_session.DECOMPILE_CACHE_SIZE + 10):
            ghidra_session.cache_put(sess, (str(i), 0), "x")
        self.assertEqual(len(sess.decomp_cache), ghidra_session.DECOMPILE_CACHE_SIZE)
        self.assertIsNone(ghidra_session.cache_get(sess, ("0", 0)))


class Protocol(unittest.TestCase):
    """The registered tools, as a client sees them."""

    def test_registration(self):
        tools = asyncio.run(server.mcp.list_tools())
        names = [t.name for t in tools]
        self.assertEqual(len(names), len(set(names)))
        for expected in ("triage", "carve", "analyze", "decompile", "callgraph",
                         "search_strings", "set_prototype", "rank_strings"):
            self.assertIn(expected, names)
        for t in tools:
            self.assertIsNone(t.outputSchema, f"{t.name}: structured output doubles the tokens")
            self.assertIsNotNone(t.annotations.readOnlyHint, t.name)
            self.assertTrue(t.title, t.name)
            self.assertLessEqual(len(t.name), 64)
            self.assertGreater(len(t.description), 80, t.name)
            self.assertEqual(t.inputSchema.get("type"), "object")
        writers = {t.name for t in tools if not t.annotations.readOnlyHint}
        self.assertEqual(writers, {"carve", "analyze", "rename_function", "rename_variable",
                                   "set_prototype", "set_label", "set_comment", "close_program",
                                   "mobile_manifest", "mobile_resources", "mobile_unpack"})
        self.assertLessEqual(len(server.INSTRUCTIONS), 4096)

    def test_tool_bodies_run_off_the_event_loop(self):
        seen = {}

        async def run():
            seen["loop"] = threading.get_ident()
            original = server.firmware.scan
            server.firmware.scan = lambda p: {"thread": threading.get_ident()}
            try:
                res = await server.mcp.call_tool("scan_firmware", {"path": sys.executable})
            finally:
                server.firmware.scan = original
            return res

        res = asyncio.run(run())
        content = res[0] if isinstance(res, tuple) else res
        self.assertNotEqual(json.loads(content[0].text)["thread"], seen["loop"])

    def test_stdio_stream_stays_clean(self):
        """End to end over real pipes, with a tool that writes to fd 1."""
        from mcp import ClientSession, StdioServerParameters
        from mcp.client.stdio import stdio_client

        code = (
            "import os\n"
            "from re_workbench_server import server\n"
            "@server.tool('Noise')\n"
            "def noisy() -> str:\n"
            "    '''" + "Writes to stdout the way a JVM or native library would. " * 2 + "'''\n"
            "    print('python noise'); os.write(1, b'native noise\\n'); return 'ok'\n"
            "server.main()\n"
        )
        env = dict(os.environ, PYTHONPATH=str(Path(server.__file__).parents[1]))

        async def run():
            params = StdioServerParameters(command=sys.executable, args=["-c", code], env=env)
            with open(os.devnull, "w") as devnull:
                async with stdio_client(params, errlog=devnull) as (r, w):
                    async with ClientSession(r, w) as s:
                        init = await s.initialize()
                        noise = await s.call_tool("noisy", {})
                        tri = await s.call_tool("triage", {"path": sys.executable})
                        return init, noise, tri

        init, noise, tri = asyncio.run(asyncio.wait_for(run(), 60))
        self.assertIn("triage(path)", init.instructions)
        self.assertEqual(noise.content[0].text, "ok")
        self.assertIsNone(tri.structuredContent)
        self.assertIn("sha256", json.loads(tri.content[0].text))


@unittest.skipUnless(
    os.environ.get("GHIDRA_INSTALL_DIR") and os.environ.get("RE_WORKBENCH_TEST_BINARY"),
    "needs GHIDRA_INSTALL_DIR and RE_WORKBENCH_TEST_BINARY (a small ELF/PE) to run "
    "the deep tools against a real Ghidra",
)
class RealGhidra(unittest.TestCase):
    def test_deep_tools_end_to_end(self):
        target = os.environ["RE_WORKBENCH_TEST_BINARY"]
        with tempfile.TemporaryDirectory() as tmp:
            os.environ["RE_WORKBENCH_PROJECTS"] = tmp
            a = json.loads(server.analyze(target, wait=600))
            self.assertEqual(a["status"], "analyzed", a)
            self.assertGreater(a["function_count"], 0)
            listing = server.list_functions(target, sort="size", limit=5).splitlines()
            entry, _size, _xrefs, name = listing[2].split("\t")
            self.assertIn(name, server.decompile(target, entry))
            for call in (
                lambda: server.disassemble(target, entry, 5),
                lambda: server.xrefs(target, entry),
                lambda: server.callgraph(target, entry),
                lambda: server.list_imports(target),
                lambda: server.list_exports(target),
                lambda: server.list_segments(target),
                lambda: server.search_strings(target, limit=5),
                lambda: server.read_memory(target, entry, 32),
                lambda: server.search_bytes(target, "00 00 ?? 00", 3),
            ):
                self.assertFalse(call().startswith('{"error"'), call())
            for edit in (
                server.rename_function(target, entry, "rewb_test_name"),
                server.set_comment(target, entry, "re-workbench test"),
                server.set_prototype(target, entry, "int rewb_test_name(int a)"),
                server.set_label(target, entry, "rewb_test_label"),
            ):
                self.assertTrue(json.loads(edit).get("saved"), edit)
            self.assertTrue(json.loads(server.close_program(target))["closed"])
            again = json.loads(server.analyze(target))
            self.assertTrue(again["reused_saved_analysis"], again)
            self.assertIn("rewb_test_name", server.list_functions(target, name_filter="rewb_test"))
            server.close_program(target)


if __name__ == "__main__":
    unittest.main()

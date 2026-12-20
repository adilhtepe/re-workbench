"""Tests for the firmwire MCP server.

The static tier (Shannon TOC parsing, SoC detection, section listing, strings)
is exercised against a synthetic in-memory TOC image, so it needs neither a
real modem nor FirmWire. The dynamic tier's command assembly and the artifact
readers are checked against fakes and temp directories; actually booting
FirmWire needs Docker and the images, which this does not require.

    uv run python -m unittest discover -s mcp/tests -v
"""

from __future__ import annotations

import asyncio
import json
import os
import struct
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from firmwire_server import artifacts, modem, runner, server  # noqa: E402


def toc_entry(name: str, offset: int, load: int, size: int, crc: int = 0, eid: int = 0) -> bytes:
    return name.encode().ljust(12, b"\x00") + struct.pack("<iiiii", offset, load, size, crc, eid)


def build_shannon_image() -> bytes:
    """A minimal but valid Shannon TOC image: BOOT, MAIN (with an S318AP
    banner), and an NV memory-map placeholder."""
    toc_region = 0x400
    boot_data = b"BOOTLOADER!!" + b"\x00" * 20
    main_data = (
        b"\x00\x00S318AP_V20240115 XCOVER5\x00"
        + b"LTE RRC CONNECTION SETUP\x00"
        + b"EMMSAP\x00task_main\x00"
        + b"A" * 256
    )
    boot_off = toc_region
    main_off = boot_off + len(boot_data)

    table = bytearray(toc_region)
    # header entry: name "TOC", size = the TOC region length
    table[0x00:0x20] = toc_entry("TOC", 0, 0x40000400, toc_region, 0, 5)
    table[0x20:0x40] = toc_entry("BOOT", boot_off, 0x40000000, len(boot_data), 0x1111, 1)
    table[0x40:0x60] = toc_entry("MAIN", main_off, 0x40010000, len(main_data), 0x2222, 2)
    table[0x60:0x80] = toc_entry("NV", 0, 0x46300000, 0x1000, 0, 4)  # meta placeholder
    # table[0x80:] stays zero -> empty name stops the parse

    blob = bytearray(table)
    blob += boot_data
    blob += main_data
    return bytes(blob)


class StaticParsing(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.path = str(Path(cls.tmp.name) / "modem.bin")
        Path(cls.path).write_bytes(build_shannon_image())

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_vendor_and_parse(self):
        data = Path(self.path).read_bytes()
        self.assertEqual(modem.detect_vendor(data), "shannon")
        entries = modem.parse_shannon(data)
        self.assertEqual([e.name for e in entries], ["BOOT", "MAIN", "NV"])

    def test_meta_section(self):
        entries = modem.parse_shannon(Path(self.path).read_bytes())
        nv = next(e for e in entries if e.name == "NV")
        self.assertTrue(nv.meta_section)
        boot = next(e for e in entries if e.name == "BOOT")
        self.assertFalse(boot.meta_section)

    def test_soc_guess(self):
        data = Path(self.path).read_bytes()
        main = next(e for e in modem.parse_shannon(data) if e.name == "MAIN")
        soc = modem.guess_soc(data[main.offset : main.offset + main.size])
        self.assertEqual(soc["soc"], "S318AP")
        self.assertEqual(soc["date"], 20240115)

    def test_inspect_modem_tool(self):
        out = json.loads(server.inspect_modem(self.path))
        self.assertEqual(out["vendor"], "shannon")
        self.assertEqual(out["soc"], "S318AP")
        self.assertTrue(out["firmwire_supported"])
        self.assertIn("Cortex-R", out["arch"])
        self.assertEqual(out["section_count"], 3)
        main = next(s for s in out["sections"] if s["name"] == "MAIN")
        self.assertEqual(main["load_address"], 0x40010000)

    def test_detect_soc_tool(self):
        out = json.loads(server.detect_soc(self.path))
        self.assertEqual(out["soc"], "S318AP")
        self.assertTrue(out["firmwire_supported"])

    def test_list_sections_tool(self):
        text = server.list_sections(self.path)
        self.assertIn("sections 1-3 of 3", text)
        self.assertIn("MAIN\t", text)
        self.assertIn("0x40010000", text)

    def test_modem_strings_scoped(self):
        text = server.modem_strings(self.path, section="MAIN", pattern="RRC")
        self.assertIn("LTE RRC CONNECTION SETUP", text)
        # offsets are absolute (section base added)
        first = text.splitlines()[1]
        self.assertTrue(first.startswith("0x"))

    def test_read_section_tool(self):
        text = server.read_section(self.path, "BOOT", length=16)
        self.assertIn("BOOTLOADER", text)
        self.assertTrue(text.startswith("40000000"))

    def test_strings_meta_section_refused(self):
        out = json.loads(server.modem_strings(self.path, section="NV"))
        self.assertIn("error", out)

    def test_not_a_shannon_image(self):
        p = Path(self.tmp.name) / "junk.bin"
        p.write_bytes(b"not a toc file at all" * 10)
        out = json.loads(server.inspect_modem(str(p)))
        self.assertEqual(out["vendor"], "unknown")


class VendorAndContainer(unittest.TestCase):
    def test_mtk_magic(self):
        data = struct.pack("<I", modem.MTK_MAGIC) + b"\x00" * 64
        self.assertEqual(modem.detect_vendor(data), "mtk")

    def test_lz4_detect(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "m.lz4"
            p.write_bytes(modem.LZ4_FRAME_MAGIC + b"\x00\x00\x00\x00garbage")
            _, container, info = modem.resolve_image(str(p))
            self.assertEqual(container, "lz4")
            # undecompressable garbage -> reported, not crashed
            self.assertIn("decompressed", info)


class RunnerCommand(unittest.TestCase):
    def test_config_defaults(self):
        cfg = runner.config()
        self.assertEqual(cfg["docker_image"], "firmwire-dev:latest")
        self.assertEqual(cfg["fuzz_image"], "firmwire-fuzz:latest")
        self.assertEqual(cfg["runner"], "docker")

    def test_docker_argv_shape(self):
        with tempfile.TemporaryDirectory() as d:
            fw = Path(d) / "fw"
            (fw).mkdir()
            (fw / "firmwire.py").write_text("# stub\n")
            modem_dir = Path(d) / "m"
            modem_dir.mkdir()
            modem_path = modem_dir / "modem.bin"
            modem_path.write_bytes(b"TOC\x00")
            cfg = runner.config()
            cfg["firmwire_dir"] = str(fw)
            cfg["use_sudo"] = "0"
            argv, ws = runner._build_firmwire_argv(
                cfg, str(modem_path), ["--fuzz", "lte_rrc"], image="img:1", ws_host=None
            )
            self.assertIn("docker", argv)
            self.assertIn("run", argv)
            self.assertIn("img:1", argv)
            self.assertIn("/modem/modem.bin", argv)
            # the FirmWire tree is mounted at /firmwire and is the working dir
            self.assertIn(f"{fw}:/firmwire", argv)
            self.assertIn("-w", argv)
            self.assertEqual(ws, "SCRATCH")


class Artifacts(unittest.TestCase):
    def test_list_crashes_and_stats(self):
        with tempfile.TemporaryDirectory() as d:
            out = Path(d) / "out" / "default"
            (out / "crashes").mkdir(parents=True)
            (out / "hangs").mkdir(parents=True)
            (out / "crashes" / "id:000000,sig:11").write_bytes(b"\x00\x01\x02")
            (out / "crashes" / "README.txt").write_text("skip me")
            (out / "hangs" / "id:000000").write_bytes(b"\x00")
            (out / "fuzzer_stats").write_text(
                "execs_done        : 12345\nunique_crashes    : 1\nexecs_per_sec     : 42.0\n"
            )
            cr = artifacts.list_crashes(str(d))
            self.assertEqual(cr["totals"]["crashes"], 1)  # README not counted
            self.assertEqual(cr["totals"]["hangs"], 1)
            st = artifacts.read_fuzzer_stats(str(d))
            self.assertEqual(st["instances"][0]["stats"]["unique_crashes"], "1")

    def test_read_coverage(self):
        with tempfile.TemporaryDirectory() as d:
            cov = Path(d) / "coverage"
            cov.mkdir()
            (cov / "coverage_seed1.csv").write_text("addr\n0x400\n0x404\n0x400\n")
            res = artifacts.read_coverage(str(d))
            f = res["files"][0]
            self.assertEqual(f["rows"], 3)
            self.assertEqual(f["unique_blocks"], 2)

    def test_read_guestlog(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "guest.log"
            p.write_text("line one\nERROR bad\nline three\n")
            res = artifacts.read_guestlog(str(p), grep="ERROR")
            self.assertEqual(res["matched"], 1)
            self.assertEqual(res["lines"], ["ERROR bad"])


class StdioEndToEnd(unittest.TestCase):
    """The server over real pipes: a clean JSON-RPC stream and a working tool."""

    def test_initialize_and_inspect(self):
        from mcp import ClientSession, StdioServerParameters
        from mcp.client.stdio import stdio_client

        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        modem_path = str(Path(tmp.name) / "modem.bin")
        Path(modem_path).write_bytes(build_shannon_image())

        code = "from firmwire_server import server\nserver.main()\n"
        env = dict(os.environ, PYTHONPATH=str(Path(__file__).resolve().parents[1] / "src"))

        async def run():
            params = StdioServerParameters(command=sys.executable, args=["-c", code], env=env)
            with open(os.devnull, "w") as devnull:
                async with stdio_client(params, errlog=devnull) as (r, w):
                    async with ClientSession(r, w) as s:
                        init = await s.initialize()
                        tools = await s.list_tools()
                        res = await s.call_tool("inspect_modem", {"path": modem_path})
                        return init, tools, res

        init, tools, res = asyncio.run(asyncio.wait_for(run(), 60))
        self.assertIn("inspect_modem", init.instructions)
        names = {t.name for t in tools.tools}
        for expected in ("inspect_modem", "boot", "start_fuzz", "firmwire_status"):
            self.assertIn(expected, names)
        self.assertEqual(json.loads(res.content[0].text)["soc"], "S318AP")


if __name__ == "__main__":
    unittest.main()

---
name: baseband-triage
description: Statically identify and inspect a cellular baseband firmware image (Samsung Shannon or MediaTek modem) with the firmwire MCP server — vendor, SoC, architecture, firmware sections with load addresses and entropy, version banners and strings — without booting anything. Use this whenever the user hands over or points at a baseband/modem image (modem.bin, a Samsung CP_*.tar.md5 / CP image, md1rom, an Exynos/Shannon or MediaTek modem dump) and wants to know what it is, which SoC it is, whether FirmWire supports it, or what is inside it — even if they only say "what modem is this", "which Shannon chip", "is this basebandable", or "look at this CP image".
---

# Baseband Triage

Identify a modem image and map its firmware sections before anyone boots the
emulator. Every tool here is pure Python and instant — no Docker, no FirmWire
install needed.

`path` is an absolute path to the modem image. Shannon images shipped LZ4- or
tar-wrapped are decompressed transparently when the `lz4` tool is around; a
Samsung `CP_*.tar.md5` usually needs unpacking to its `modem.bin` first.

## Workflow

1. **`inspect_modem(path)`** — the whole picture in one call:
   - `vendor`: `shannon` or `mtk`, from the container magic (`TOC` /
     `md1rom`).
   - `soc` + `soc_banner`: the Shannon SoC guessed from the MAIN section's
     version string (e.g. `S318AP`, banner `S318AP_XCOVER5`), with
     `firmwire_supported` saying whether FirmWire has a SoC definition for it,
     and `arch` (Cortex-R LTE vs Cortex-A 5G/NR).
   - `sections`: every TOC entry — `BOOT`, `MAIN`, `VSS`, `NV`, `OFFSET`… —
     with its file offset, guest `load_address`, size, CRC and `entropy`.
     `meta: true` marks a memory-map placeholder with no file data (e.g. NV).

2. **`detect_soc(path)`** is the one-line version when you only need the chip.

3. **Drill into the table of contents.**
   - `list_sections(path)` — the sections as a compact TSV.
   - `read_section(path, "BOOT", length=256)` — hexdump a section header to see
     how it starts.
   - The `MAIN` section's `load_address` is the guest base the baseband code
     runs at — note it before reverse engineering MAIN in a disassembler.

4. **Strings, scoped and filtered.** Never dump a 40 MB MAIN section whole.
   - `modem_strings(path, section="MAIN", kind="interesting")` first — version
     banners, task names, SAP/NAS/RRC terms, diagnostics.
   - Then `pattern=` for a specific hunt:
     - build/version: `(?i)version|build|20\d{6}|_rev`
     - task/SAP names: `[A-Z]{2,}SAP|TASK|QUEUE|MAILBOX`
     - cellular: `(?i)\b(LTE|GSM|UMTS|NR|RRC|EMM|ESM|NAS|SIM|USIM)\b`

5. **What FirmWire can do with it.**
   - `list_socs` — the Shannon (Cortex-R LTE, Cortex-A 5G) and MediaTek SoCs
     FirmWire supports; confirm the image's SoC is on it.
   - `list_loaders` — the loaders and their per-loader arguments (e.g.
     `shannon-loader-nv-data`).
   - `list_modules` — the injectable task and fuzzer modules in the FirmWire
     tree (needs the server's `FIRMWIRE_DIR`). These are what you boot and fuzz.

## Next steps

- To run the image, hand it to **`baseband-emulation`** (boot, snapshot, read
  guest logs).
- To fuzz a protocol handler in it, hand it to **`baseband-fuzzing`**.
- The MAIN section, extracted at its `load_address`, is a normal ARM image —
  take it to **`ghidra-triage`** to reverse specific handlers, then come back
  to emulate or fuzz what you found.

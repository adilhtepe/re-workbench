---
name: baseband-emulation
description: Boot and dynamically analyze a cellular baseband firmware image in the FirmWire emulator through the firmwire MCP server — bring up a Samsung Shannon or MediaTek modem, snapshot it at an address, inject task modules, and read the guest log it produces. Use this whenever the user wants to run, boot, emulate or dynamically analyze a baseband/modem image (e.g. "boot this modem in FirmWire", "emulate the Shannon baseband", "does this firmware come up", "snapshot it at main", "what does the baseband log at boot"), as opposed to only statically inspecting it.
---

# Baseband Emulation

Bring a modem image up in FirmWire and observe it. The dynamic tools shell out
to FirmWire's Docker images, so they need the server's dynamic tier configured.

## Before you boot

Run **`firmwire_status()`** once. It must report `ok: true` — meaning
`FIRMWIRE_DIR` points at a FirmWire tree, Docker runs, and the boot/fuzz images
exist. If it lists gaps, surface them: the usual one is `FIRMWIRE_DIR` unset,
or a FirmWire tree paired with the wrong image. The default
`firmwire_docker_image` is `firmwire-dev:latest` (for a customized/dev tree);
an upstream FirmWire checkout wants `firmwire:latest` instead. The static
`baseband-triage` tools work even when this is red.

Know your target first (`inspect_modem`): the SoC must be one FirmWire supports.

## Workflow

1. **`boot(path, timeout=...)`** — load and run the image. The summary's
   `signals` tell you how far it got: `initialized` (the machine came up),
   `started` (reached its task loop), or `init_failed` / `load_failed` /
   `task_inject_failed`. `log_tail` carries the end of the boot output.

   Emulation does not exit by itself, so the call ends at `timeout` seconds —
   that is expected, not a failure. First boots of a large Shannon image can
   take a while; give it 180–300 s. Pass `stop=True` to halt the CPU at
   startup instead of free-running.

2. **Snapshot a point of interest.** `boot(path, snapshot_at="0x41000000,boot_done",
   workspace="/abs/ws")` saves a restore point the first time that address is
   reached, into a persistent workspace. Later, `list_snapshots(workspace)`
   shows what is saved; dynamic tools can restore from it for fast iteration.

3. **Inject a task module.** Pass `extra_args="-t <module>"` to inject one of
   the modkit task modules (`list_modules`) into baseband memory at boot — for
   a `hello_world` sanity module or your own handler. Injection only takes
   before the task bring-up phase; after that a module never runs.

4. **Read what the baseband logged.** Point `boot` at a `workspace` and use
   `read_guestlog(workspace_or_file, grep=..., tail=...)` to read the guest
   log stream — the baseband's own printf-level output. `grep` with a regex
   (a task name, `ERROR`, a SAP) to find the interesting lines; `tail` to see
   the end. It reports totals so nothing is silently cut.

5. **Debugging flags** go through `extra_args`, e.g.
   `--unassigned-access-log` (flag accesses to unmapped memory — the first
   sign of a missing peripheral), `--debug-peripheral ALL`, or
   `-s 1234` to expose FirmWire's minimal GDB stub.

## Reading results

- A clean `initialized` + `started` with a quiet guest log means the image
  boots — the base for fuzzing.
- `init_failed` with unassigned-access lines points at an unmodeled peripheral
  or the wrong SoC definition.
- To fuzz a handler once the image boots, hand off to **`baseband-fuzzing`**.

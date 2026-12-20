---
name: baseband-fuzzing
description: Fuzz a cellular baseband protocol handler in FirmWire and triage the crashes, through the firmwire MCP server — run a single input through a fuzzer module with coverage, launch and monitor AFL campaigns as background jobs, list crashes and hangs, read fuzzer stats and coverage, and replay crash logs. Use this whenever the user wants to fuzz a baseband/modem (e.g. "fuzz the LTE RRC handler", "fuzz GSM MM on this modem", "start an AFL run against the baseband", "triage this fuzzing crash", "replay the crash log") on a Samsung Shannon or MediaTek image.
---

# Baseband Fuzzing

Drive FirmWire's AFL harness against a baseband protocol handler and make sense
of what falls out. Dynamic tools; the server's dynamic tier must be ready
(`firmwire_status()` → `ok: true`) and the image must boot first — see
`baseband-emulation`.

## Pick a target handler

`list_modules()` lists the fuzzer modules built into the FirmWire tree. For
Shannon these are protocol harnesses like `gsm_cc` (call control), `gsm_mm`
(mobility management), `gsm_sm` (session management) and `lte_rrc`; MediaTek
has `lte_rrc` / `lte_rrc_sequence`. The module name is the first argument to
every tool below.

## Single input first

Before a campaign, prove the harness works on one case:

- **`fuzz_triage(module, input_file, path=...)`** runs one test case headlessly
  with debug hooks on and coverage saved. `crash_detected` says whether it
  faulted the baseband; `log_tail` shows where. With the docker runner, keep
  `input_file` in the same directory as the modem so it is mounted.
- **`read_coverage(workspace)`** summarizes the basic-block coverage CSV the
  triage run wrote (`coverage/coverage_<input>.csv`) — rows and unique blocks,
  so you can tell whether an input actually reached the handler.

A seed that reaches the handler and does not crash is your baseline corpus.

## Run a campaign

- **`start_fuzz(module, input_dir, path=...)`** launches a full AFL campaign as
  a detached background job (the fuzz image) and returns a `job_id`. `input_dir`
  is a directory of seed test cases. AFL drives FirmWire with the standard
  campaign flags; output lands under the job workspace at `/fuzz/out`. Knobs:
  `afl_timeout_ms` (AFL's per-exec `-t`), `role` ("main" / "secondary" for a
  multi-core fleet), and `env="K=V,K=V"` for container variables a harness
  needs — e.g. a Shannon S318AP harness wants `env="FW_S318_FORCE_HARNESS=1"`.
  The campaign keeps running after the call.
- **`list_fuzz_jobs()`** — every job this server started and whether its
  container is still running.
- **`fuzz_job_status(job_id)`** — the live picture: container state, log tail,
  and parsed AFL `fuzzer_stats` (execs, execs/sec, corpus size, unique crashes
  and hangs, coverage, stability). Watch `unique_crashes` and `stability`.
- **`stop_fuzz_job(job_id)`** — stop the container; the workspace (corpus,
  crashes, stats) stays on disk.

## Triage crashes

- **`list_crashes(fuzz_dir)`** — every crash and hang test case under an AFL
  output tree (a job workspace or any `out*/` dir), with instance, filename,
  path and size, plus totals.
- **`fuzzer_stats(fuzz_dir)`** — the AFL stats across all instances when you
  point at a multi-core campaign directory.
- Feed a crashing file back to **`fuzz_triage(module, input_file=<crash>)`** to
  reproduce it with debug hooks and localize the fault from the log and
  coverage.
- **`replay_crash(crashlog, module, path=...)`** replays a persistent-mode
  crash log (written with `--fuzz-crashlog-dir`) to reproduce a multi-input
  crashing sequence, not just a single input.

## Working the loop

1. `fuzz_triage` a seed → confirm it reaches the handler (`read_coverage`).
2. `start_fuzz` from a directory of such seeds.
3. Poll `fuzz_job_status`; when `unique_crashes` climbs, `list_crashes`.
4. `fuzz_triage` / `replay_crash` each crash to get a minimized, explained
   repro, then take the faulting function to `ghidra-triage` for root cause.

Keep this for authorized baseband security research and CTFs only.

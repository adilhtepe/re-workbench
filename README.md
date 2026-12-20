# re-workbench

Reverse engineering and firmware analysis for Claude: two MCP servers — one
that drives headless Ghidra, one that drives the FirmWire baseband emulator —
plus the skills and an agent that know how to use them.

- **re-workbench MCP server** (`mcp/`, `serve.py`) — 28 tools. Instant triage
  with lief, firmware scanning and carving in pure Python, and Ghidra's
  decompiler through PyGhidra. One JVM per session; every analyzed binary is
  saved to a Ghidra project keyed by its SHA-256, so reopening a file takes
  seconds and the renames, prototypes and comments you set are still there.
- **firmwire MCP server** (`mcp/`, `serve_firmwire.py`) — 21 tools for cellular
  baseband firmware (Samsung Shannon, MediaTek). Static, instant modem
  inspection in pure Python (vendor, SoC, TOC sections, strings), then the
  FirmWire emulator through its Docker images: boot an image, snapshot it,
  triage a fuzz input, run AFL campaigns as background jobs, and read back the
  crashes, coverage and guest logs. See [FirmWire baseband analysis](#firmwire-baseband-analysis).
- **Skills** — `ghidra-triage` (understand a binary), `firmware-recon` (map and
  unpack an image), and for baseband: `baseband-triage` (identify a modem
  image), `baseband-emulation` (boot it in FirmWire), `baseband-fuzzing` (fuzz
  a protocol handler and triage crashes). They load on their own when the task
  calls for them. `/re-workbench:re <path>` runs a whole analysis;
  `/re-workbench:re-loop <path>` runs it as an iterative loop for large targets
  (needs the `ralph-loop` plugin).
- **Agent** — `re-analyst`: give it a path and it works level by level, cheap
  tools first, and writes a report to `re-findings/`.

## Requirements

| | |
| --- | --- |
| [uv](https://docs.astral.sh/uv/) | creates the Python environment on first launch |
| Python 3.10 – 3.13 | already installed; the plugin does not let uv download one |
| Ghidra **12.0 or newer** | needed by the Ghidra-backed tools only |
| JDK 21 (JDK 25 for Ghidra 12.2+) | on `PATH`, or pointed to explicitly |

Without Ghidra the server still starts, and `triage`, `list_strings`,
`scan_firmware`, `carve`, `find_crypto` and `hexdump` work. The Ghidra tools
answer with what to configure.

The `firmwire` server's static tools (modem inspection) need nothing beyond
Python. Its dynamic tools (boot, fuzzing) additionally need Docker, a
[FirmWire](https://github.com/FirmWire/FirmWire) source tree and the FirmWire
Docker images; `firmwire_status` reports what is missing.

## Install

### Claude Code

```
/plugin marketplace add adilhtepe/re-workbench
/plugin install re-workbench@re-workbench
```

On enabling the plugin you are asked for a few optional settings, all of which
can be left empty and changed later from `/plugin`:

- **Ghidra install directory** — the folder that contains `ghidraRun`.
- **Java home** — only if `java` is not on `PATH`.
- **FirmWire source tree / default modem / Docker images / runner** — only for
  the `firmwire` server's dynamic tools; its static tools need none of them.

Leave the Ghidra ones empty if `GHIDRA_INSTALL_DIR` (and `JAVA_HOME`) are
already set in the environment Claude Code starts from; the plugin option wins
when both are present. Both MCP servers start together; a server whose
dependencies are absent still loads and its tools report what to configure.

The first launch downloads the Python dependencies (about 100 MB, mostly
PyGhidra's JPype and lief). If the server shows as failed right after
installing, that download outran the 30-second startup limit: run `/mcp` and
reconnect, or start once with `MCP_TIMEOUT=120000`. Later starts take about a
second.

### Claude desktop (Cowork)

The server is a local process, so it is available in sessions that run on your
own computer, where uv, Ghidra and the files you want to analyze are. In a
cloud session the skills load but the tools do not.

### Other MCP clients

Clone the repository and point the client at the server over stdio.
`.mcp.json.example` is a complete configuration to copy from:

```json
{
  "mcpServers": {
    "re-workbench": {
      "command": "uv",
      "args": ["run", "--frozen", "--no-dev", "--project", "/path/to/re-workbench", "/path/to/re-workbench/mcp/src/serve.py"],
      "env": {
        "GHIDRA_INSTALL_DIR": "/path/to/ghidra_12.0_PUBLIC",
        "JAVA_HOME": "/path/to/jdk-21"
      }
    }
  }
}
```

## Tools

All tools take absolute paths. Listings come back as tab-separated text with
the total and the next offset on the first line, so results are small and
nothing is cut off silently.

**No Ghidra needed**

| tool | what it gives you |
| --- | --- |
| `triage` | format, architecture, hashes, mitigations, sections with entropy, imports grouped by capability, packer indicators |
| `list_strings` | strings with offsets, filtered by regex or by class (url, credential, key material, path, …) |
| `scan_firmware` | validated signature hits with sizes, entropy regions, a plaintext / compressed / encrypted verdict |
| `carve` | cuts an object out by offset, decompresses gzip/xz/lzma/bzip2/zlib, and names the command that extracts a filesystem |
| `find_crypto` | algorithms identified by their constants |
| `hexdump` | any region of a file |

**Ghidra — reading**

| tool | what it gives you |
| --- | --- |
| `analyze` | loads and auto-analyzes (or reopens the saved analysis); `profile="fast"` for a quicker first pass; raw blobs take `language` and `base_address` |
| `list_functions` | filter by name or size, sort by address, size or inbound references |
| `decompile` | pseudo-C with callers, callees, imports reached and strings referenced; up to six functions per call |
| `disassemble` | instructions at an address |
| `xrefs` | references to a function, import, string or address |
| `list_imports`, `list_exports`, `list_segments` | the surface and the memory map |
| `search_strings` | strings by regex, with the functions that use them |
| `search_bytes`, `read_memory` | byte patterns and raw memory |
| `callgraph` | callers or callees of a function to a chosen depth |

**Ghidra — recording what you learn** (saved to the project)

`rename_function`, `rename_variable`, `set_prototype`, `set_label`, `set_comment`

**Session**

`session_status`, `close_program`

**Optional ranking** (off unless configured, see below)

`rank_functions`, `rank_strings`, `decision_status`

## FirmWire baseband analysis

A second MCP server, `firmwire`, analyzes cellular baseband firmware with
[FirmWire](https://github.com/FirmWire/FirmWire). It has two tiers. The static
tier is pure Python — instant, and it needs neither FirmWire nor Docker. The
dynamic tier shells out to FirmWire's Docker images.

**Static — identify and inspect a modem image (no Docker)**

| tool | what it gives you |
| --- | --- |
| `inspect_modem` | vendor (Shannon/MediaTek), detected SoC and whether FirmWire supports it, architecture, and every TOC section with load address, size, CRC and entropy; handles LZ4/tar containers |
| `detect_soc` | one-line SoC identification from the MAIN version banner |
| `list_sections` | the firmware sections as a TSV |
| `modem_strings` | strings from the image or one section, filtered by class or regex |
| `read_section` | hexdump bytes of a named section |
| `list_socs`, `list_loaders`, `list_modules` | the SoCs, loaders and injectable modkit task/fuzzer modules FirmWire supports |
| `firmwire_status` | whether the dynamic tier is wired up, with actionable gaps |

**Dynamic — emulate and fuzz (FirmWire Docker images)**

| tool | what it gives you |
| --- | --- |
| `boot` | boot an image and report whether it loaded, initialized and reached its task loop; `snapshot_at` saves a restore point |
| `fuzz_triage` | run one test case through a fuzzer module with coverage; detects a crash |
| `start_fuzz`, `list_fuzz_jobs`, `fuzz_job_status`, `stop_fuzz_job` | launch and manage AFL campaigns as background jobs |
| `replay_crash` | replay a persistent-mode crash log |
| `list_snapshots`, `read_coverage`, `list_crashes`, `fuzzer_stats`, `read_guestlog` | read what a run left in its workspace / AFL output |

The dynamic tools need `FIRMWIRE_DIR` pointed at a FirmWire source tree (the
folder with `firmwire.py` and `modkit/`), a working Docker, and the FirmWire
images. Pair the tree with a matching image: the default `firmwire-dev:latest`
suits a customized/dev tree, while an upstream FirmWire checkout wants
`firmwire:latest` — set it via `firmwire_docker_image`. Run
`firmwire_status` to check all of this; the static tools work regardless. Only
the `firmwire` server uses these — the Ghidra server is unaffected, and you can
enable either server on its own.

For authorized baseband security research and CTFs only.

## Configuration

Environment variables read by the server. In Claude Code the first two are
normally set through the plugin options instead.

| variable | default | meaning |
| --- | --- | --- |
| `GHIDRA_INSTALL_DIR` | — | Ghidra folder |
| `JAVA_HOME` | `java` on `PATH` | JDK to run Ghidra with |
| `RE_WORKBENCH_PROJECTS` | the user cache directory, under `re-workbench/ghidra-projects` | where analyzed projects are kept |
| `RE_WORKBENCH_JVM_HEAP` | JVM default | `-Xmx` value such as `4g`, for large binaries |

The `firmwire` server reads its own variables (in Claude Code, set through its
plugin options):

| variable | default | meaning |
| --- | --- | --- |
| `FIRMWIRE_DIR` | — | FirmWire source tree (has `firmwire.py` + `modkit/`); needed by the dynamic tools only |
| `FIRMWIRE_MODEM` | — | default modem image when a tool is called without a path |
| `FIRMWIRE_RUNNER` | `docker` | `docker` (uses the images below) or `local` (runs `python3 firmwire.py` in the tree) |
| `FIRMWIRE_DOCKER_IMAGE` | `firmwire-dev:latest` | image providing FirmWire's deps for boot/triage (`firmwire:latest` for an upstream tree) |
| `FIRMWIRE_FUZZ_IMAGE` | `firmwire-fuzz:latest` | image for AFL fuzz campaigns |
| `FIRMWIRE_USE_SUDO` | `auto` | whether `docker` needs `sudo` (`auto` probes once) |
| `FIRMWIRE_WORKSPACES` | `$FIRMWIRE_DIR/.mcp-workspaces` | where fuzz workspaces and job records live |

Analyzed projects are never written next to the input file, so read-only
locations are fine. A project is named after the file and the first twelve
characters of its SHA-256: a changed file gets a fresh analysis, a moved or
renamed one reuses the old. Delete the directory to reclaim the space; nothing
else is stored there.

## Troubleshooting

- **The tools are missing.** Check `/mcp`. A failed first start is usually the
  dependency download (see Install); `uv` not being on the `PATH` Claude Code
  sees is the other common cause.
- **`analyze` says Ghidra is not configured.** Set the plugin option or
  `GHIDRA_INSTALL_DIR`, then reconnect the server.
- **`analyze` fails while starting the JVM.** Ghidra 12 needs JDK 21 and
  Ghidra 12.2 needs JDK 25; set the Java option to a matching JDK.
- **`analyze` returns `"status": "analyzing"`.** Auto-analysis of a large
  binary is still running in the background. Call it again; `session_status`
  shows the elapsed time.
- **Zero functions.** A raw blob needs `language` (for example
  `ARM:LE:32:v7`) and usually `base_address`; a packed file has to be
  unpacked first.

## Optional decision-model ranking

**It is a two-way split, not a fine ranking.** Measured on a six-function batch with one
question: three items scored 0.8184-0.8198 and three scored 0.1845-0.1847 — a gap of 0.63
between the groups and 0.0014 inside the top group, which is below the 0.0041 spread the same
facts produce when the wording changes. Read which group an item landed in. The order inside a
group carries no measured signal: in that batch the highest score went to a logging helper,
above the HTTP header parser.

Two extra tools, `rank_functions` and `rank_strings`, will **order** a
candidate list by one question using a local decision model (a small encoder
answering one yes/no-shaped question per forward pass, not a language model).
This is entirely optional: with nothing configured both tools return the same
full candidate list in deterministic order, and every other tool is unaffected.
The repository has no new dependency for it — the client is `urllib` from the
standard library.

### Setup

Point the server at a decision endpoint **on loopback**. With the Claude Code
plugin, set these variables in the environment Claude Code starts from (the
server inherits it); with another client, put them in its `env` block:

```json
"env": {
  "GHIDRA_INSTALL_DIR": "/path/to/ghidra_12.0_PUBLIC",
  "JAVA_HOME": "/path/to/jdk-21",

  "RE_WORKBENCH_DECISION_URL": "http://127.0.0.1:8009",
  "RE_WORKBENCH_DECISION_MODEL": "von-1.3",
  "RE_WORKBENCH_DECISION_TIMEOUT": "60",
  "RE_WORKBENCH_DECISION_MAX_ITEMS": "150"
}
```

| variable | default | meaning |
| --- | --- | --- |
| `RE_WORKBENCH_DECISION_URL` | empty (off) | endpoint; `/v1/systemone` is appended when the URL has no path |
| `RE_WORKBENCH_DECISION_MODEL` | `von-1.3` | model name sent with each request |
| `RE_WORKBENCH_DECISION_TIMEOUT` | `60` | per-request timeout in seconds |
| `RE_WORKBENCH_DECISION_MAX_ITEMS` | `150` | hard cap on requests per call |
| `RE_WORKBENCH_DECISION_MAX_SECONDS` | `300` | wall-clock deadline for one whole batch |
| `RE_WORKBENCH_DECISION_MAX_CONSECUTIVE_ERRORS` | `5` | stop asking after this many failures in a row |

Only `127.0.0.1`, `localhost` and `::1` are accepted; anything else is refused
before a request is made. Redirects are refused too, at every status code: the
URL check only ever sees the URL you configured, and without that the endpoint
could answer `302` and send the request somewhere else. Requests bypass any
configured HTTP proxy.

`RE_WORKBENCH_DECISION_TIMEOUT` is per request and per-request timeouts are
additive, so `RE_WORKBENCH_DECISION_MAX_SECONDS` caps the batch as a whole;
without it the defaults alone (150 items x 60 s) would let one tool call block
for two and a half hours. When a batch stops early it says so in `aborted`, and
every item it never asked about is still in the output with `rank: null` and the
reason.

`decision_status()` reports whether the layer is configured, reachable, which
model answers, and what a batch of 50 or 150 items will cost in wall-clock
seconds. For *this* batch's cost, call `rank_functions` / `rank_strings` with
`dry_run=True`: you get the deterministic list and the estimate with no request
sent.

### Portability

Nothing requires the decision server. Unset, misconfigured or down, the ranking
tools return `{"status": "unavailable", "reason": ...}` together with the
complete candidate list in deterministic order (inbound reference count for
functions, matched pattern-class count for strings). Code that reads the
ordering keeps working; it just stops being model-ordered.

### Measured limits

These numbers come from measurements on a local setup, and they are the reason
the tools are shaped the way they are.

- **Cost.** Latency is super-linear in the length of the state: 76 tokens
  0.57 s, 241 tokens 1.61 s, 961 tokens 7.08 s, 3061 tokens 30.6 s. So evidence
  is capped at ~150 tokens per item and there is one request per item. Observed
  in practice: ~0.9 s per item, so ~50 s for 50 functions. The cost is readable
  *before* the batch runs via `decision_status()` or `dry_run=True`, and the
  whole batch runs under one wall-clock deadline. The `elapsed_s` in a finished
  result is a measurement, not a warning.
- **No thresholds exist.** Scores are banded: 41 measurements all landed inside
  [0.1774, 0.8384]. A rule like ">= 0.85 means yes" structurally cannot fire,
  and an absolute flag rule (">= 0.80 is suspicious") flagged 7 of 7 files in a
  real set. The tools therefore return no judgement of any kind — no
  suspicious/clean, no important/unimportant, just an order and a score.
- **A low score is not a negative answer.** The classic true positive of an
  embedded binary (96 bytes, 14 inbound refs, only `memcpy`) scored 0.1790 and
  ranked last of nine. Nothing is dropped, filtered or hidden on the strength of
  a score, and neither should you drop it. Nor is `rank: null` a low rank: it
  marks an item that was never asked about.
- **Selection is a filter; scoring is not.** `limit` (50 functions, 150 strings)
  and `min_size` cut the candidate list deterministically *before* any scoring,
  and the result reports every count involved (`functions_total`,
  `candidates_total`, `candidates_selected`, `strings_extracted`,
  `strings_examined`, `strings_truncated`). Absent from the output means "not
  selected", never "unimportant".
- **Evidence is generated by code.** The class margin measured smaller than
  paraphrase noise (0.0015 against 0.0041), so evidence comes from one fixed,
  versioned template (`EVIDENCE_TEMPLATE_VERSION`, reported in every result) and
  every item of a batch is rendered the same way. A summary written by a
  language model is not comparable between items. Because the field shape is
  part of the comparison, clamping an over-long item to the token budget drops
  whole trailing list elements and shortens values but never a field label; an
  item that cannot be fitted without losing a label is refused and reported
  instead of being sent in a different shape.
- **One question per item.** Ranking several candidates inside a single call
  inverted the order (glue functions came out top three), hence one
  single-condition request per item. Compound questions also fail quietly: on an
  8-function set a multi-clause question collapsed the spread to 0.0047 — inside
  paraphrase noise — while one concrete condition spread it over 0.63.
- **No persistent write is derived from a score.** Role labelling did not
  generalise (2 of 5 correct on fresh samples; five unrelated functions all
  passed the gate with the same label), so `rename_function` and `set_comment`
  are never driven by the decision layer.

### Calibrate before trusting the order

Do not take the ranking seriously until you have measured it on your own
labelled data. Label a few dozen items, render the evidence with the same
template the server uses, and run:

```
RE_WORKBENCH_DECISION_URL=http://127.0.0.1:8009 \
python3 eval/calibrate.py eval/example-functions.jsonl \
    --question "Does this function read data from the network?"
```

It reports ROC AUC, top-k recall, the score range of each class and an explicit
verdict on whether the question discriminates on that data. Below 30 labelled
items the verdict is `unknown - too few labelled items`: the AUC is still
printed, but on that little data it is not a result.
`eval/example-functions.jsonl` is a ten-line example fixture for smoke-testing
the runner only — it is hand-written, not a corpus, and proves nothing about
your binaries, which is exactly why running it does not produce a verdict.

Rows are matched to their scores by position, so an `evidence` field is never
scored under another row's `key`, and the runner warns about repeated keys,
clamped rows, rows it could not score, and rows whose evidence does not share
one set of template field labels with the rest.

## Development

```
uv run python -m unittest discover -s mcp/tests
```

Stdlib `unittest`, no test-only dependency. The suite covers the firmware and
triage code on synthetic files, the ranking layer against its own loopback
stub, the MCP protocol end to end over stdio, the Ghidra tools against
stand-in objects, and the `firmwire` server's static parsing, command assembly
and artifact readers against a synthetic Shannon image and temp directories
(`test_firmwire.py`) — none of which needs FirmWire or Docker.

The stand-ins do not prove the Ghidra calls themselves. One test class does
that against a real installation and is skipped unless both variables are set:

```
GHIDRA_INSTALL_DIR=/path/to/ghidra RE_WORKBENCH_TEST_BINARY=/bin/ls \
    uv run python -m unittest discover -s mcp/tests -k RealGhidra -v
```

Run it after changing anything in `ghidra_session.py` or the Ghidra half of
`server.py`, and after moving to a new Ghidra release.

On an interpreter without the project's dependencies the ranking-tool tests are
skipped with a notice on stderr; `RE_WORKBENCH_REQUIRE_SERVER_TESTS=1` turns
that skip into a failure, which is what CI should use. Tests that talk to a
real decision server run only when `RE_WORKBENCH_DECISION_URL` is set.

The plugin starts each server from source with `uv run … mcp/src/serve.py` and
`… mcp/src/serve_firmwire.py` against the `pyproject.toml` and `uv.lock` at the
repository root; there is no build step and nothing is installed as a package.
The `firmwire` server adds no dependency — it imports only `mcp` and the
standard library, and shells out to `docker` for the dynamic tier.

Check the plugin manifests with `claude plugin validate .`. Installed copies
are cached per `version` in `.claude-plugin/plugin.json`: bump it with every
release, or users keep the old one.

## Scope

Authorized reverse engineering only: your own binaries, CTFs, malware analyzed
defensively, targets you may inspect. The tools read and describe a file; the
only things they write are carved pieces, the Ghidra project, and the names and
comments you ask for. The `firmwire` dynamic tools additionally run a baseband
image inside the FirmWire emulator and can fuzz its protocol handlers — for
authorized baseband security research and CTFs only. Weaponizing a finding
against someone else's system is out of scope.

## License

MIT — see [LICENSE](LICENSE).

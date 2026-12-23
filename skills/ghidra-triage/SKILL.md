---
name: ghidra-triage
description: Reverse engineer an unknown compiled binary with the re-workbench tools (lief triage + headless Ghidra) — work out what it does, how a routine works, whether it is malicious, or where a specific behavior lives. Use this whenever the user hands over or points at an executable, DLL, .so, .dylib, object file, driver, or any compiled artifact and wants it understood, even if they only say "what is this file", "look at this exe", "is this safe to run", "find where it checks the license/password", "decompile this", "analyze this sample", or "what does this function do". Also use it for ELF binaries pulled out of a firmware image and native libraries pulled out of a mobile app (for the APK/IPA itself use mobile-re).
---

# Ghidra Triage

Turn an unknown binary into an understood one without drowning in output. The
re-workbench MCP server gives you fast lief-based triage and Ghidra's
decompiler; the skill is in the order you use them and in reading each function
*with its context*. Pseudo-C read in isolation is a weak signal — naming a
function from its body alone is how confident wrong conclusions happen.

All tools take an absolute `path`. Listings are tab-separated; their first line
gives the total and the next `offset`, so you always know what you have not
seen.

## Work cheapest-first

Each step narrows the next. Stop as soon as the question is answered.

1. **`triage(path)`** — instant, no Ghidra. Format, architecture, hashes,
   mitigations, sections with entropy, and `capabilities`: the import table
   grouped by what it implies (network, crypto, process, injection,
   persistence, anti-debug…). `CreateRemoteThread` + `WriteProcessMemory` +
   `InternetOpenUrl` tells a story before anything is decompiled.
   If `packer_indicators` appears, the imports and strings belong to the
   unpacking stub. Say so, and treat later findings as being about the stub
   until the file is unpacked.

2. **Strings, filtered.** `list_strings(path, kind="interesting")` first, then
   `pattern=` for what the question needs (`https?://`, `(?i)passw|licen|serial`,
   a file extension, a format string). Never dump every string — a filtered
   page is the highest-value-per-token artifact you have.
   `find_crypto(path)` names the algorithms linked in.

3. **`analyze(path)`** — boots Ghidra and auto-analyzes. Seconds to minutes
   the first time; the result is saved per file hash, so a later session
   reopens it in seconds with every rename intact. If it answers
   `"status": "analyzing"`, call it again to keep waiting. For a large binary,
   `profile="fast"` gives a quicker first pass.

4. **Pick targets** — do not decompile blind:
   - `list_functions(sort="xrefs")` shows the hubs; `sort="size"` the big ones;
     `name_filter="main|WinMain|entry"` jumps to the obvious starts.
   - `search_strings(pattern=…)` turns a string from step 2 into the functions
     that reference it. This is usually the shortest path to the code you want.
   - `list_imports(name_filter="recv|send|exec")` shows which interesting
     imports are actually referenced (`refs`).
   - `callgraph(function, direction="callers")` walks from a dangerous import
     or sink back to what feeds it; `direction="callees"` shows what a handler
     ultimately does.

5. **`decompile(path, function)`** — the payoff. It returns the pseudo-C under
   a comment header with the callers, the internal calls, the imports reached
   and the string literals referenced. Read the header first. Up to six
   functions fit in one call (comma-separated); long ones page with
   `start_line`.

Reach for the surgical tools when pseudo-C is not enough: **`xrefs`** (who
reaches this function, import, string or constant), **`disassemble`** (the exact
compare, a jump table, a timing check, a crypto loop), **`read_memory`** and
**`search_bytes`** (tables, keys, magic values), **`list_segments`** (what is
writable and executable), **`list_exports`** (a library's attack surface).

## Write down what you learn — in the binary

When evidence establishes what something is, record it:
`rename_function`, `rename_variable`, `set_prototype`, `set_label`,
`set_comment`. The edits are saved to the Ghidra project, so every later
decompilation and call graph reads in your names instead of `FUN_00401abc` and
`param_1`. Setting a prototype also propagates types into callers. This is what
makes a long analysis converge instead of restarting each time.

Rename on evidence you read yourself — a string it references, an import it
reaches, a constant it compares against — never on the shape of the code.

## Interpreting without overreaching

- **Follow the evidence chain.** "A loop and some XORs" is not "the decryptor".
  What strings does it touch, who calls it, what does it ultimately reach?
- **Name from behavior plus context.** A function that reaches
  `InternetOpenUrl` and references `"POST"` and a `.php` path is a beacon,
  whatever its locals look like.
- **State confidence.** Separate what the code provably does (this call, this
  compare, this write) from what you infer it is for, and say which is which.
- **Say what you did not look at.** Twelve functions read out of four thousand
  is a finding about twelve functions.

## When things do not work

- `analyze` reports a missing `GHIDRA_INSTALL_DIR`: Ghidra is not configured.
  Steps 1–2 still work; tell the user to set the plugin's `ghidra_install_dir`
  option (or the environment variable) and do not present a strings-only read
  as a full analysis.
- Zero functions after `analyze`: a raw blob needs `language=` and
  `base_address=`; a packed file needs unpacking.
- `session_status()` shows what is loaded and whether an analysis is still
  running. `close_program(path)` frees memory when working through many files.

## Going deeper

- `references/ranking.md` — the optional `rank_functions` / `rank_strings`
  tools: what they measure, what they do not, and why a low score is never a
  reason to skip a function. Read it before using either.
- `references/related-skills.md` — other reverse-engineering skills worth
  having for specific artifact types (Go/Rust/.NET, packers, mobile, memory
  dumps). They are separate installs; use one only if it is listed among the
  available skills.

## Reporting

A short brief first, then the detail:

```
# <filename> — <one-line verdict>
Format / arch / hashes: ...
Mitigations: ...
Capabilities (from imports): ...
Notable strings: ... (offsets or addresses)
Key functions:
  - <name @ address>: what it does (confidence high/med/low) — evidence
Behavior summary: <what the binary does, end to end>
Not established / next steps: ...
```

## Scope

Authorized work: the user's own binaries, CTFs, malware analyzed defensively,
software they have the right to inspect. Reading, decompiling and describing is
the whole job. If asked to weaponize a finding — a working exploit against a
third party's system, defeating licensing on software the user does not own —
decline that part and keep helping with the analysis and the defense.

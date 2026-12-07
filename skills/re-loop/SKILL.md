---
name: re-loop
description: Deep, iterative autonomous reverse engineering of a large binary or firmware image — one phase or a few functions per fresh iteration, with state on disk, until a full report is written. Run as /re-workbench:re-loop <path> [--max-iterations N]. Needs the ralph-loop plugin.
argument-hint: <path-to-binary-or-firmware> [--max-iterations N]
disable-model-invocation: true
---

Run a self-driving, multi-iteration reverse-engineering loop over `$ARGUMENTS`.
Use this instead of `/re-workbench:re` when one pass cannot cover the target
within context: each iteration advances one phase or a few functions, persists
what it found, and a fresh iteration carries on.

If `$ARGUMENTS` has no path, ask which file first. Use the absolute path.

The loop itself comes from the `ralph-loop` plugin. If its `ralph-loop` skill
is not available in this session, say so and offer `/re-workbench:re` instead —
do not improvise a loop.

## Set up, then hand off

1. Create `re-findings/<basename>.md` if it does not exist, and a state file
   `re-findings/<basename>.state.json`:

   ```json
   {"target": "<absolute path>", "phase": "classify", "done": [],
    "targets_pending": [], "targets_done": []}
   ```

   Phases, in order: `classify, surface, strings, structure, decompile, report`.

2. Invoke the `ralph-loop` skill with `--completion-promise "RE_COMPLETE"` and
   the user's `--max-iterations` (default 12), and a prompt that tells every
   iteration to:

   - Read `re-findings/<basename>.state.json` and the findings file.
   - Do only the next incomplete phase — or, in `decompile`, the next three to
     five `targets_pending` — using the re-workbench MCP tools and the working
     method of the `ghidra-triage` skill (or `firmware-recon` for an image).
   - In `structure`, fill `targets_pending` with the functions worth
     decompiling, each with the reason it was chosen.
   - Record conclusions in the Ghidra project as it goes (`rename_function`,
     `set_comment`, `set_prototype`). These are saved, so the next iteration's
     decompilations read in the names this one established.
   - Append results to the findings file and update the state file: advance
     `phase`, move targets from pending to done.
   - Advance a phase only when its artifact exists in the findings file — the
     section is written, the function's summary is there — not on a
     self-report of "done".
   - When the `report` phase is written, output
     `<promise>RE_COMPLETE</promise>` so the loop stops.

State lives in those two files and in the saved Ghidra project, never only in
context — that is what lets a fresh iteration pick up where the last stopped.

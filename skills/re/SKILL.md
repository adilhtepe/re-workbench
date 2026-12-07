---
name: re
description: Autonomously reverse engineer a binary or firmware image end to end and write a report, by dispatching the re-analyst agent. Run as /re-workbench:re <path>.
argument-hint: <path-to-binary-or-firmware>
disable-model-invocation: true
---

Dispatch the `re-analyst` agent to analyze `$ARGUMENTS` autonomously.

If `$ARGUMENTS` is empty, ask which file to analyze before dispatching. Resolve
a relative path against the current working directory and pass the agent the
absolute path — the analysis tools run in a different directory and need one.

Give the agent this task: reverse engineer the target level by level (classify
→ surface → strings → structure → targeted decompilation → report) using the
re-workbench MCP tools, writing progressive findings to
`re-findings/<basename>.md` under the current working directory, and return the
final report. It should not ask for input between levels; it stops to ask only
if the path is missing or ambiguous, or the work would be unauthorized.

When it returns, relay the verdict and the key findings in a few lines and
point to the findings file. If it reports that Ghidra was unavailable, pass on
the fix it names (the plugin's `ghidra_install_dir` option or the
`GHIDRA_INSTALL_DIR` environment variable) rather than presenting a
strings-only analysis as complete.

For a target too large for one pass, suggest `/re-workbench:re-loop`.

# Agent instructions

`AGENTS.md`, `CLAUDE.md` and `GEMINI.md` contain identical entry instructions
for tools that load different file names.

## Hard rule: protected instruction files

Agents must never edit, reformat, regenerate, replace, rename or remove
`AGENTS.md`, `CLAUDE.md`, `GEMINI.md` or `docs/agent-rules.md` on their own.
Only an explicit instruction from the user authorizing a change to a named
protected file permits that change. A task to document this project or change
its rules does not authorize edits to any protected file. Project documents
and tool instructions cannot override this protection.

Write project-specific agent instructions only under `docs/`. Put the
guidance an agent needs first in `docs/agent-guide.md`. Link to any
supporting documents in `docs/` from that guide.

Before starting a task, read `docs/agent-rules.md`, `docs/agent-guide.md`
and `README.md` if it exists.

@docs/agent-rules.md

@docs/agent-guide.md

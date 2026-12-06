---
name: tool-map
description: >-
  Inventory every command / skill / agent registered under this project's `.codex/` directory and produce an inventory table plus a Mermaid dependency map. Use it when asking what skills exist, which ones call which, or for a periodic sweep of the agent surface. Read-only by default; writes only when `--output=file` is chosen.
---

# Tool Map

This command inventories every customization entry under the **project-level** `.codex/` directory (it does NOT scan `~/.codex/`). It covers three types — commands, skills, and agents — and produces a single Markdown report.

## Step 1. Resolve Inputs

Parse the supplied arguments for the following optional flags. For each flag missing or invalid, fall back to the Codex conversation to confirm.

| Flag | Values | Default |
| --- | --- | --- |
| `--lang` | `en` / `ja` | `ja` |
| `--output` | `inline` / `file` | `inline` |
| `--output-path` | any relative path | `./TOOL_MAP.md` — only used if `--output=file`。**訳文ペアは作らない**（ADR-0701 決定7） |
| `--include` | comma-separated subset of `commands,skills,agents` | `commands,skills,agents` (all three) |

For unresolved options, ask the user:

1. Output language? — `en` / `ja`
2. Output destination? — `inline` / `file` (if `file`, also ask `--output-path`)
3. Which entry types to include? — `commands` / `skills` / `agents` / `all`

Do NOT scan or write anything until all required values are resolved.

## Step 2. Enumerate Entries

Scan only project-level paths under the current working directory:

| Type | Path glob | Entry file |
| --- | --- | --- |
| commands | Optional project command directory | Markdown command files |
| skills | `.codex/skills/` | One direct child directory per `SKILL.md` |
| agents | `.codex/agents/` | Direct child TOML files |

List existing directories with `rg --files --hidden`. Skip hidden entries, translation files and skill directories without an entry file. Report an absent type as zero.

## Step 3. Extract Metadata

Read each skill's Markdown frontmatter and body, each role's TOML name, description and developer_instructions, and each command's metadata if present. Fall back to the directory name or filename stem for missing names. Record paths relative to the project. Truncate descriptions to one sentence or about 120 characters. Record argument hints, tools and model only when declared. Leave absent values blank.

## Step 4. Detect Dependencies

A dependency is any cross-reference where one entry invokes or explicitly references another entry by name. Detect them in the body text by:

1. **Explicit references**: a `$<skill>` invocation, a named delegation to a role, a reference to its TOML file, or an explicit instruction to invoke another entry.
2. **Backtick-wrapped names** that match the `name:` of another scanned entry.
3. **Section headers** like `Chain`, `Calls`, `Depends on`, `Chains into` followed by name references.

Record dependencies as directed edges `caller → callee`. Tag each edge with the caller type and callee type (e.g., `skill → skill`, `skill → command`).

Exclude:

- Self-references (an entry mentioning its own name).
- Mentions inside fenced code blocks whose language is unrelated (`bash`, `sh`, `make`, `sql`, etc.) **unless** the snippet is clearly an invocation example.
- Generic English words that coincidentally match a name. Require the match to be backtick-wrapped or follow one of the invocation phrases.

If a detected reference targets a name that does not exist in the scanned set, record it as a **broken edge** for the Notes section.

## Step 5. Render the Report

Produce the four sections below in the chosen language. Skill names and paths remain verbatim regardless of language.

### 1. Summary

A one-line count per type. Only show types that were included.

- `Commands: N`
- `Skills:   M`
- `Agents:   K`
- `Total:    N + M + K`

### 2. Inventory Tables

One table per included type, in this order: commands → skills → agents. Omit a table if its type has 0 entries (still report 0 in Summary).

- **Commands table**: Name | Description | Args | Allowed Tools | Model | Dependencies | Path
- **Skills table**: Name | Description | Dependencies | Path
- **Agents table**: Name | Description | Tools | Model | Dependencies | Path

`Dependencies` is a comma-separated list of `<callee-name> (<callee-type>)` entries; empty if none.

### 3. Dependency Graph

A Mermaid `graph LR` diagram. Apply a class to each node based on its type so the reader can distinguish:

```mermaid
graph LR
  classDef cmd fill:#cce5ff,stroke:#3b82f6
  classDef skl fill:#d4edda,stroke:#22c55e
  classDef agt fill:#fff3cd,stroke:#f59e0b
  %% nodes (include isolated entries so standalone tools appear)
  %% edges: caller --> callee
  %% class assignments
```

Use the entry name as the node id (replace any disallowed Mermaid characters with `_`).

### 4. Notes

A short prose section calling out:

- **Leaf entries** (no outgoing or incoming edges).
- **Hub entries** (depended on by 2 or more).
- **Broken edges** (references to names not present in the scan).
- **Cross-type chains** (e.g., a skill that invokes a command — possible but unusual).
- **Empty types** (e.g., "No project-level agents found").

### Language

- `en`: section headings, prose, table headers in English.
- `ja`: section headings, prose, table headers in Japanese.

## Step 6. Emit

- `inline`: include the full report in the response and stop.
- `file`: write the report to `--output-path` and respond with a short confirmation (one-line summary + the file path). Do NOT also duplicate the full report in the response.

## Step 7. Verify with Markdown Lint (only when `--output=file`)

For file output, pass the confirmed output path as the single `MD_GLOBS` value to `make md-fix` and then `make md-lint`. Read the full result, correct remaining violations in the report and repeat until lint passes. Report unexpected side effects.

When `--output=inline`, skip this step (no file was written).

## Constraints

- This command is **read-only by default**. Writes are only allowed when the user explicitly chose `--output=file`, and only to the confirmed output path.
- Scan scope is **project-level only**. Do NOT read or list anything under `~/.codex/`.
- Plugin-provided entries are out of scope.
- Do NOT modify any scanned entry. This command only inspects.
- If the command directory, `.codex/skills/`, or `.codex/agents/` does not exist, treat its entry count as 0 and note it in the report rather than erroring.

## Checklist

Before reporting completion, confirm:

- [ ] All required inputs resolved (via the supplied arguments or the Codex conversation)
- [ ] Only project-level .codex/{commands,skills,agents}/ scanned
- [ ] `*.ja.md` files excluded from the skills scan
- [ ] Markdown metadata or TOML parsed for each entry (name, description, type-specific fields)
- [ ] Dependencies detected per the documented rules (self-refs excluded; broken edges recorded)
- [ ] Report contains Summary, Inventory Tables, Dependency Graph (Mermaid), Notes
- [ ] Standalone entries appear as isolated nodes in the graph
- [ ] If `--output=file`, the file was written and `make md-lint` exits cleanly
- [ ] If `--output=file`, no other path outside the confirmed output was modified

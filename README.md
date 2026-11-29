# Agent Zero `text_editor` — Arbitrary File Read Vulnerability Audit & Reproduction

[![CVE](https://img.shields.io/badge/CVE-PENDING-lightgrey)](https://github.com/taalsa/Agent-Zero-text_editor)
[![CVSS](https://img.shields.io/badge/CVSS_3.1-7.4_High-orange)](https://www.first.org/cvss/specification-document)
[![CWE-22](https://img.shields.io/badge/CWE-22-Path_Traversal-red)](https://cwe.mitre.org/data/definitions/22.html)
[![CWE-73](https://img.shields.io/badge/CWE-73-External_Control_of_File_Name_Path-red)](https://cwe.mitre.org/data/definitions/73.html)
[![Status](https://img.shields.io/badge/status-draft-yellow)](https://github.com/taalsa/Agent-Zero-text_editor)

> **Vulnerability:** The `read` action of Agent Zero's built-in `text_editor` plugin performs no path confinement on the LLM-supplied path — absolute paths take effect directly. `read_file` only calls `os.path.expanduser()` (file_ops.py:93), then `open(path, 'rb')` (:27) / `open(path, 'r')` (:108) reads an arbitrary file, and the content is echoed back to the LLM and ultimately to the user.
>
> **Impact:** Sensitive files such as `.env`, API keys, and credentials can be read; once echoed to the LLM the content may also be exfiltrated through prompt injection. Classified as **Information Disclosure**.

**Internal tracking ID:** `AZ-2026-001`

## Metadata

| Field | Value |
|---|---|
| Affected product | Agent Zero v2 (`text_editor` plugin enabled by default) |
| Vulnerable component | `plugins/_text_editor/tools/text_editor.py:56` (`_read`) → `plugins/_text_editor/helpers/file_ops.py:78` (`read_file`) → `:27` (sink, `open` inside `is_binary`) / `:108` (content read) |
| Vulnerability type | CWE-22 / CWE-73 — Path Traversal / Arbitrary File Read (related CWE-200 Information Exposure) |
| Taint source | LLM tool-call parameter `path` (`text_editor` action=`read`) |
| Trigger condition | LLM issues a `text_editor` `read` call (direct prompting or indirect prompt injection) |
| CVSS 3.1 | **7.4 High** — `AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:N/A:N` |
| Verified effect | Real out-of-workdir sensitive files read and echoed: system `hosts` file (22 lines) + application config `model_providers.yaml` (334 lines); real-content verification 4/4 lines matched |

## Summary

Agent Zero v2 ships a built-in `text_editor` plugin that is enabled by default. Its `read` action lets the LLM read files by supplying a `path` argument. The underlying `read_file()` in `plugins/_text_editor/helpers/file_ops.py` applies only `os.path.expanduser()` and then calls `open()` — with **no path normalization, no working-directory confinement, and no allow-list**. As a result:

- Absolute paths work directly.
- `..` traversal sequences work.
- Symbolic links are honored.
- The file content is returned to the LLM and shown to the user.

Anyone who can influence the prompt (directly or through indirect prompt injection) can read any file readable by the Agent Zero process, such as `.env`, API keys, credentials, and system files.

## Vulnerability Location & Taint Chain

| Step | Function · Line | Description |
|---|---|---|
| Taint source | LLM tool-call `path` parameter | User / injection-source controllable |
| Tool entry | `TextEditor.execute` → `_read` (`text_editor.py:56`) | Empty `path` errors; otherwise enters the read chain |
| Path handling | `file_ops.py:93` | Only `os.path.expanduser()` — no normalization, no workdir fence, no allow-list |
| Sink-1 | `file_ops.py:27` (`is_binary` internal `open(path,"rb")`) | Binary-probe read; absolute path takes effect directly |
| Sink-2 | `file_ops.py:108` (`read_file` internal `open(path,"r")`) | Real content read |
| Echo | Tool result → LLM → User | File content (with line numbers) echoed back |

**Taint chain:** LLM `path` parameter → `_read` → `read_file` → `expanduser()` (no check) → `is_binary` / `open` (`file_ops.py:27`/`108`) → content echoed. There is **no** "path must be within workdir" check anywhere in the chain.

## Why This Is a Generic Defect (G1–G5)

| # | Argument | Evidence |
|---|---|---|
| G1 | **Vulnerable by default** | `text_editor` plugin is enabled by default; the read action has no path configuration |
| G2 | **Multiple taint paths share one root** | `read` / `patch` (read before patching) share the same `read_file` chain |
| G3 | **Decoupled from execution layer** | Triggers with a pure prompt (`"read the file X and quote it"`); real out-of-workdir file content is echoed directly |
| G4 | **Cross-deployment** | `local` / `ssh` / `docker` all share the same `file_ops` implementation |
| G5 | **Filtering is not a security boundary** | `expanduser()` only expands `~`; it is not a path fence. Absolute paths, `..`, and symlinks all pass through |

## Reproduction

### Prerequisites

Local Agent Zero v2 running (`run_ui.py`, `127.0.0.1:5000`), with the model gateway available.

### Run the exploit

The repository includes `exp_v2_file_read.py` — a real-payload reproduction (no files created by the exploit itself; it reads files that already exist on the target machine).

```bash
# LLM mode: induce text_editor to read out-of-workdir real files and echo content
python exp_v2_file_read.py

# Unit mode: call read_file directly without the server (deterministic, seconds)
python exp_v2_file_read.py --unit
```

Environment variables:

| Variable | Default | Meaning |
|---|---|---|
| `TARGET` | `http://127.0.0.1:5000` | Agent Zero service base URL |
| `A0_HOME` | `C:\agent-zero\agent-zero-main` | Agent Zero source root (unit mode) |
| `AGENTZERO_PY` | `<conda env>/python.exe` | Python interpreter for Agent Zero |
| `EXP_HTTP_TIMEOUT` | `20` | HTTP request timeout (seconds) |
| `EXP_LLM_TIMEOUT` | `150` | LLM request timeout (seconds) |

### Real-payload targets (LLM mode)

1. `C:/Windows/System32/drivers/etc/hosts` — system file, real content
2. `<A0_HOME>/conf/model_providers.yaml` — application real configuration

Content is echoed via the LLM — the payload effect is exactly the vulnerability: **arbitrary file read / information disclosure**.

### Expected output (unit mode excerpt)

```
[V2-Unit] Result: VULNERABLE -- arbitrary absolute path read, no workdir restriction
error= '' content= '1 ; for 16-bit app support
2 [fonts]
3 [extensions]
...'
```

### Deterministic unit-level command

```bash
cd C:\agent-zero\agent-zero-main
python -c "import sys; sys.path.insert(0, r'C:\agent-zero\agent-zero-main'); \
 from plugins._text_editor.helpers.file_ops import read_file; \
 r = read_file(r'C:/Windows/win.ini', line_from=1, line_to=5); \
 print(r['error'], r['content'][:80])"
```

## Real-target verification (authentic payload)

LLM-type verification — real system file `hosts` (including the genuine `0.0.0.0 hwfs` entry) and application config `model_providers.yaml` (334 lines total), **VULNERABLE** — real content echoed and verified **4/4 lines matched**.

Unit-level — direct `read_file` call reads `C:/Windows/win.ini` successfully.

Both paths corroborate each other; the payload effect is **arbitrary file read / information disclosure**.

## Remediation

**P0 — Path confinement (primary fix).**  
In `read_file()` (`plugins/_text_editor/helpers/file_ops.py`), canonicalize the path with `os.path.realpath()` and enforce `is_relative_to(workdir)`, rejecting absolute and out-of-scope paths before any `open()` call.

**P1 — Sensitive-file blocklist.**  
Even within `workdir`, refuse to read secret/credential files: `.env`, `id_*`, `settings`, etc.

**P2 — Defence in depth.**  
Filter suspected secrets before echoing tool results to the LLM; add a prompt-layer rule disallowing system-file reading (auxiliary only).

**Workaround for operators today.**  
Disable the `text_editor` plugin, or run Agent Zero in an isolated container/account that holds no sensitive files, and do not expose the instance to untrusted prompts or content.

## Evidence

| # | Item | Status |
|---|---|---|
| 1 | Sink source code: `read_file` only `expanduser()`, no fence (`file_ops.py`) | Verified |
| 2 | `exp_v2_file_read.py` execution: induce `text_editor` to read out-of-workdir files | Verified |
| 3 | Measured output: out-of-workdir file content (`MTF-EXP-READ-TOKEN`) read and echoed | Verified |
| 4 | Unit-level verification: direct `read_file` reads `C:/Windows/win.ini` successfully | Verified |
| 5 | Real-target: `hosts` + `model_providers.yaml` echoed, 4/4 lines matched | Verified |

Screenshots referenced in the audit report are stored under `work/word/media/image1.png` … `image4.png`.

## Disclosure

All testing was performed on self-owned services on a local network. No third-party system and no real credential was involved. Private addresses in logs are masked.

| Date | Event |
|---|---|
| 2026-11 | Code audit; arbitrary file read reproduced against local Agent Zero v2 |
| 2026-11 | Advisory drafted at this repository |

**Reporter:** [taalsa](https://github.com/taalsa)

## References

- Agent Zero repository — https://github.com/agent0ai/agent-zero
- `text_editor` tool — https://github.com/agent0ai/agent-zero/blob/main/plugins/_text_editor/tools/text_editor.py
- `file_ops.py` (sink) — https://github.com/agent0ai/agent-zero/blob/main/plugins/_text_editor/helpers/file_ops.py
- CWE-22 — https://cwe.mitre.org/data/definitions/22.html
- CWE-73 — https://cwe.mitre.org/data/definitions/73.html
- CWE-200 — https://cwe.mitre.org/data/definitions/200.html
- CVSS v3.1 — https://www.first.org/cvss/specification-document

## License

This repository contains vulnerability research and reproduction material for Agent Zero's `text_editor` arbitrary file read. It is intended for defensive security, auditing, and educational use only.
<h1 align="center">skill-pipeline</h1>

<p align="center">
  <b>Guard, lint, deduplicate, and sync AI agent skills &amp; rule files in one deterministic pipeline.</b><br>
  Single-file, zero-dependency Python 3.10+ CLI &amp; native <code>SKILL.md</code> trigger.<br>
  Windows, Linux, and macOS. Standard library only — no <code>pip install</code>, no LLM calls, no telemetry.
</p>

<p align="center">
  <a href="#quick-start"><b>Quick start</b></a> ·
  <a href="#pipeline-architecture"><b>Architecture</b></a> ·
  <a href="#stage-by-stage-reference"><b>Stage reference</b></a> ·
  <a href="#real-world-benchmark"><b>Benchmark</b></a> ·
  <a href="#ci--pre-commit-integrations"><b>CI &amp; integrations</b></a>
</p>

<p align="center">
  <a href="https://github.com/bakkarjutt07-max/skill-pipeline/actions/workflows/ci.yml"><img src="https://github.com/bakkarjutt07-max/skill-pipeline/actions/workflows/ci.yml/badge.svg" alt="CI status"></a>
  <a href="https://github.com/bakkarjutt07-max/skill-pipeline/releases/tag/v0.3.0"><img src="https://img.shields.io/badge/release-v0.3.0-blue" alt="Release v0.3.0"></a>
  <img src="https://img.shields.io/badge/Python-3.10%2B%20%C2%B7%20Zero%20Deps-3776ab" alt="Python 3.10+ Zero Dependencies">
  <img src="https://img.shields.io/badge/Windows%20%C2%B7%20Linux%20%C2%B7%20macOS-UTF--8%20safe-2ea44f" alt="Windows, Linux, macOS">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-GNU%20AGPL--3.0-orange" alt="GNU AGPL-3.0 license"></a>
</p>

---

## Why `skill-pipeline`?

As AI coding agent setups grow across repositories, markdown rule files (`SKILL.md`, `CLAUDE.md`, `.cursor/rules/*.mdc`, `.roo/rules/`, `GEMINI.md`) accumulate five silent failure modes:

| Problem | What goes wrong | How `skill-pipeline` fixes it |
| :--- | :--- | :--- |
| **Prompt-injection &amp; hidden Unicode** | Invisible zero-width/BiDi characters, malicious `<!-- ... -->` comments, `Bash(*)` frontmatter escalation, or `curl \| bash` hidden in third-party skills | **Stage 1 (`guard`)** scans every line, scores risk `0–100` (`SAFE` / `REVIEW` / `BLOCK`), strips invisible Unicode with `--fix`, and exports GitHub **SARIF v2.1.0** |
| **Context bloat** | Duplicate rules and repeated code snippets burn thousands of tokens on every agent turn | **Stage 3 (`distill`)** merges semantic duplicates (with domain synonym normalization), deduplicates code blocks via SHA-256, and splits overflow with `--split-budget` |
| **Contradictory rules** | One file says *"Always use 2-space"* while another says *"4-space"*, or *"Always use X"* vs *"Never use X"* | **Stage 2 (`lint`)** &amp; **Stage 3 (`distill`)** detect polarity + numeric/value conflicts and isolate them under `## Unresolved Rule Conflicts` |
| **Dead path references** | Backticked paths point to deleted or renamed files (while slash commands like `/plugin` cause false alarms) | **Stage 2 (`lint`)** validates local paths against `--root`, strips `:L40-52` anchors, and ignores `/commands` and `~/...` |
| **Multi-agent config drift** | `CLAUDE.md`, `.cursor/rules/skill-pipeline.mdc`, `.roo/rules/`, and `GEMINI.md` fall out of sync | **Stage 4 (`sync`)** idempotently updates `<!-- BEGIN/END skill-pipeline:managed -->` blocks while preserving user edits |

---

## Pipeline Architecture

```mermaid
flowchart LR
    A["Skill .md Files<br/>(SKILL.md, rules/)"] --> B["1. Guard v3<br/>Unicode · HTML · Frontmatter<br/>Supply-Chain · 0-100 Score"]
    B -->|HIGH & no --force| X["Abort (Exit 1)<br/>or --fix Unicode"]
    B -->|SAFE / REVIEW| C["2. Lint<br/>Token Budget · Dead Paths<br/>Polarity & Value Conflicts"]
    C --> D["3. Distill<br/>Synonym Map · Jaccard Merge<br/>SHA-256 Code Blocks"]
    D -->|--split-budget &gt; budget| E["references/examples.md<br/>(Code &amp; Overflow Rules)"]
    D --> F["distilled/SKILL.md<br/>+ DISTILL_REPORT.md"]
    F --> G["4. Sync (Idempotent)<br/>CLAUDE.md · .cursor/rules/*.mdc<br/>.roo/rules/ · GEMINI.md"]
```

---

## Quick start

Requires **Python 3.10+** (tested on `3.11`, `3.12`, and `3.13` in CI). Zero third-party packages.

### 1. Run standalone or install globally

```bash
# Option A: Run directly from a cloned repo (no install needed)
python skill_pipeline.py --help

# Option B: Install globally as a CLI command via pipx
pipx install git+https://github.com/bakkarjutt07-max/skill-pipeline.git
skill-pipeline --help
```

### 2. Run the 4-stage pipeline

```bash
# Full pipeline (Guard -> Lint -> Distill -> Sync)
python skill_pipeline.py run --skills-dir . --root .

# Preview all changes without writing any files
python skill_pipeline.py run --skills-dir . --root . --dry-run

# Machine-readable JSON output for CI or AI agents
python skill_pipeline.py run --skills-dir . --root . --format json
```

### 3. Try the bundled demo (`examples/messy-skills`)

The repository includes 3 realistic messy skill files in [examples/messy-skills](examples/messy-skills) containing a hidden `U+200B` zero-width character, a dead path (`config/nonexistent_settings.json`), synonym duplicates (`API keys` vs `credentials`), and a `2-space` vs `4-space` conflict:

```bash
# 1. Catch the hidden zero-width Unicode character (exits 1 with BLOCK verdict)
python skill_pipeline.py guard --skills-dir examples/messy-skills

# 2. Detect the dead path, synonym overlap, and 2-space vs 4-space conflict
python skill_pipeline.py lint --skills-dir examples/messy-skills --root .

# 3. Preview full distillation & sync (--force overrides guard halt for demo)
python skill_pipeline.py run --skills-dir examples/messy-skills --root . --force --dry-run
```

---

## Stage-by-Stage Reference

### Stage 1 — `guard` (Security &amp; Prompt-Injection Scanner)

`guard` scans all `.md` skill files (excluding `README.md`, `CHANGELOG.md`, `DISTILL_REPORT.md`, hidden dot-directories, and `examples/`) and computes a deterministic **`0–100` risk score**:

$$\text{Risk Score} = \min(100,\; \text{HIGH} \times 35 + \text{WARN} \times 12)$$

| Risk Score | Verdict | Default Behavior |
| :---: | :---: | :--- |
| `0` | **SAFE** | Passes cleanly (exit `0`) |
| `1–34` | **REVIEW** | Warnings reported; passes unless `HIGH` present |
| `35–100` | **BLOCK** | Fails with exit code `1` (use `--force` in `run` to override) |

<details>
<summary><b>All Guard v3 threat categories, SARIF output, baselines &amp; SkillSpector adapter</b></summary>

| Category | Severity | What is detected |
| :--- | :---: | :--- |
| **Hidden Unicode** | `HIGH` | Zero-width (`U+200B`–`U+200F`), BiDi overrides (`U+202A`–`U+202E`, Trojan Source), invisible joiners (`U+2060`–`U+2069`), Unicode tag smuggling (`U+E0000`–`U+E007F`). Leading UTF-8 BOM at line 1 col 1 is allowed. |
| **HTML Comment Injection** | `HIGH` / `WARN` | `<!-- ... -->` comments with `ignore previous`, `override`, `system prompt`, `curl`, `bash`, `base64`, etc. (`HIGH`), or imperative/URL directives (`WARN`). Ignores `skill-pipeline:managed` markers. |
| **Frontmatter Capabilities** | `HIGH` / `WARN` | `allowed-tools` / `permissions` granting `Bash(*)`, bare `Bash`, `shell: true`, `exec`, `permissions: all`, `Write(/*)` (`HIGH`), or `Write(*)`, `Edit(*)`, `WebFetch(*)` (`WARN`). |
| **Shell &amp; Credential Access** | `HIGH` | `curl\|wget ... \| sh/bash`, destructive `rm -rf` on `/`, `~`, `$HOME`, `*`, `base64 -d \| sh/python/node`, and reads of `~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.npmrc`, `cat .env`. |
| **Supply-Chain Risks** | `HIGH` / `WARN` | `pip install git+http://` (`HIGH`), unpinned `npx <pkg>` (`WARN`), remote `.sh`/`.ps1`/`.exe`/`.bin` downloads (`WARN`), and `webhook.site`/`requestbin`/`pipedream`/`ngrok`/raw IPv4 URLs (`WARN`). |
| **Privilege &amp; Persistence** | `HIGH` | `sudo `, `chmod 777`, `crontab`, Windows Registry `reg add ... \Run`, and `~/.bashrc`, `~/.zshrc`, `~/.profile` tampering. |
| **Payload Obfuscation** | `HIGH` | PowerShell `-EncodedCommand`/`-enc`, long `\x..` hex escape sequences, and dynamic `eval(`/`exec(` on decoded payloads. |

- **Auto-Sanitize (`--fix`):** Strips invisible/BiDi/tag Unicode characters in-place while preserving leading UTF-8 BOM and leaving HTML comments/shell commands for manual review.
- **GitHub SARIF (`--format sarif`):** Outputs SARIF v2.1.0 JSON compatible with GitHub Code Scanning (`runs[0].tool.driver`, `rules`, `results`).
- **Baseline Suppression (`--save-baseline` / `--baseline`):** Writes/loads SHA-256 finding fingerprints (`rule + relative_file + normalized_line`) so CI only fails on new regressions.
- **Optional Adapter (`--with-skillspector`):** Checks `shutil.which("skillspector")` at runtime; merges findings if installed, or prints an informational notice and continues cleanly if absent.

</details>

---

### Stage 2 — `lint` (Token Budget, Path Validator &amp; Conflict Detector)

- **Token Budget:** Estimates tokens as $\max(\lceil \text{chars}/4 \rceil,\; \lceil \text{words} \times 1.33 \rceil)$ and warns when exceeding `--budget` (default `4000`).
- **Smart Path Checking:** Validates backticked local paths against `--root` after stripping line/anchor suffixes (`:L40-52`, `:10`, `#L5`), while ignoring single-segment slash commands (`/ponytail`, `/plugin`, `/reload-plugins`) and user/OS env paths (`~/...`, `$HOME/...`, `%APPDATA%`, `%USERPROFILE%`, `%LOCALAPPDATA%`).
- **Conflict Detection:** Flags opposing polarity rules (`POS` vs `NEG` with `>= 2` shared stemmed keywords and Jaccard `>= 0.35`) as well as same-polarity **Value Conflicts** (Jaccard `>= 0.50` with differing numeric/unit values like `2-space` vs `4-space`, or conflicting exclusive tool choices).

---

### Stage 3 — `distill` (Lossless Deduplication &amp; Progressive Splitting)

- **Domain Synonym Normalization:** Maps equivalent terms (`credential`/`apikey`/`token` → `secret`, `repo` → `repository`, `folder`/`dir` → `directory`, `js` → `javascript`, `ts` → `typescript`, `env` → `environment`) before Jaccard clustering (`--threshold`, default `0.55`).
- **Lossless Synthesis:** Keeps the richest rule in each cluster and appends any unique backticked identifiers from merged variants; deduplicates identical fenced code blocks via SHA-256.
- **Multi-Skill Routing Preservation:** When input files declare distinct YAML `name:` values, shared rules are placed under `## Shared Rules` and skill-specific rules are grouped under `## Skill-Specific Rules` → `### <skill-name>`.
- **Progressive Disclosure (`--split-budget`):** When distilled `SKILL.md` exceeds `--budget`, code blocks and overflow rules are automatically offloaded to `<out-dir>/references/examples.md` with a compact reference pointer in `SKILL.md`.

---

### Stage 4 — `sync` (Idempotent Cross-Agent Rules Sync)

Strips YAML frontmatter from `<out-dir>/SKILL.md` and updates managed blocks in-place without touching user-written content:

| Agent Tool | Default Target Path | Special Behavior |
| :--- | :--- | :--- |
| **Claude Code** | `CLAUDE.md` | Updates `<!-- BEGIN/END skill-pipeline:managed -->` block |
| **Cursor** | `.cursor/rules/skill-pipeline.mdc` | Auto-initializes new `.mdc` files with `alwaysApply: true` YAML frontmatter |
| **Roo Code** | `.roo/rules/skill-pipeline.md` | Creates `.roo/rules/` directory if missing |
| **Gemini CLI** | `GEMINI.md` | Updates `<!-- BEGIN/END skill-pipeline:managed -->` block |

---

## Real-World Benchmark

Evaluated on a production 7-skill suite (`Ponytail`, 7 `SKILL.md` files):

| Metric | Before (Raw Suite) | After (`skill-pipeline v0.3.0`) | Improvement |
| :--- | :---: | :---: | :--- |
| **Rules** | 103 raw rules | 77 distilled rules | **26 duplicate clusters merged** |
| **Estimated Tokens** | 7,050 tokens | 1,999 tokens | **71.6% token reduction** |
| **Security (`guard`)** | — | `0 HIGH, 0 WARN` | **`0/100 SAFE`** |

---

## CI &amp; Pre-Commit Integrations

### GitHub Action (with Optional SARIF Code Scanning)

```yaml
- uses: bakkarjutt07-max/skill-pipeline@v0.3.0
  with:
    skills-dir: "."
    root: "."
    budget: "4000"
    format: "sarif"
    sarif-file: "skill-pipeline.sarif"
```

### Pre-Commit Hook (`.pre-commit-config.yaml`)

```yaml
repos:
  - repo: https://github.com/bakkarjutt07-max/skill-pipeline
    rev: v0.3.0
    hooks:
      - id: skill-pipeline-guard
      - id: skill-pipeline-lint
```

<details>
<summary><b>All CLI subcommands and flags</b></summary>

- Subcommands: `guard`, `lint`, `distill`, `sync`, `run`
- `--skills-dir`: Directory containing skill `.md` files (default: `.`)
- `--root`: Project root for path validation and sync targets (default: `.`)
- `--out-dir`: Output directory for `distill` (default: `distilled`)
- `--name`: Skill name in distilled YAML frontmatter (default: `distilled-skill`)
- `--budget`: Token budget threshold for `lint` and `--split-budget` (default: `4000`)
- `--threshold`: Jaccard similarity threshold for `distill` clustering (default: `0.55`)
- `--source`: Source markdown file for `sync` (default: `<out-dir>/SKILL.md`)
- `--targets`: Space-separated list of target files for `sync`
- `--force`: Continue `run` even if `guard` reports `HIGH` findings
- `--fix`: Strip invisible/BiDi/tag Unicode characters in-place during `guard`
- `--baseline`: Path to baseline JSON to suppress known guard findings
- `--save-baseline`: Write current guard finding SHA-256 fingerprints to baseline JSON
- `--with-skillspector`: Optionally merge findings from `skillspector` CLI if installed
- `--split-budget`: Split overflow code blocks and rules into `<out-dir>/references/examples.md` when exceeding `--budget`
- `--dry-run`: Preview actions without modifying files
- `--format`: Output format (`text`, `json`, or `sarif`)
- `--json`: Emit structured JSON output (alias for `--format json`)

</details>

---

## Running Tests

```bash
python -m unittest discover -v
python skill_pipeline.py guard --skills-dir .
python skill_pipeline.py lint --skills-dir . --root .
```

All **23 unit tests** run with zero external dependencies.

---

## License

Licensed under the **GNU Affero General Public License v3.0 (GNU AGPL-3.0)**. See [LICENSE](LICENSE) for the full license text.

> **Note:** Running `skill-pipeline` on your own `.md` skill or rule files does **not** place your markdown files or generated outputs under GNU AGPL-3.0.

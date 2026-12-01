# skill-pipeline

A single-file, zero-dependency Python 3.10+ CLI & AI Skill tool (`skill_pipeline.py`) paired with a native `SKILL.md` trigger that runs a deterministic 4-stage pipeline (**Guard → Lint → Distill → Sync**) on AI agent markdown skills and rule files (`SKILL.md`, `CLAUDE.md`, `.cursorrules`, `.roo/rules/`, `GEMINI.md`).

## Why `skill-pipeline`?

As AI coding agent setups grow across teams and repositories, markdown rule files accumulate five common failure modes:

1. **Prompt-Injection & Hidden Unicode Risks** — Invisible zero-width characters, BiDi Trojan Source overrides, ASCII tag smuggling, or dangerous `curl | bash` / credential-reading instructions hidden in third-party skills.
2. **Context Bloat** — Redundant rules and duplicated code snippets silently consuming thousands of tokens in every prompt.
3. **Contradictory Rules** — One file says *"Always use X"* while another says *"Never use X"*, causing erratic agent behavior.
4. **Dead Path References** — Backticked file paths pointing to moved or deleted files.
5. **Multi-Agent Config Drift** — `CLAUDE.md`, `.cursorrules`, `.roo/rules/skill-pipeline.md`, and `GEMINI.md` falling out of sync.

## The 4-Stage Pipeline

| Stage | Subcommand | Purpose |
| :--- | :--- | :--- |
| **1. Guard** | `guard` | Scans `.md` skill files for hidden Unicode (`U+200B`–`U+200F`, `U+202A`–`U+202E`, `U+2060`–`U+2069`, `U+E0000`–`U+E007F`), HTML comment prompt-injection (`<!-- ... -->`), YAML frontmatter capability escalation (`Bash(*)`, `permissions: all`), supply-chain risks (unpinned `npx`, `pip install git+http://`, remote `.sh`/`.exe` downloads), privilege escalation/persistence (`sudo`, `chmod 777`, `crontab`, Registry `Run`, shell profiles), and payload obfuscation (`powershell -EncodedCommand`, hex escapes, dynamic `eval`). Emits a `0–100` risk score (`SAFE` / `REVIEW` / `BLOCK`), supports `--fix`, `--format sarif`, `--save-baseline`/`--baseline`, and optional `--with-skillspector`. |
| **2. Lint** | `lint` | Estimates total tokens against `--budget` (default `4000`), checks backticked local paths against `--root`, and detects opposing `POS` vs `NEG` and numeric/value rule conflicts. |
| **3. Distill** | `distill` | Clusters overlapping rules via stemmed keyword Jaccard similarity (`>= --threshold`, default `0.55`), preserves all unique backticked identifiers and SHA-256 deduplicated fenced code blocks, isolates unresolved conflicts, and writes `<out-dir>/SKILL.md` + `<out-dir>/DISTILL_REPORT.md`. With `--split-budget`, offloads code blocks and overflow rules to `<out-dir>/references/examples.md`. |
| **4. Sync** | `sync` | Strips YAML frontmatter and idempotently updates `<!-- BEGIN skill-pipeline:managed -->` ... `<!-- END skill-pipeline:managed -->` blocks across `CLAUDE.md`, `.cursor/rules/skill-pipeline.mdc` (auto-initialized with Cursor MDC frontmatter), `.roo/rules/skill-pipeline.md`, and `GEMINI.md` without touching user-written content. |

## Installation

Zero external dependencies — run `skill_pipeline.py` directly, or install globally via `pipx` / `pip`:

```bash
pipx install git+https://github.com/bakkarjutt07-max/skill-pipeline.git
```

## Quickstart

Requires **Python 3.10+** (tested on 3.11–3.13 in CI; standard library only — zero `pip install` needed).

```bash
# Run the full 4-stage pipeline
python skill_pipeline.py run --skills-dir . --root .

# Preview changes without writing any files
python skill_pipeline.py run --skills-dir . --root . --dry-run

# Machine-readable JSON output for CI or AI agents
python skill_pipeline.py run --skills-dir . --root . --json

# Run individual stages
python skill_pipeline.py guard --skills-dir .
python skill_pipeline.py lint --skills-dir . --root . --budget 4000
python skill_pipeline.py distill --skills-dir . --out-dir distilled --threshold 0.55
python skill_pipeline.py sync --source distilled/SKILL.md --root .
```

### Common Flags

- `--skills-dir`: Directory containing markdown skill files (default: `.`)
- `--root`: Project root for path validation and sync targets (default: `.`)
- `--out-dir`: Output directory for `distill` (default: `distilled`)
- `--name`: Skill name in distilled YAML frontmatter (default: `distilled-skill`)
- `--budget`: Token budget warning threshold for `lint` (default: `4000`)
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
- `--format`: Output format (`text`, `json`, or `sarif` for GitHub Code Scanning)
- `--json`: Emit structured JSON output (alias for `--format json`)

## Real-World Benchmark

Tested on a production 7-skill suite (`Ponytail`, 7 `SKILL.md` files):

| Metric | Before | After (`skill-pipeline`) | Improvement |
| :--- | :--- | :--- | :--- |
| **Rules** | 103 raw rules | 77 distilled rules | **26 duplicate clusters merged** |
| **Estimated Tokens** | 7,050 tokens | 1,999 tokens | **71.6% token reduction** |
| **Security (`guard`)** | — | `0 HIGH, 0 WARN` (`0/100 SAFE`) | Verified clean |

## CI & Pre-Commit Integrations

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
    rev: v0.2.0
    hooks:
      - id: skill-pipeline-guard
      - id: skill-pipeline-lint
```

## Try the Demo Fixtures

Run the pipeline against the bundled `examples/messy-skills` directory to see `guard`, `lint`, and `distill` catch a hidden zero-width character, a dead path reference, synonym-based duplicate rules (`API keys` vs `credentials`), and a `2-space` vs `4-space` indentation conflict:

```bash
# 1. Catch the hidden zero-width Unicode character
python skill_pipeline.py guard --skills-dir examples/messy-skills

# 2. Detect dead paths, synonym overlaps, and the 2-space vs 4-space conflict
python skill_pipeline.py lint --skills-dir examples/messy-skills --root .

# 3. Preview full pipeline (--force overrides the guard halt for demo purposes)
python skill_pipeline.py run --skills-dir examples/messy-skills --root . --force --dry-run
```

## Running Tests

```bash
python -m unittest discover -v
```

## License

Licensed under the **GNU Affero General Public License v3.0 (GNU AGPL-3.0)**. See [LICENSE](LICENSE) for the full license text.

> **Note:** Running `skill-pipeline` on your own `.md` skill or rule files does **not** place your markdown files or generated outputs under GNU AGPL-3.0.

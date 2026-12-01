---
name: skill-pipeline
description: Run the zero-dependency 4-stage AI skill & rule pipeline (Guard -> Lint -> Distill -> Sync) on markdown skills and agent rule files.
---

# skill-pipeline

Use `skill_pipeline.py` to audit, lint, deduplicate, and synchronize AI agent markdown skills and rule files across tools (Claude Code, Cursor, Roo Code, and Gemini CLI).

## Pipeline Stages

1. **Guard** (`guard`): Scans markdown skill files for hidden Unicode characters (zero-width, BiDi overrides, invisible joiners, tag smuggling), dangerous shell execution patterns, and suspicious exfiltration endpoints.
2. **Lint** (`lint`): Estimates token usage against `--budget` (default `4000`), detects dead backticked local paths relative to `--root`, and flags opposing `POS` vs `NEG` rule conflicts.
3. **Distill** (`distill`): Clusters overlapping rules via stemmed keyword Jaccard similarity (`--threshold`, default `0.55`), preserves unique backticked identifiers and SHA-256 deduplicated fenced code blocks, and separates unresolved conflicts into a dedicated manual review section.
4. **Sync** (`sync`): Strips YAML frontmatter from the distilled skill and idempotently updates managed blocks inside target agent config files.

## Agent Usage

Run the full pipeline or individual stages from the repository root:

```bash
python skill_pipeline.py guard --skills-dir .
python skill_pipeline.py lint --skills-dir . --root .
python skill_pipeline.py distill --skills-dir . --out-dir distilled
python skill_pipeline.py sync --source <out-dir>/SKILL.md --root .
python skill_pipeline.py run --skills-dir . --root . --dry-run --json
```

## Operational Rules

- Always run `guard` before `distill` or `sync` when ingesting third-party skill files.
- Never use `--force` on `run` unless you have manually inspected and cleared every `HIGH` finding.
- Always preview destructive or multi-file writes with `--dry-run` first when testing new `--skills-dir` or `--targets` configurations.
- Run `python -m unittest discover -v` after modifying `skill_pipeline.py` to verify all tests pass.

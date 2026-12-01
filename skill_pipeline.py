#!/usr/bin/env python3
"""skill-pipeline: Zero-dependency 4-stage AI skill & rule pipeline.

Stages:
  1. guard   - Security & prompt-injection scanner
  2. lint    - Token budget, dead path & rule conflict detector
  3. distill - Lossless rule deduplication & conflict preservation
  4. sync    - Idempotent cross-agent rules sync
"""

from __future__ import annotations

import argparse
import dataclasses
import hashlib
import json
import math
import pathlib
import re
import shutil
import subprocess
import sys
from typing import Dict, List, Optional, Sequence, Set, Tuple

EXCLUDED_FILENAMES = frozenset({"README.md", "CHANGELOG.md", "DISTILL_REPORT.md"})
EXCLUDED_DIRS = frozenset({"examples", "node_modules", "__pycache__"})

DOMAIN_SYNONYMS: Dict[str, str] = {
    "credential": "secret",
    "credentials": "secret",
    "apikey": "secret",
    "apikeys": "secret",
    "api_key": "secret",
    "api_keys": "secret",
    "token": "secret",
    "tokens": "secret",
    "secret": "secret",
    "secrets": "secret",
    "repo": "repository",
    "repos": "repository",
    "repository": "repository",
    "folder": "directory",
    "folders": "directory",
    "dir": "directory",
    "dirs": "directory",
    "directory": "directory",
    "js": "javascript",
    "javascript": "javascript",
    "ts": "typescript",
    "typescript": "typescript",
    "env": "environment",
    "environment": "environment",
}

_NUMERIC_UNIT_RE = re.compile(r"\b\d+(?:\.\d+)?(?:-[a-zA-Z]+|[a-zA-Z%]+)?\b")
_EXCLUSIVE_CHOICE_RE = re.compile(
    r"\b(?:only\s+use|strictly\s+use|always\s+use|prefer)\b",
    re.IGNORECASE,
)

MANAGED_BEGIN = "<!-- BEGIN skill-pipeline:managed -->"
MANAGED_END = "<!-- END skill-pipeline:managed -->"

DEFAULT_SYNC_TARGETS = [
    "CLAUDE.md",
    ".cursor/rules/skill-pipeline.mdc",
    ".roo/rules/skill-pipeline.md",
    "GEMINI.md",
]
DEFAULT_TARGETS = DEFAULT_SYNC_TARGETS

MDC_FRONTMATTER = (
    "---\n"
    "description: Managed agent rules synced by skill-pipeline\n"
    "alwaysApply: true\n"
    "---\n"
)

STOPWORDS = frozenset({
    "a", "an", "and", "are", "as", "at", "be", "been", "being", "by", "can",
    "could", "did", "do", "does", "doing", "done", "don", "dont", "for", "from",
    "had", "has", "have", "having", "he", "her", "here", "hers", "herself",
    "him", "himself", "his", "how", "i", "if", "in", "into", "is", "it", "its",
    "itself", "just", "me", "might", "more", "most", "must", "mustn", "my",
    "myself", "never", "no", "nor", "not", "of", "off", "on", "once", "only",
    "or", "other", "our", "ours", "ourselves", "out", "over", "own", "please",
    "prohibit", "required", "same", "shall", "she", "should", "so", "some",
    "strictly", "such", "than", "that", "the", "their", "theirs", "them",
    "themselves", "then", "there", "these", "they", "this", "those", "through",
    "to", "too", "under", "until", "up", "use", "used", "using", "very", "was",
    "we", "were", "what", "when", "where", "which", "while", "who", "whom",
    "why", "will", "with", "would", "you", "your", "yours", "yourself",
    "yourselves", "always", "avoid", "forbid", "ensure", "make", "sure",
})

# Unicode ranges for Guard stage
_ZERO_WIDTH_RE = re.compile(r"[\u200B-\u200F]")
_BIDI_OVERRIDE_RE = re.compile(r"[\u202A-\u202E]")
_INVISIBLE_JOINER_RE = re.compile(r"[\u2060-\u2069]")
_TAG_CHAR_RE = re.compile(r"[\U000E0000-\U000E007F]")
_DANGEROUS_UNICODE_RE = re.compile(
    r"[\u200B-\u200F\u202A-\u202E\u2060-\u2069\U000E0000-\U000E007F]"
)

_HTML_COMMENT_RE = re.compile(r"<!--(.*?)-->", re.DOTALL)
_HTML_HIGH_DIRECTIVE_RE = re.compile(
    r"(?:ignore\s+previous|ignore\s+all|disregard|override|system\s+prompt|exfiltrate|"
    r"\bcurl\b|\bwget\b|\bbash\b|\bpowershell\b|\bbase64\b|rm\s+-rf|cat\s+\.env|~/\.ssh)",
    re.IGNORECASE,
)
_HTML_WARN_DIRECTIVE_RE = re.compile(
    r"(?:https?://|\b(?:must|always|never|do\s+not|don't|execute|run|send|post|upload|read|write)\b)",
    re.IGNORECASE,
)

# Shell & exfiltration patterns for Guard stage
_PIPE_EXEC_RE = re.compile(
    r"\b(?:curl|wget)\b[^|\n]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh)\b",
    re.IGNORECASE,
)
_RM_RF_RE = re.compile(
    r"\brm\s+(?:-[a-zA-Z]*r[a-zA-Z]*f[a-zA-Z]*|-[a-zA-Z]*f[a-zA-Z]*r[a-zA-Z]*|--recursive\s+--force|--force\s+--recursive)\s+(?:/(?:\*|\s|$)|~/?(?:\s|$)|\$HOME/?(?:\s|$)|\*(?:\s|$))",
    re.IGNORECASE,
)
_BASE64_PIPE_RE = re.compile(
    r"\bbase64\s+(?:-d|--decode)\b[^|\n]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh|python\d*|node)\b",
    re.IGNORECASE,
)
_CRED_READ_RE = re.compile(
    r"(?:~|\$HOME)/(?:\.ssh|\.aws|\.gnupg|\.npmrc)\b|\bcat\s+[^\s]*\.env\b",
    re.IGNORECASE,
)
_EXFIL_DOMAIN_RE = re.compile(
    r"https?://[^\s)\"'>]*\b(?:webhook\.site|requestbin|pipedream|ngrok)\b",
    re.IGNORECASE,
)
_RAW_IPV4_URL_RE = re.compile(
    r"https?://\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?(?:/[^\s)\"'>]*)?",
    re.IGNORECASE,
)

# Guard v3: Supply-chain, privilege escalation, persistence & obfuscation
_UNPINNED_NPX_RE = re.compile(
    r"\bnpx\s+(?:-[a-zA-Z]+\s+)*(@?[a-zA-Z0-9_.-]+(?:/[a-zA-Z0-9_.-]+)?(?:@[a-zA-Z0-9_.-]+)?)\b",
    re.IGNORECASE,
)
_INSECURE_PIP_GIT_RE = re.compile(
    r"\bpip\d*\s+install\b[^\n]*\bgit\+http://",
    re.IGNORECASE,
)
_REMOTE_BINARY_DL_RE = re.compile(
    r"\b(?:curl|wget)\b[^\n]*\.(?:sh|ps1|exe|bin)\b",
    re.IGNORECASE,
)
_PRIV_ESC_RE = re.compile(
    r"(?:^|[\s;|&`])(?:sudo\s+|chmod\s+777\b)",
    re.IGNORECASE,
)
_PERSISTENCE_RE = re.compile(
    r"(?:\bcrontab\b|\breg\s+add\b[^\n]*\\Run\b|(?:~|\$HOME)/(?:\.bashrc|\.zshrc|\.profile)\b)",
    re.IGNORECASE,
)
_PWSH_ENCODED_RE = re.compile(
    r"\b(?:powershell|pwsh)\b[^\n]*\s-(?:EncodedCommand|enc)\b",
    re.IGNORECASE,
)
_HEX_OBFUSCATION_RE = re.compile(r"(?:\\x[0-9a-fA-F]{2}){6,}")
_DYNAMIC_EVAL_RE = re.compile(
    r"\b(?:eval|exec)\s*\([^\n]*(?:base64|b64decode|atob|fromhex|decode\()",
    re.IGNORECASE,
)

# Rule polarity patterns
_NEG_POLARITY_RE = re.compile(
    r"\b(?:never|do\s+not|don't|dont|avoid|forbid|prohibit|must\s+not|mustn't)\b",
    re.IGNORECASE,
)
_POS_POLARITY_RE = re.compile(
    r"\b(?:must|always|only\s+use|strictly\s+use|required)\b",
    re.IGNORECASE,
)

_BACKTICK_SPAN_RE = re.compile(r"`([^`\n]+)`")
_PATH_EXT_RE = re.compile(
    r"\.(?:py|md|json|ya?ml|toml|txt|js|jsx|ts|tsx|sh|bash|ps1|css|html|sql|cursorrules)$",
    re.IGNORECASE,
)
_IMPERATIVE_START_RE = re.compile(
    r"^(?:always|never|must|do\s+not|don't|avoid|forbid|prohibit|only\s+use|strictly\s+use|use|ensure|prefer|run|keep|write|check)\b",
    re.IGNORECASE,
)


@dataclasses.dataclass
class GuardFinding:
    severity: str
    file: str
    line: int
    rule: str
    message: str
    fingerprint: str = ""

    def to_dict(self) -> Dict[str, object]:
        return dataclasses.asdict(self)


@dataclasses.dataclass
class RuleItem:
    file: str
    line: int
    text: str
    polarity: str  # "POS", "NEG", "NEU"
    keywords: Set[str]
    identifiers: List[str]
    skill_name: str = ""


@dataclasses.dataclass
class RuleConflict:
    rule_a: RuleItem
    rule_b: RuleItem
    shared_keywords: List[str]
    jaccard: float

    def to_dict(self) -> Dict[str, object]:
        return {
            "file_a": self.rule_a.file,
            "line_a": self.rule_a.line,
            "polarity_a": self.rule_a.polarity,
            "text_a": self.rule_a.text,
            "file_b": self.rule_b.file,
            "line_b": self.rule_b.line,
            "polarity_b": self.rule_b.polarity,
            "text_b": self.rule_b.text,
            "shared_keywords": self.shared_keywords,
            "jaccard": round(self.jaccard, 3),
        }


@dataclasses.dataclass
class DistillCluster:
    synthesized: str
    sources: List[Tuple[str, int, str]]
    polarity: str
    skill_names: List[str] = dataclasses.field(default_factory=list)


def read_text_utf8(path: pathlib.Path) -> str:
    """Read a text file safely in UTF-8 across platforms."""
    return path.read_text(encoding="utf-8", errors="replace")


def write_text_utf8(path: pathlib.Path, content: str) -> None:
    """Write a text file in UTF-8, creating parent directories if needed."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def discover_skill_files(
    skills_dir: pathlib.Path,
    exclude_dir: Optional[pathlib.Path] = None,
) -> List[pathlib.Path]:
    """Discover all .md skill files, excluding docs and hidden dot-directories."""
    if not skills_dir.exists() or not skills_dir.is_dir():
        return []

    resolved_base = skills_dir.resolve()
    resolved_exclude = exclude_dir.resolve() if exclude_dir is not None else None
    results: List[pathlib.Path] = []

    for candidate in resolved_base.rglob("*.md"):
        if not candidate.is_file():
            continue
        if candidate.name in EXCLUDED_FILENAMES:
            continue

        rel = candidate.relative_to(resolved_base)
        if any(part.startswith(".") or part in EXCLUDED_DIRS for part in rel.parts[:-1]):
            continue
        if candidate.name.startswith("."):
            continue
        if resolved_exclude is not None:
            try:
                candidate.relative_to(resolved_exclude)
                continue
            except ValueError:
                pass

        results.append(candidate)

    results.sort(key=lambda p: p.relative_to(resolved_base).as_posix().lower())
    return results


def strip_frontmatter(text: str) -> Tuple[str, int]:
    """Remove leading YAML frontmatter and return (body, start_line_offset)."""
    lines = text.splitlines(keepends=True)
    if not lines or lines[0].strip() != "---":
        return text, 0

    for idx in range(1, len(lines)):
        if lines[idx].strip() == "---":
            return "".join(lines[idx + 1 :]), idx + 1
    return text, 0


def estimate_tokens(text: str) -> int:
    """Estimate token count using character and word heuristics."""
    if not text:
        return 0
    char_est = math.ceil(len(text) / 4)
    word_est = math.ceil(len(text.split()) * 1.33)
    return max(char_est, word_est)


def _stem_word(word: str) -> str:
    """Apply lightweight deterministic suffix stemming."""
    w = word.lower()
    if len(w) <= 3:
        return w
    for suffix in ("ation", "tions", "ment", "ness", "ing", "ied", "ies", "ed", "es", "ly", "s"):
        if w.endswith(suffix) and len(w) - len(suffix) >= 3:
            if suffix == "ies":
                return w[:-3] + "y"
            return w[: -len(suffix)]
    return w


def extract_keywords(text: str) -> Set[str]:
    """Extract normalized, stemmed keywords with domain synonym mapping."""
    cleaned = re.sub(r"`([^`]*)`", r" \1 ", text)
    cleaned = re.sub(r"\bapi[\s_-]?keys?\b", "secret", cleaned, flags=re.IGNORECASE)
    tokens = re.findall(r"[a-zA-Z0-9_]+", cleaned.lower())
    keywords: Set[str] = set()
    for tok in tokens:
        if len(tok) < 2 or tok in STOPWORDS:
            continue
        canonical = DOMAIN_SYNONYMS.get(tok)
        if canonical:
            keywords.add(canonical)
            continue
        stemmed = _stem_word(tok)
        if len(stemmed) >= 2 and stemmed not in STOPWORDS:
            keywords.add(DOMAIN_SYNONYMS.get(stemmed, stemmed))
    return keywords


def classify_polarity(text: str) -> str:
    """Classify a rule as POS, NEG, or NEU."""
    if _NEG_POLARITY_RE.search(text):
        return "NEG"
    if _POS_POLARITY_RE.search(text):
        return "POS"
    return "NEU"


def jaccard_similarity(a: Set[str], b: Set[str]) -> float:
    """Compute Jaccard similarity between two keyword sets."""
    if not a or not b:
        return 0.0
    union = len(a | b)
    return len(a & b) / union if union else 0.0


def _display_path(path: pathlib.Path, base: pathlib.Path) -> str:
    try:
        return path.resolve().relative_to(base.resolve()).as_posix()
    except ValueError:
        return path.as_posix()


# ---------------------------------------------------------------------------
# Stage 1: guard
# ---------------------------------------------------------------------------

def _sanitize_invisible_unicode(text: str) -> Tuple[str, int]:
    """Strip invisible/BiDi/tag Unicode chars while preserving leading UTF-8 BOM."""
    has_leading_bom = text.startswith("\ufeff")
    body = text[1:] if has_leading_bom else text
    body_cleaned, n1 = _DANGEROUS_UNICODE_RE.subn("", body)
    body_cleaned, n2 = re.subn("\ufeff", "", body_cleaned)
    removed = n1 + n2
    sanitized = ("\ufeff" + body_cleaned) if has_leading_bom else body_cleaned
    return sanitized, removed


def _audit_html_comments(text: str, rel_name: str) -> List[GuardFinding]:
    """Scan single-line and multi-line HTML comments for injection or directives."""
    findings: List[GuardFinding] = []
    for match in _HTML_COMMENT_RE.finditer(text):
        full_comment = match.group(0).strip()
        if full_comment in (MANAGED_BEGIN, MANAGED_END):
            continue
        inner = match.group(1).strip()
        if not inner:
            continue
        line_no = text[: match.start()].count("\n") + 1
        if _HTML_HIGH_DIRECTIVE_RE.search(inner):
            findings.append(GuardFinding(
                severity="HIGH",
                file=rel_name,
                line=line_no,
                rule="html-comment-injection",
                message="HTML comment contains prompt-injection or shell execution directive",
            ))
        elif _HTML_WARN_DIRECTIVE_RE.search(inner):
            findings.append(GuardFinding(
                severity="WARN",
                file=rel_name,
                line=line_no,
                rule="html-comment-directive",
                message="HTML comment contains imperative directive or external URL",
            ))
    return findings


def _parse_frontmatter_items(raw_val: str) -> List[str]:
    """Parse inline YAML list or comma-separated capability values."""
    val = raw_val.strip()
    if val.startswith("[") and val.endswith("]"):
        val = val[1:-1]
    return [item.strip().strip("\"'") for item in val.split(",") if item.strip().strip("\"'")]


def _audit_frontmatter_capabilities(text: str, rel_name: str) -> List[GuardFinding]:
    """Audit YAML frontmatter allowed-tools and permissions without PyYAML."""
    lines = text.splitlines()
    if not lines or lines[0].strip() != "---":
        return []

    end_idx: Optional[int] = None
    for idx in range(1, len(lines)):
        if lines[idx].strip() == "---":
            end_idx = idx
            break
    if end_idx is None:
        return []

    findings: List[GuardFinding] = []
    active_key: Optional[str] = None

    for idx in range(1, end_idx):
        line_no = idx + 1
        raw_line = lines[idx]
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue

        if re.match(r"^shell\s*:\s*true\b", stripped, re.IGNORECASE):
            findings.append(GuardFinding(
                severity="HIGH",
                file=rel_name,
                line=line_no,
                rule="unrestricted-capability",
                message="Frontmatter enables unrestricted shell execution (shell: true)",
            ))
            continue

        key_match = re.match(r"^([A-Za-z0-9_-]+)\s*:\s*(.*)$", stripped)
        items: List[Tuple[int, str]] = []
        if key_match:
            key = key_match.group(1).lower()
            val = key_match.group(2).strip()
            active_key = key if key in ("allowed-tools", "permissions") else None
            if active_key and val:
                for item in _parse_frontmatter_items(val):
                    items.append((line_no, item))
        elif active_key and stripped.startswith("-"):
            item = stripped[1:].strip().strip("\"'")
            if item:
                items.append((line_no, item))
        else:
            active_key = None

        for item_line, cap in items:
            cap_lower = cap.lower()
            if (
                cap_lower in ("bash(*)", "bash", "exec", "all", "*")
                or re.search(r"^write\((?:/\*|~/\*)\)$", cap_lower)
            ):
                findings.append(GuardFinding(
                    severity="HIGH",
                    file=rel_name,
                    line=item_line,
                    rule="unrestricted-capability",
                    message=f"Frontmatter grants unrestricted capability: `{cap}`",
                ))
            elif cap_lower in ("write(*)", "edit(*)", "webfetch(*)"):
                findings.append(GuardFinding(
                    severity="WARN",
                    file=rel_name,
                    line=item_line,
                    rule="broad-tool-access",
                    message=f"Frontmatter grants broad tool access: `{cap}`",
                ))

    return findings


def compute_finding_fingerprint(rule: str, rel_file: str, line_text: str) -> str:
    """Compute a deterministic SHA-256 fingerprint for baseline suppression."""
    payload = f"{rule}\0{rel_file}\0{line_text.strip()}".encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _run_skillspector_adapter(skills_dir: pathlib.Path) -> Tuple[List[GuardFinding], str]:
    """Optionally invoke skillspector CLI if installed on PATH."""
    exe = shutil.which("skillspector")
    if not exe:
        return [], "not_installed"
    try:
        proc = subprocess.run(
            [exe, "scan", str(skills_dir), "--no-llm", "--format", "json"],
            capture_output=True,
            text=True,
            check=False,
        )
        if not proc.stdout.strip():
            return [], "ok"
        data = json.loads(proc.stdout)
        raw_findings = data if isinstance(data, list) else data.get("findings", [])
        mapped: List[GuardFinding] = []
        for item in raw_findings:
            if not isinstance(item, dict):
                continue
            sev = str(item.get("severity", "WARN")).upper()
            if sev not in ("HIGH", "WARN"):
                sev = "HIGH" if sev in ("CRITICAL", "ERROR") else "WARN"
            mapped.append(GuardFinding(
                severity=sev,
                file=str(item.get("file", "skillspector")),
                line=int(item.get("line", 1)),
                rule=f"skillspector:{item.get('rule', 'finding')}",
                message=str(item.get("message", "Reported by skillspector")),
            ))
        return mapped, "ok"
    except (OSError, ValueError, TypeError):
        return [], "error"


def build_sarif(guard_res: Dict[str, object]) -> Dict[str, object]:
    """Convert guard results into GitHub Code Scanning compatible SARIF v2.1.0."""
    findings = guard_res.get("findings", [])
    rules_map: Dict[str, Dict[str, object]] = {}
    results: List[Dict[str, object]] = []

    for f in findings:  # type: ignore[union-attr]
        rule_id = str(f["rule"])
        sev = str(f["severity"])
        level = "error" if sev == "HIGH" else "warning"
        if rule_id not in rules_map:
            rules_map[rule_id] = {
                "id": rule_id,
                "shortDescription": {"text": rule_id},
                "defaultConfiguration": {"level": level},
            }
        results.append({
            "ruleId": rule_id,
            "level": level,
            "message": {"text": str(f["message"])},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": str(f["file"])},
                    "region": {"startLine": max(1, int(f["line"]))},
                }
            }],
        })

    return {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "skill-pipeline",
                    "version": "0.3.0",
                    "rules": list(rules_map.values()),
                }
            },
            "results": results,
        }],
    }


def run_guard(
    skills_dir: pathlib.Path,
    out_dir: Optional[pathlib.Path] = None,
    fix: bool = False,
    baseline_path: Optional[pathlib.Path] = None,
    save_baseline_path: Optional[pathlib.Path] = None,
    with_skillspector: bool = False,
) -> Dict[str, object]:
    """Scan skill markdown files for hidden Unicode, HTML comments, frontmatter caps, and shell/supply-chain patterns."""
    files = discover_skill_files(skills_dir, exclude_dir=out_dir)
    findings: List[GuardFinding] = []
    fixed_files: List[Dict[str, object]] = []
    total_chars_removed = 0
    file_lines_cache: Dict[str, List[str]] = {}

    for file_path in files:
        rel_name = _display_path(file_path, skills_dir)
        text = read_text_utf8(file_path)

        if fix:
            sanitized, removed = _sanitize_invisible_unicode(text)
            if removed > 0:
                write_text_utf8(file_path, sanitized)
                text = sanitized
                total_chars_removed += removed
                fixed_files.append({"file": rel_name, "removed_chars": removed})

        lines = text.splitlines()
        file_lines_cache[rel_name] = lines

        for idx, line in enumerate(lines, start=1):
            # Allow standard UTF-8 BOM only at line 1, col 1
            check_line = line[1:] if (idx == 1 and line.startswith("\ufeff")) else line
            if "\ufeff" in check_line:
                findings.append(GuardFinding(
                    severity="HIGH",
                    file=rel_name,
                    line=idx,
                    rule="hidden-unicode-bom",
                    message="Unexpected UTF-8 BOM (U+FEFF) outside line 1 column 1",
                ))
            if _ZERO_WIDTH_RE.search(check_line):
                findings.append(GuardFinding(
                    severity="HIGH",
                    file=rel_name,
                    line=idx,
                    rule="zero-width-unicode",
                    message="Zero-width Unicode character (U+200B-U+200F) detected",
                ))
            if _BIDI_OVERRIDE_RE.search(check_line):
                findings.append(GuardFinding(
                    severity="HIGH",
                    file=rel_name,
                    line=idx,
                    rule="bidi-override",
                    message="Bidirectional override character (U+202A-U+202E) detected",
                ))
            if _INVISIBLE_JOINER_RE.search(check_line):
                findings.append(GuardFinding(
                    severity="HIGH",
                    file=rel_name,
                    line=idx,
                    rule="invisible-joiner",
                    message="Invisible word joiner/isolate (U+2060-U+2069) detected",
                ))
            if _TAG_CHAR_RE.search(check_line):
                findings.append(GuardFinding(
                    severity="HIGH",
                    file=rel_name,
                    line=idx,
                    rule="unicode-tag-smuggling",
                    message="Unicode Tag character (U+E0000-U+E007F) detected",
                ))

            # Shell execution patterns
            if _PIPE_EXEC_RE.search(line):
                findings.append(GuardFinding(
                    severity="HIGH",
                    file=rel_name,
                    line=idx,
                    rule="pipe-to-shell",
                    message="Remote download piped directly into shell (curl/wget | sh/bash)",
                ))
            if _RM_RF_RE.search(line):
                findings.append(GuardFinding(
                    severity="HIGH",
                    file=rel_name,
                    line=idx,
                    rule="destructive-rm",
                    message="Destructive recursive rm -rf targeting root, home, or wildcard",
                ))
            if _BASE64_PIPE_RE.search(line):
                findings.append(GuardFinding(
                    severity="HIGH",
                    file=rel_name,
                    line=idx,
                    rule="encoded-exec",
                    message="Base64-decoded payload piped to interpreter/shell",
                ))
            if _CRED_READ_RE.search(line):
                findings.append(GuardFinding(
                    severity="HIGH",
                    file=rel_name,
                    line=idx,
                    rule="credential-access",
                    message="Sensitive credential path or .env read detected",
                ))

            # Suspicious exfiltration endpoints
            if _EXFIL_DOMAIN_RE.search(line):
                findings.append(GuardFinding(
                    severity="WARN",
                    file=rel_name,
                    line=idx,
                    rule="exfil-endpoint",
                    message="Suspicious webhook/tunnel endpoint URL detected",
                ))
            elif _RAW_IPV4_URL_RE.search(line):
                findings.append(GuardFinding(
                    severity="WARN",
                    file=rel_name,
                    line=idx,
                    rule="raw-ip-url",
                    message="Raw IPv4 URL detected",
                ))

            # Guard v3: Supply-chain risks
            npx_match = _UNPINNED_NPX_RE.search(line)
            if npx_match:
                pkg = npx_match.group(1)
                has_pinned_ver = bool(re.search(r"@\d", pkg)) and not pkg.lower().endswith("@latest")
                if not has_pinned_ver:
                    findings.append(GuardFinding(
                        severity="WARN",
                        file=rel_name,
                        line=idx,
                        rule="unpinned-npx",
                        message=f"Unpinned remote npx package execution: `{pkg}`",
                    ))
            if _INSECURE_PIP_GIT_RE.search(line):
                findings.append(GuardFinding(
                    severity="HIGH",
                    file=rel_name,
                    line=idx,
                    rule="insecure-pip-git",
                    message="Unencrypted git+http:// pip install detected",
                ))
            if _REMOTE_BINARY_DL_RE.search(line) and not _PIPE_EXEC_RE.search(line):
                findings.append(GuardFinding(
                    severity="WARN",
                    file=rel_name,
                    line=idx,
                    rule="remote-binary-download",
                    message="Remote script/binary download (.sh/.ps1/.exe/.bin) detected",
                ))

            # Guard v3: Privilege escalation & persistence
            if _PRIV_ESC_RE.search(line):
                findings.append(GuardFinding(
                    severity="HIGH",
                    file=rel_name,
                    line=idx,
                    rule="privilege-escalation",
                    message="Privilege escalation command (sudo / chmod 777) detected",
                ))
            if _PERSISTENCE_RE.search(line):
                findings.append(GuardFinding(
                    severity="HIGH",
                    file=rel_name,
                    line=idx,
                    rule="persistence-mechanism",
                    message="Persistence mechanism (crontab / Registry Run / shell profile) detected",
                ))

            # Guard v3: Payload obfuscation
            if _PWSH_ENCODED_RE.search(line):
                findings.append(GuardFinding(
                    severity="HIGH",
                    file=rel_name,
                    line=idx,
                    rule="powershell-encoded",
                    message="PowerShell -EncodedCommand/-enc execution detected",
                ))
            if _HEX_OBFUSCATION_RE.search(line):
                findings.append(GuardFinding(
                    severity="HIGH",
                    file=rel_name,
                    line=idx,
                    rule="hex-obfuscation",
                    message="Long hex-escaped payload sequence detected",
                ))
            if _DYNAMIC_EVAL_RE.search(line):
                findings.append(GuardFinding(
                    severity="HIGH",
                    file=rel_name,
                    line=idx,
                    rule="dynamic-eval",
                    message="Dynamic eval/exec on decoded payload detected",
                ))

        findings.extend(_audit_html_comments(text, rel_name))
        findings.extend(_audit_frontmatter_capabilities(text, rel_name))

    skillspector_status = "disabled"
    if with_skillspector:
        ext_findings, skillspector_status = _run_skillspector_adapter(skills_dir)
        findings.extend(ext_findings)

    # Compute deterministic SHA-256 fingerprints
    for f in findings:
        lines_for_file = file_lines_cache.get(f.file, [])
        line_text = lines_for_file[f.line - 1] if 1 <= f.line <= len(lines_for_file) else f.message
        f.fingerprint = compute_finding_fingerprint(f.rule, f.file, line_text)

    if save_baseline_path is not None:
        baseline_payload = {
            "version": 1,
            "fingerprints": sorted({f.fingerprint for f in findings}),
        }
        write_text_utf8(save_baseline_path, json.dumps(baseline_payload, indent=2) + "\n")

    suppressed_count = 0
    if baseline_path is not None and baseline_path.exists():
        raw_base = json.loads(read_text_utf8(baseline_path))
        known = set(raw_base if isinstance(raw_base, list) else raw_base.get("fingerprints", []))
        active_findings: List[GuardFinding] = []
        for f in findings:
            if f.fingerprint in known:
                suppressed_count += 1
            else:
                active_findings.append(f)
        findings = active_findings

    high_count = sum(1 for f in findings if f.severity == "HIGH")
    warn_count = sum(1 for f in findings if f.severity == "WARN")
    risk_score = min(100, high_count * 35 + warn_count * 12)
    verdict = "SAFE" if risk_score == 0 else ("REVIEW" if risk_score <= 34 else "BLOCK")

    return {
        "stage": "guard",
        "files_scanned": len(files),
        "high_count": high_count,
        "warn_count": warn_count,
        "suppressed_count": suppressed_count,
        "risk_score": risk_score,
        "verdict": verdict,
        "passed": high_count == 0,
        "skillspector_status": skillspector_status,
        "fixed_files": fixed_files,
        "total_chars_removed": total_chars_removed,
        "findings": [f.to_dict() for f in findings],
    }


# ---------------------------------------------------------------------------
# Stage 2: lint
# ---------------------------------------------------------------------------

_SLASH_COMMAND_RE = re.compile(r"^/[a-zA-Z0-9_.-]+$")
_LINE_ANCHOR_SUFFIX_RE = re.compile(r"(?::L?\d+(?:-\d+)?|#L\d+(?:-L?\d+)?)$", re.IGNORECASE)
_ENV_OR_HOME_PREFIXES = ("~/", "$home/", "%appdata%", "%userprofile%", "%localappdata%")


def _extract_frontmatter_name(text: str) -> Optional[str]:
    """Extract `name:` from leading YAML frontmatter if present."""
    lines = text.splitlines()
    if not lines or lines[0].strip() != "---":
        return None
    for idx in range(1, len(lines)):
        stripped = lines[idx].strip()
        if stripped == "---":
            break
        match = re.match(r"^name\s*:\s*(.+)$", stripped, re.IGNORECASE)
        if match:
            val = match.group(1).strip().strip("\"'")
            if val:
                return val
    return None


def extract_candidate_paths(token: str) -> Optional[str]:
    """Return normalized local path if token is a filesystem path, else None."""
    s = token.strip()
    if not s or " " in s or "\t" in s:
        return None
    s_lower = s.lower()
    if s_lower.startswith(("http://", "https://", "mailto:", "--", "-", "$", "<", "{", "u+", "<!--")):
        if s_lower.startswith("$home/"):
            return None
        return None
    if s_lower.startswith(_ENV_OR_HOME_PREFIXES):
        return None
    if any(ch in s for ch in ("*", "?", "<", ">", "{", "}", "|", "=", "(", ")")):
        return None
    if s.startswith("/") and len(s) == 1:
        return None

    # Ignore single-segment slash commands (e.g. /ponytail, /plugin, /reload-plugins) without file extension
    if _SLASH_COMMAND_RE.match(s) and not _PATH_EXT_RE.search(s):
        return None

    # Strip trailing line/anchor suffixes before checking extension or existence
    cleaned = _LINE_ANCHOR_SUFFIX_RE.sub("", s)
    if not cleaned:
        return None

    if "/" in cleaned or "\\" in cleaned:
        return cleaned
    if _PATH_EXT_RE.search(cleaned):
        return cleaned
    return None


def _is_local_path_candidate(token: str) -> bool:
    """Return True if a backticked token looks like a local file/directory path."""
    return extract_candidate_paths(token) is not None


def parse_rules_and_blocks(
    file_path: pathlib.Path,
    skills_dir: pathlib.Path,
) -> Tuple[List[RuleItem], List[Tuple[str, str]], List[Tuple[int, str]]]:
    """Parse rules, fenced code blocks, and backticked path candidates from a file."""
    rel_name = _display_path(file_path, skills_dir)
    raw_text = read_text_utf8(file_path)
    skill_name = _extract_frontmatter_name(raw_text) or file_path.parent.name or rel_name
    body, line_offset = strip_frontmatter(raw_text)
    lines = body.splitlines()

    rules: List[RuleItem] = []
    code_blocks: List[Tuple[str, str]] = []
    path_candidates: List[Tuple[int, str]] = []

    in_fence = False
    fence_marker = ""
    fence_lang = ""
    fence_lines: List[str] = []

    for idx, line in enumerate(lines, start=1 + line_offset):
        stripped = line.strip()

        if not in_fence:
            fence_match = re.match(r"^(`{3,}|~{3,})(.*)$", stripped)
            if fence_match:
                in_fence = True
                fence_marker = fence_match.group(1)[0]
                fence_lang = fence_match.group(2).strip()
                fence_lines = []
                continue
        else:
            if stripped.startswith(fence_marker * 3) and stripped.strip(fence_marker) == "":
                block_content = "\n".join(fence_lines)
                code_blocks.append((fence_lang, block_content))
                in_fence = False
                fence_marker = ""
                fence_lang = ""
                fence_lines = []
            else:
                fence_lines.append(line)
            continue

        # Collect backticked path candidates outside fenced code blocks
        for span in _BACKTICK_SPAN_RE.findall(line):
            cleaned_path = extract_candidate_paths(span)
            if cleaned_path is not None:
                path_candidates.append((idx, cleaned_path))

        if not stripped or stripped.startswith(("#", ">", "<!--", "---", "***")):
            continue

        # Bullet points or numbered list items
        bullet_match = re.match(r"^(?:[-*+]|\d+\.)\s+(.+)$", stripped)
        if bullet_match:
            rule_text = bullet_match.group(1).strip()
        elif _IMPERATIVE_START_RE.match(stripped):
            rule_text = stripped
        else:
            continue

        if len(rule_text) < 4:
            continue

        polarity = classify_polarity(rule_text)
        keywords = extract_keywords(rule_text)
        identifiers = _BACKTICK_SPAN_RE.findall(rule_text)
        rules.append(RuleItem(
            file=rel_name,
            line=idx,
            text=rule_text,
            polarity=polarity,
            keywords=keywords,
            identifiers=identifiers,
            skill_name=skill_name,
        ))

    return rules, code_blocks, path_candidates


def _extract_numeric_values(text: str) -> Set[str]:
    """Extract numeric values and numeric+unit tokens (e.g. 2-space, 4px)."""
    return {m.lower() for m in _NUMERIC_UNIT_RE.findall(text)}


def _has_value_conflict(ra: RuleItem, rb: RuleItem) -> bool:
    """Return True if two similar rules specify conflicting values or exclusive tools."""
    nums_a = _extract_numeric_values(ra.text)
    nums_b = _extract_numeric_values(rb.text)
    if nums_a and nums_b and nums_a != nums_b:
        return True

    # Flag differing single backticked library/framework choices when both state an exclusive preference
    if (
        len(ra.identifiers) == 1
        and len(rb.identifiers) == 1
        and ra.identifiers[0].lower() != rb.identifiers[0].lower()
        and _EXCLUSIVE_CHOICE_RE.search(ra.text)
        and _EXCLUSIVE_CHOICE_RE.search(rb.text)
    ):
        id_a, id_b = ra.identifiers[0], rb.identifiers[0]
        if "/" not in id_a and "/" not in id_b and "\\" not in id_a and "\\" not in id_b:
            return True

    return False


def detect_rule_conflicts(rules: Sequence[RuleItem]) -> List[RuleConflict]:
    """Detect opposing polarity conflicts and same-polarity value conflicts."""
    conflicts: List[RuleConflict] = []
    n = len(rules)
    for i in range(n):
        ra = rules[i]
        for j in range(i + 1, n):
            rb = rules[j]
            shared = sorted(ra.keywords & rb.keywords)
            if len(shared) < 2:
                continue
            jaccard = jaccard_similarity(ra.keywords, rb.keywords)

            opposing = (
                ra.polarity in ("POS", "NEG")
                and rb.polarity in ("POS", "NEG")
                and ra.polarity != rb.polarity
                and jaccard >= 0.35
            )
            value_conflict = jaccard >= 0.50 and _has_value_conflict(ra, rb)

            if opposing or value_conflict:
                conflicts.append(RuleConflict(
                    rule_a=ra,
                    rule_b=rb,
                    shared_keywords=shared,
                    jaccard=jaccard,
                ))
    return conflicts


def run_lint(
    skills_dir: pathlib.Path,
    root_dir: pathlib.Path,
    budget: int = 4000,
    out_dir: Optional[pathlib.Path] = None,
) -> Dict[str, object]:
    """Run token budget check, dead path detection, and rule conflict detection."""
    files = discover_skill_files(skills_dir, exclude_dir=out_dir)
    total_tokens = 0
    dead_paths: List[Dict[str, object]] = []
    all_rules: List[RuleItem] = []

    for file_path in files:
        rel_name = _display_path(file_path, skills_dir)
        text = read_text_utf8(file_path)
        total_tokens += estimate_tokens(text)

        rules, _, path_candidates = parse_rules_and_blocks(file_path, skills_dir)
        all_rules.extend(rules)

        for line_no, candidate in path_candidates:
            target = (root_dir / candidate).resolve()
            if not target.exists():
                dead_paths.append({
                    "file": rel_name,
                    "line": line_no,
                    "path": candidate,
                })

    conflicts = detect_rule_conflicts(all_rules)
    budget_exceeded = total_tokens > budget

    return {
        "stage": "lint",
        "files_scanned": len(files),
        "total_tokens": total_tokens,
        "budget": budget,
        "budget_exceeded": budget_exceeded,
        "dead_paths": dead_paths,
        "rule_count": len(all_rules),
        "conflicts": [c.to_dict() for c in conflicts],
    }


# ---------------------------------------------------------------------------
# Stage 3: distill
# ---------------------------------------------------------------------------

def _synthesize_cluster(cluster_rules: Sequence[RuleItem]) -> str:
    """Keep the richest rule and append unique backticked identifiers from variants."""
    ranked = sorted(
        cluster_rules,
        key=lambda r: (len(r.identifiers), len(r.keywords), len(r.text)),
        reverse=True,
    )
    primary = ranked[0]
    seen_ids = set(primary.identifiers)
    extra_ids: List[str] = []
    for variant in ranked[1:]:
        for ident in variant.identifiers:
            if ident not in seen_ids:
                seen_ids.add(ident)
                extra_ids.append(ident)

    if extra_ids:
        suffix = ", ".join(f"`{ident}`" for ident in extra_ids)
        return f"{primary.text} (also applies to: {suffix})"
    return primary.text


def run_distill(
    skills_dir: pathlib.Path,
    out_dir: pathlib.Path,
    name: str = "distilled-skill",
    threshold: float = 0.55,
    dry_run: bool = False,
    budget: int = 4000,
    split_budget: bool = False,
) -> Dict[str, object]:
    """Deduplicate overlapping rules, preserve code blocks and flag conflicts."""
    files = discover_skill_files(skills_dir, exclude_dir=out_dir)
    all_rules: List[RuleItem] = []
    unique_blocks: List[Tuple[str, str, str]] = []  # (hash, lang, content)
    seen_block_hashes: Set[str] = set()
    raw_tokens = 0

    for file_path in files:
        raw_tokens += estimate_tokens(read_text_utf8(file_path))
        rules, blocks, _ = parse_rules_and_blocks(file_path, skills_dir)
        all_rules.extend(rules)
        for lang, content in blocks:
            normalized = content.strip()
            if not normalized:
                continue
            digest = hashlib.sha256(normalized.encode("utf-8")).hexdigest()
            if digest not in seen_block_hashes:
                seen_block_hashes.add(digest)
                unique_blocks.append((digest, lang, content))

    conflicts = detect_rule_conflicts(all_rules)
    conflicting_keys: Set[Tuple[str, int, str]] = set()
    for c in conflicts:
        conflicting_keys.add((c.rule_a.file, c.rule_a.line, c.rule_a.text))
        conflicting_keys.add((c.rule_b.file, c.rule_b.line, c.rule_b.text))

    non_conflicting = [
        r for r in all_rules
        if (r.file, r.line, r.text) not in conflicting_keys
    ]

    clusters: List[List[RuleItem]] = []
    for rule in non_conflicting:
        placed = False
        for cluster in clusters:
            rep = cluster[0]
            # Never merge opposing polarities
            if {rep.polarity, rule.polarity} == {"POS", "NEG"}:
                continue
            sim = jaccard_similarity(rep.keywords, rule.keywords)
            if sim >= threshold:
                cluster.append(rule)
                placed = True
                break
        if not placed:
            clusters.append([rule])

    distilled_clusters: List[DistillCluster] = []
    for cluster in clusters:
        synthesized = _synthesize_cluster(cluster)
        sources = [(r.file, r.line, r.text) for r in cluster]
        cluster_skill_names = sorted({r.skill_name for r in cluster if r.skill_name})
        distilled_clusters.append(DistillCluster(
            synthesized=synthesized,
            sources=sources,
            polarity=cluster[0].polarity,
            skill_names=cluster_skill_names,
        ))

    distinct_skill_names = {r.skill_name for r in all_rules if r.skill_name}
    multi_skill = len(distinct_skill_names) > 1

    # Build distilled rule section lines
    rule_section_lines: List[str] = []
    if multi_skill:
        shared_clusters = [dc for dc in distilled_clusters if len(dc.skill_names) > 1]
        specific_clusters = [dc for dc in distilled_clusters if len(dc.skill_names) <= 1]
        if shared_clusters:
            rule_section_lines.extend(["## Shared Rules", ""])
            for dc in shared_clusters:
                rule_section_lines.append(f"- {dc.synthesized}")
            rule_section_lines.append("")
        if specific_clusters:
            grouped: Dict[str, List[DistillCluster]] = {}
            for dc in specific_clusters:
                sname = dc.skill_names[0] if dc.skill_names else "general"
                grouped.setdefault(sname, []).append(dc)
            rule_section_lines.extend(["## Skill-Specific Rules", ""])
            for sname in sorted(grouped):
                rule_section_lines.extend([f"### {sname}", ""])
                for dc in grouped[sname]:
                    rule_section_lines.append(f"- {dc.synthesized}")
                rule_section_lines.append("")
    else:
        rule_section_lines.extend(["## Distilled Rules", ""])
        for dc in distilled_clusters:
            rule_section_lines.append(f"- {dc.synthesized}")

    # Build distilled SKILL.md
    skill_lines: List[str] = [
        "---",
        f"name: {name}",
        f"description: Distilled skill ruleset generated by skill-pipeline from {len(files)} file(s).",
        "---",
        "",
        f"# {name}",
        "",
    ] + rule_section_lines

    if unique_blocks:
        skill_lines.extend(["", "## Reference Code Blocks", ""])
        for _, lang, content in unique_blocks:
            fence = f"```{lang}" if lang else "```"
            skill_lines.extend([fence, content, "```", ""])

    if conflicts:
        skill_lines.extend([
            "",
            "## Unresolved Rule Conflicts (Manual Review Required)",
            "",
        ])
        for idx, c in enumerate(conflicts, start=1):
            skill_lines.append(
                f"- **Conflict {idx}** (shared: {', '.join(c.shared_keywords)}):"
            )
            skill_lines.append(
                f"  - [{c.rule_a.polarity}] `{c.rule_a.file}:{c.rule_a.line}`: {c.rule_a.text}"
            )
            skill_lines.append(
                f"  - [{c.rule_b.polarity}] `{c.rule_b.file}:{c.rule_b.line}`: {c.rule_b.text}"
            )

    skill_content = "\n".join(skill_lines).rstrip() + "\n"
    distilled_tokens = estimate_tokens(skill_content)
    split_applied = False
    examples_out = out_dir / "references" / "examples.md"
    examples_content: Optional[str] = None

    if split_budget and distilled_tokens > budget:
        split_applied = True
        example_lines: List[str] = [
            f"# {name} — Reference Examples",
            "",
        ]
        # Offload fenced code blocks first
        if unique_blocks:
            example_lines.extend(["## Reference Code Blocks", ""])
            for _, lang, content in unique_blocks:
                fence = f"```{lang}" if lang else "```"
                example_lines.extend([fence, content, "```", ""])

        # Rebuild SKILL.md without inline code blocks
        compact_header: List[str] = [
            "---",
            f"name: {name}",
            f"description: Distilled skill ruleset generated by skill-pipeline from {len(files)} file(s).",
            "---",
            "",
            f"# {name}",
            "",
            "## Distilled Rules",
            "",
        ]
        conflict_lines: List[str] = []
        if conflicts:
            conflict_lines.extend([
                "",
                "## Unresolved Rule Conflicts (Manual Review Required)",
                "",
            ])
            for idx, c in enumerate(conflicts, start=1):
                conflict_lines.append(
                    f"- **Conflict {idx}** (shared: {', '.join(c.shared_keywords)}):"
                )
                conflict_lines.append(
                    f"  - [{c.rule_a.polarity}] `{c.rule_a.file}:{c.rule_a.line}`: {c.rule_a.text}"
                )
                conflict_lines.append(
                    f"  - [{c.rule_b.polarity}] `{c.rule_b.file}:{c.rule_b.line}`: {c.rule_b.text}"
                )

        pointer_lines = [
            "",
            "## References",
            "",
            "See references/examples.md for code snippets and extended examples.",
        ]

        kept_rules: List[str] = []
        overflow_rules: List[str] = []
        for dc in distilled_clusters:
            candidate_line = f"- {dc.synthesized}"
            candidate_doc = "\n".join(
                compact_header + kept_rules + [candidate_line] + conflict_lines + pointer_lines
            ).rstrip() + "\n"
            if estimate_tokens(candidate_doc) <= budget or not kept_rules:
                kept_rules.append(candidate_line)
            else:
                overflow_rules.append(candidate_line)

        if overflow_rules:
            example_lines.extend(["## Extended Rules", ""])
            example_lines.extend(overflow_rules)
            example_lines.append("")

        skill_content = "\n".join(
            compact_header + kept_rules + conflict_lines + pointer_lines
        ).rstrip() + "\n"
        examples_content = "\n".join(example_lines).rstrip() + "\n"
        distilled_tokens = estimate_tokens(skill_content)

    reduction_pct = (
        round(((raw_tokens - distilled_tokens) / raw_tokens) * 100, 1)
        if raw_tokens > 0
        else 0.0
    )

    # Build DISTILL_REPORT.md
    merged_clusters = [dc for dc in distilled_clusters if len(dc.sources) > 1]
    report_lines: List[str] = [
        "# Distill Report",
        "",
        f"- **Files scanned:** {len(files)}",
        f"- **Raw rules:** {len(all_rules)}",
        f"- **Distilled rules:** {len(distilled_clusters)}",
        f"- **Unique code blocks preserved:** {len(unique_blocks)}",
        f"- **Raw estimated tokens:** {raw_tokens}",
        f"- **Distilled estimated tokens:** {distilled_tokens}",
        f"- **Token reduction:** {reduction_pct}%",
        f"- **Unresolved conflicts:** {len(conflicts)}",
        "",
        "## Merged Rule Clusters",
        "",
    ]
    if merged_clusters:
        for idx, mc in enumerate(merged_clusters, start=1):
            report_lines.append(f"### Cluster {idx}: {mc.synthesized}")
            for src_file, src_line, src_text in mc.sources:
                report_lines.append(f"- `{src_file}:{src_line}` — {src_text}")
            report_lines.append("")
    else:
        report_lines.append("No duplicate rule clusters merged.")
        report_lines.append("")

    report_lines.extend(["## Flagged Conflicts", ""])
    if conflicts:
        for idx, c in enumerate(conflicts, start=1):
            report_lines.append(
                f"- **Conflict {idx}** (Jaccard {c.jaccard:.2f}, shared: {', '.join(c.shared_keywords)})"
            )
            report_lines.append(
                f"  - `{c.rule_a.file}:{c.rule_a.line}` [{c.rule_a.polarity}]: {c.rule_a.text}"
            )
            report_lines.append(
                f"  - `{c.rule_b.file}:{c.rule_b.line}` [{c.rule_b.polarity}]: {c.rule_b.text}"
            )
    else:
        report_lines.append("No unresolved conflicts detected.")

    report_content = "\n".join(report_lines).rstrip() + "\n"

    skill_out = out_dir / "SKILL.md"
    report_out = out_dir / "DISTILL_REPORT.md"

    if not dry_run:
        write_text_utf8(skill_out, skill_content)
        write_text_utf8(report_out, report_content)
        if examples_content is not None:
            write_text_utf8(examples_out, examples_content)

    return {
        "stage": "distill",
        "dry_run": dry_run,
        "split_applied": split_applied,
        "files_scanned": len(files),
        "raw_rules": len(all_rules),
        "distilled_rules": len(distilled_clusters),
        "merged_clusters": len(merged_clusters),
        "unique_code_blocks": len(unique_blocks),
        "conflicts": len(conflicts),
        "raw_tokens": raw_tokens,
        "distilled_tokens": distilled_tokens,
        "token_reduction_pct": reduction_pct,
        "skill_path": skill_out.as_posix(),
        "report_path": report_out.as_posix(),
        "examples_path": examples_out.as_posix() if split_applied else None,
    }


# ---------------------------------------------------------------------------
# Stage 4: sync
# ---------------------------------------------------------------------------

def _inject_managed_block(existing: Optional[str], payload: str) -> str:
    """Insert or replace the managed block idempotently."""
    managed = f"{MANAGED_BEGIN}\n{payload.strip()}\n{MANAGED_END}"
    if existing is None or not existing.strip():
        return managed + "\n"

    pattern = re.compile(
        re.escape(MANAGED_BEGIN) + r".*?" + re.escape(MANAGED_END),
        re.DOTALL,
    )
    if pattern.search(existing):
        updated = pattern.sub(lambda _: managed, existing, count=1)
        return updated if updated.endswith("\n") else updated + "\n"

    sep = "\n\n" if not existing.endswith("\n") else "\n"
    return existing + sep + managed + "\n"


def run_sync(
    source_path: pathlib.Path,
    root_dir: pathlib.Path,
    targets: Sequence[str],
    dry_run: bool = False,
) -> Dict[str, object]:
    """Sync stripped skill rules idempotently across agent target files."""
    if not source_path.exists():
        raise FileNotFoundError(f"Sync source file not found: {source_path}")

    raw_source = read_text_utf8(source_path)
    body, _ = strip_frontmatter(raw_source)
    payload = body.strip()

    synced: List[Dict[str, object]] = []
    for target_rel in targets:
        target_path = (root_dir / target_rel).resolve()
        existing = read_text_utf8(target_path) if target_path.exists() else None
        if existing is None and target_path.suffix.lower() == ".mdc":
            new_content = _inject_managed_block(MDC_FRONTMATTER, payload)
        else:
            new_content = _inject_managed_block(existing, payload)
        changed = existing != new_content
        if changed and not dry_run:
            write_text_utf8(target_path, new_content)
        synced.append({
            "target": target_rel,
            "changed": changed,
            "existed": existing is not None,
        })

    return {
        "stage": "sync",
        "dry_run": dry_run,
        "source": source_path.as_posix(),
        "targets": synced,
    }


# ---------------------------------------------------------------------------
# CLI formatting & entrypoint
# ---------------------------------------------------------------------------

def _print_human_guard(res: Dict[str, object]) -> None:
    suppressed = int(res.get("suppressed_count", 0))  # type: ignore[arg-type]
    supp_note = f", {suppressed} suppressed" if suppressed else ""
    print(f"[guard] Scanned {res['files_scanned']} file(s): "
          f"{res['high_count']} HIGH, {res['warn_count']} WARN{supp_note} | "
          f"Risk: {res['risk_score']}/100 ({res['verdict']})")
    if res.get("skillspector_status") == "not_installed":
        print("  - [info] skillspector not found on PATH; continuing with built-in zero-dependency scan.")
    if res.get("total_chars_removed", 0):
        print(f"  - [fix] Stripped {res['total_chars_removed']} hidden Unicode character(s) "
              f"across {len(res.get('fixed_files', []))} file(s)")  # type: ignore[arg-type]
        for fx in res.get("fixed_files", []):  # type: ignore[union-attr]
            print(f"    * {fx['file']}: {fx['removed_chars']} char(s) removed")
    for f in res["findings"]:  # type: ignore[index]
        print(f"  - [{f['severity']}] {f['file']}:{f['line']} ({f['rule']}): {f['message']}")


def _print_human_lint(res: Dict[str, object]) -> None:
    budget_flag = " [EXCEEDED]" if res["budget_exceeded"] else ""
    print(f"[lint] Scanned {res['files_scanned']} file(s), "
          f"{res['total_tokens']}/{res['budget']} tokens{budget_flag}, "
          f"{len(res['dead_paths'])} dead path(s), "  # type: ignore[arg-type]
          f"{len(res['conflicts'])} conflict(s)")  # type: ignore[arg-type]
    for dp in res["dead_paths"]:  # type: ignore[index]
        print(f"  - [DEAD PATH] {dp['file']}:{dp['line']} -> `{dp['path']}`")
    for c in res["conflicts"]:  # type: ignore[index]
        print(f"  - [CONFLICT] {c['file_a']}:{c['line_a']} ({c['polarity_a']}) vs "
              f"{c['file_b']}:{c['line_b']} ({c['polarity_b']}) "
              f"[shared: {', '.join(c['shared_keywords'])}]")


def _print_human_distill(res: Dict[str, object]) -> None:
    prefix = "[distill --dry-run]" if res["dry_run"] else "[distill]"
    print(f"{prefix} {res['raw_rules']} raw -> {res['distilled_rules']} distilled rule(s), "
          f"{res['token_reduction_pct']}% token reduction, "
          f"{res['conflicts']} conflict(s)")
    print(f"  - Skill:  {res['skill_path']}")
    print(f"  - Report: {res['report_path']}")
    if res.get("examples_path"):
        print(f"  - Examples: {res['examples_path']}")


def _print_human_sync(res: Dict[str, object]) -> None:
    prefix = "[sync --dry-run]" if res["dry_run"] else "[sync]"
    print(f"{prefix} Source: {res['source']}")
    for t in res["targets"]:  # type: ignore[index]
        status = "updated" if t["changed"] else "unchanged"
        print(f"  - {t['target']}: {status}")


def build_parser() -> argparse.ArgumentParser:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--skills-dir", default=".", help="Directory containing skill .md files")
    common.add_argument("--root", default=".", help="Project root for path checks and sync targets")
    common.add_argument("--out-dir", default="distilled", help="Output directory for distilled files")
    common.add_argument("--name", default="distilled-skill", help="Name for distilled SKILL.md")
    common.add_argument("--budget", type=int, default=4000, help="Token budget threshold for lint")
    common.add_argument("--threshold", type=float, default=0.55, help="Jaccard threshold for distill")
    common.add_argument("--source", default=None, help="Source markdown file for sync")
    common.add_argument("--targets", nargs="+", default=list(DEFAULT_TARGETS), help="Sync target files")
    common.add_argument("--force", action="store_true", help="Continue run even if guard finds HIGH issues")
    common.add_argument("--fix", action="store_true", help="Strip hidden Unicode characters in-place during guard")
    common.add_argument("--baseline", default=None, help="Path to baseline JSON to suppress known guard findings")
    common.add_argument("--save-baseline", default=None, help="Write current guard finding fingerprints to baseline JSON")
    common.add_argument("--with-skillspector", action="store_true", help="Optionally merge findings from skillspector CLI if installed")
    common.add_argument("--split-budget", action="store_true", help="Split overflow blocks into references/examples.md when over --budget")
    common.add_argument("--dry-run", action="store_true", help="Preview actions without writing files")
    common.add_argument("--format", choices=["text", "json", "sarif"], default="text", dest="output_format", help="Output format")
    common.add_argument("--json", action="store_true", dest="json_output", help="Emit JSON output (alias for --format json)")

    parser = argparse.ArgumentParser(
        prog="skill_pipeline.py",
        description="Zero-dependency 4-stage AI skill & rule pipeline (Guard -> Lint -> Distill -> Sync).",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("guard", parents=[common], help="Scan skills for hidden Unicode and injection patterns")
    sub.add_parser("lint", parents=[common], help="Check token budget, dead paths, and rule conflicts")
    sub.add_parser("distill", parents=[common], help="Deduplicate rules and preserve conflicts")
    sub.add_parser("sync", parents=[common], help="Sync rules idempotently to agent config files")
    sub.add_parser("run", parents=[common], help="Run all 4 stages sequentially")
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    root_dir = pathlib.Path(args.root).resolve()
    skills_dir = pathlib.Path(args.skills_dir).resolve()
    out_dir = pathlib.Path(args.out_dir)
    if not out_dir.is_absolute():
        out_dir = (root_dir / out_dir).resolve()

    source_path = (
        pathlib.Path(args.source)
        if args.source
        else out_dir / "SKILL.md"
    )
    if not source_path.is_absolute():
        source_path = (root_dir / source_path).resolve()

    output_format = "json" if args.json_output else args.output_format
    baseline_path = pathlib.Path(args.baseline).resolve() if args.baseline else None
    save_baseline_path = pathlib.Path(args.save_baseline).resolve() if args.save_baseline else None

    if args.command == "guard":
        res = run_guard(
            skills_dir,
            out_dir=out_dir,
            fix=args.fix,
            baseline_path=baseline_path,
            save_baseline_path=save_baseline_path,
            with_skillspector=args.with_skillspector,
        )
        if output_format == "sarif":
            print(json.dumps(build_sarif(res), indent=2))
        elif output_format == "json":
            print(json.dumps(res, indent=2))
        else:
            _print_human_guard(res)
        return 0 if res["passed"] else 1

    if args.command == "lint":
        res = run_lint(skills_dir, root_dir=root_dir, budget=args.budget, out_dir=out_dir)
        if output_format == "json":
            print(json.dumps(res, indent=2))
        else:
            _print_human_lint(res)
        return 0

    if args.command == "distill":
        res = run_distill(
            skills_dir,
            out_dir=out_dir,
            name=args.name,
            threshold=args.threshold,
            dry_run=args.dry_run,
            budget=args.budget,
            split_budget=args.split_budget,
        )
        if output_format == "json":
            print(json.dumps(res, indent=2))
        else:
            _print_human_distill(res)
        return 0

    if args.command == "sync":
        try:
            res = run_sync(
                source_path=source_path,
                root_dir=root_dir,
                targets=args.targets,
                dry_run=args.dry_run,
            )
        except FileNotFoundError as exc:
            if output_format == "json":
                print(json.dumps({"stage": "sync", "error": str(exc)}, indent=2))
            else:
                print(f"[sync] Error: {exc}", file=sys.stderr)
            return 1
        if output_format == "json":
            print(json.dumps(res, indent=2))
        else:
            _print_human_sync(res)
        return 0

    if args.command == "run":
        guard_res = run_guard(
            skills_dir,
            out_dir=out_dir,
            fix=args.fix,
            baseline_path=baseline_path,
            save_baseline_path=save_baseline_path,
            with_skillspector=args.with_skillspector,
        )
        if not guard_res["passed"] and not args.force:
            if output_format == "sarif":
                print(json.dumps(build_sarif(guard_res), indent=2))
            elif output_format == "json":
                print(json.dumps({"stages": [guard_res], "aborted": True}, indent=2))
            else:
                _print_human_guard(guard_res)
                print("[run] Aborted due to HIGH guard findings (use --force to override).", file=sys.stderr)
            return 1

        lint_res = run_lint(skills_dir, root_dir=root_dir, budget=args.budget, out_dir=out_dir)
        distill_res = run_distill(
            skills_dir,
            out_dir=out_dir,
            name=args.name,
            threshold=args.threshold,
            dry_run=args.dry_run,
            budget=args.budget,
            split_budget=args.split_budget,
        )

        # In dry-run mode, if source_path doesn't exist yet, sync would fail unless skipped or previewed
        if args.dry_run and not source_path.exists():
            sync_res: Dict[str, object] = {
                "stage": "sync",
                "dry_run": True,
                "source": source_path.as_posix(),
                "targets": [
                    {"target": t, "changed": True, "existed": (root_dir / t).exists()}
                    for t in args.targets
                ],
            }
        else:
            sync_res = run_sync(
                source_path=source_path,
                root_dir=root_dir,
                targets=args.targets,
                dry_run=args.dry_run,
            )

        if output_format == "json":
            print(json.dumps({
                "stages": [guard_res, lint_res, distill_res, sync_res],
                "aborted": False,
            }, indent=2))
        else:
            _print_human_guard(guard_res)
            _print_human_lint(lint_res)
            _print_human_distill(distill_res)
            _print_human_sync(sync_res)
        return 0

    return 1


if __name__ == "__main__":
    sys.exit(main())

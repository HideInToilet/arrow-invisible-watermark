"""Executable lint rules enforcing ARROW v5 code/doc contract sync, data hygiene, and links."""

from __future__ import annotations

import ast
import hashlib
import json
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

from .policy import POLICY, ArrowRepoPolicy

MD_LINK_RE = re.compile(r"!?\[[^\]]*\]\(([^)]+)\)")
CODE_FENCE_RE = re.compile(r"```.*?```", re.DOTALL)
INLINE_CODE_RE = re.compile(r"`[^`]*`")
SECRET_PATTERNS = (
    ("private-key", re.compile(r"-----BEGIN (?:RSA |OPENSSH |EC |DSA )?PRIVATE KEY-----")),
    ("github-pat", re.compile(r"\b(?:ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{20,})\b")),
    ("aws-key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
)


@dataclass(frozen=True)
class Violation:
    rule: str
    path: str
    message: str

    def format(self) -> str:
        return f"[{self.rule}] {self.path}: {self.message}"


def _git_tracked_files(repo_root: Path) -> list[str]:
    proc = subprocess.run(
        ["git", "ls-files"],
        cwd=str(repo_root),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    if proc.returncode == 0 and proc.stdout.strip():
        return [line.strip().replace("\\", "/") for line in proc.stdout.splitlines() if line.strip()]
    results: list[str] = []
    for item in repo_root.rglob("*"):
        if item.is_file() and ".git" not in item.parts:
            results.append(item.relative_to(repo_root).as_posix())
    return sorted(results)


def _extract_python_constants(path: Path) -> dict[str, object]:
    tree = ast.parse(path.read_text(encoding="utf-8-sig"), filename=str(path))
    constants: dict[str, object] = {}
    for node in tree.body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            try:
                constants[node.targets[0].id] = ast.literal_eval(node.value)
            except Exception:
                pass
    return constants


def check_v5_contract_sync(repo_root: Path, policy: ArrowRepoPolicy = POLICY) -> list[Violation]:
    """LINT-01: Keep ARROW v5 format, master SHA-256, release tag, and upload limits synchronized."""
    violations: list[Violation] = []
    service_path = repo_root / "arrow_service.py"
    api_path = repo_root / "services/decode_api/v5.py"
    svg_path = repo_root / policy.master_svg_relpath
    sample_json_path = repo_root / policy.sample_json_relpath

    for p in (service_path, api_path, svg_path, sample_json_path):
        if not p.is_file():
            violations.append(Violation("LINT-01", p.relative_to(repo_root).as_posix(), "missing core file"))
    if violations:
        return violations

    service_consts = _extract_python_constants(service_path)
    if service_consts.get("FORMAT") != policy.expected_format:
        violations.append(
            Violation("LINT-01", "arrow_service.py", f"FORMAT={service_consts.get('FORMAT')!r} != {policy.expected_format!r}")
        )

    api_consts = _extract_python_constants(api_path)
    if api_consts.get("RELEASE") != policy.expected_release:
        violations.append(
            Violation("LINT-01", "services/decode_api/v5.py", f"RELEASE={api_consts.get('RELEASE')!r} != {policy.expected_release!r}")
        )
    if api_consts.get("MAX_PIXELS") != policy.expected_max_pixels:
        violations.append(
            Violation("LINT-01", "services/decode_api/v5.py", f"MAX_PIXELS != {policy.expected_max_pixels}")
        )

    # Normalize CRLF to LF before hashing SVG to match arrow_vector.svg_text() across Windows/Linux checkouts.
    svg_normalized = svg_path.read_text(encoding="utf-8").replace("\r\n", "\n")
    master_sha = hashlib.sha256(svg_normalized.encode("utf-8")).hexdigest()

    sample_meta = json.loads(sample_json_path.read_text(encoding="utf-8-sig"))
    if sample_meta.get("master_id") and sample_meta["master_id"] != master_sha:
        violations.append(
            Violation(
                "LINT-01",
                policy.sample_json_relpath,
                f"sample master_id {sample_meta['master_id']} != SVG SHA-256 {master_sha}",
            )
        )

    for doc_rel, required_tokens in (
        ("README.md", (policy.expected_format, master_sha, "20 MiB", "4000 万")),
        ("docs/DEPLOYMENT.md", (policy.expected_format, policy.expected_release, master_sha)),
        ("docs/DEPLOY.md", (policy.expected_format, "DECODE_TOKEN")),
    ):
        doc_path = repo_root / doc_rel
        if not doc_path.is_file():
            violations.append(Violation("LINT-01", doc_rel, "missing documentation file"))
            continue
        text = doc_path.read_text(encoding="utf-8-sig")
        for token in required_tokens:
            if token not in text:
                violations.append(Violation("LINT-01", doc_rel, f"missing contract token '{token}'"))
    return violations


def check_security_and_hygiene(
    repo_root: Path, tracked_files: Iterable[str], policy: ArrowRepoPolicy = POLICY
) -> list[Violation]:
    """LINT-02: Ban live SQLite DBs, credentials, secrets, and deprecated GitHub owners."""
    violations: list[Violation] = []
    banned_owner_re = re.compile(
        r"github\.com[:/](?:" + "|".join(re.escape(o) for o in policy.banned_owners) + r")/",
        re.IGNORECASE,
    )
    for rel in tracked_files:
        lower = rel.lower()
        if any(lower.endswith(sfx) for sfx in policy.forbidden_tracked_suffixes):
            violations.append(Violation("LINT-02", rel, "live database or secret file must not be tracked in Git"))
            continue
        full = repo_root / rel
        if not full.is_file():
            continue
        if full.suffix.lower() in {".md", ".py", ".json", ".yml", ".yaml", ".txt"}:
            text = full.read_text(encoding="utf-8-sig", errors="replace")
            if banned_owner_re.search(text):
                violations.append(Violation("LINT-02", rel, "contains deprecated GitHub owner URL (use HideInToilet)"))
            if not rel.startswith("tests/"):
                for label, pat in SECRET_PATTERNS:
                    if pat.search(text):
                        violations.append(Violation("LINT-02", rel, f"potential secret detected ({label})"))
    return violations


def check_python_syntax(repo_root: Path, tracked_files: Iterable[str]) -> list[Violation]:
    """LINT-03: Ensure every tracked Python file parses cleanly."""
    violations: list[Violation] = []
    for rel in tracked_files:
        if not rel.endswith(".py"):
            continue
        full = repo_root / rel
        if not full.is_file():
            continue
        try:
            ast.parse(full.read_text(encoding="utf-8-sig"), filename=rel)
        except SyntaxError as exc:
            violations.append(Violation("LINT-03", rel, f"Python syntax error at line {exc.lineno}: {exc.msg}"))
    return violations


def check_markdown_links(repo_root: Path, tracked_files: Iterable[str]) -> list[Violation]:
    """LINT-04: Verify relative markdown links resolve."""
    violations: list[Violation] = []
    for rel in tracked_files:
        if not rel.lower().endswith(".md"):
            continue
        full = repo_root / rel
        if not full.is_file():
            continue
        text = full.read_text(encoding="utf-8-sig", errors="replace")
        cleaned = CODE_FENCE_RE.sub("", text)
        cleaned = INLINE_CODE_RE.sub("", cleaned)
        for match in MD_LINK_RE.finditer(cleaned):
            raw_target = match.group(1).strip().strip("<>")
            if not raw_target or raw_target.startswith(("#", "http://", "https://", "mailto:", "file://")):
                continue
            target_no_anchor = raw_target.split("#", 1)[0].split("?", 1)[0]
            if not target_no_anchor:
                continue
            resolved = (full.parent / target_no_anchor).resolve()
            if not resolved.exists():
                violations.append(Violation("LINT-04", rel, f"broken relative link '{raw_target}'"))
    return violations


def check_agents_md(repo_root: Path, strict_docs: bool, policy: ArrowRepoPolicy = POLICY) -> list[Violation]:
    """LINT-05: Keep root AGENTS.md present and concise."""
    agents_path = repo_root / "AGENTS.md"
    if not agents_path.is_file():
        return [Violation("LINT-05", "AGENTS.md", "missing minimal root AGENTS.md")]
    size = agents_path.stat().st_size
    if strict_docs and size > policy.max_agents_md_bytes:
        return [
            Violation(
                "LINT-05",
                "AGENTS.md",
                f"AGENTS.md is {size} bytes (cap {policy.max_agents_md_bytes} bytes); move rules into lints/tests",
            )
        ]
    return []


def run_all_checks(
    repo_root: Path,
    *,
    strict_docs: bool = False,
    policy: ArrowRepoPolicy = POLICY,
) -> list[Violation]:
    tracked = _git_tracked_files(repo_root)
    violations: list[Violation] = []
    violations.extend(check_v5_contract_sync(repo_root, policy))
    violations.extend(check_security_and_hygiene(repo_root, tracked, policy))
    violations.extend(check_python_syntax(repo_root, tracked))
    violations.extend(check_markdown_links(repo_root, tracked))
    violations.extend(check_agents_md(repo_root, strict_docs, policy))
    return violations

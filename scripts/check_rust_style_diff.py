#!/usr/bin/env python3
"""Diff-scoped executable Rust style checker.

Enforces mechanically checkable conventions from Tempo's Rust style guide on
added lines in a git diff (or across explicit files) without requiring bulk
rewrites of untouched legacy code:

- no-allow-attr: use #[expect(lint, reason = "...")] instead of #[allow(...)]
- no-ok-or-else-eyre: use .ok_or_eyre(...) instead of .ok_or_else(|| eyre!(...))
- no-result-string: use typed thiserror errors instead of Result<_, String>
- no-fn-local-use: place use imports at module scope, never inside functions
- no-cfg-feature-use: do not gate use items with #[cfg(feature = ...)]
- no-use-as-alias: do not alias imports with use X as Y (except as _ and crate versions like rand_08)
- no-unwrap-in-prod: no .unwrap() outside tests/benches/examples/fuzz
- no-raw-request-json-value: prefer typed alloy Provider methods over raw_request with serde_json::Value
- test-mod-uses-super: #[cfg(test)] mod tests { blocks should start with use super::*;
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from dataclasses import asdict, dataclass
from pathlib import Path

TEST_PATH_MARKERS = ("/tests/", "/benches/", "/examples/", "/fuzz/", "_test.rs", "/tests.rs")

ALLOW_ATTR_RE = re.compile(r"#!?\s*\[\s*allow\s*\(")
OK_OR_ELSE_EYRE_RE = re.compile(r"\.ok_or_else\s*\(\s*\|\s*\|\s*(?:eyre::)?eyre!\s*\(")
RESULT_STRING_RE = re.compile(r"\bResult\s*<[^,>]+,\s*String\s*>")
UNWRAP_RE = re.compile(r"\.unwrap\s*\(\s*\)")
RAW_REQUEST_VALUE_RE = re.compile(r"\.raw_request\s*(?:::<[^>]*Value[^>]*>)?\s*\(")
USE_AS_RE = re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?use\s+.*\bas\s+([A-Za-z_][A-Za-z0-9_]*)\s*;")
CFG_FEATURE_RE = re.compile(r"^\s*#\[cfg\([^\]]*feature\s*=")
USE_STMT_RE = re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?use\s+")
MOD_TESTS_RE = re.compile(r"^\s*mod\s+tests\s*\{")
CFG_TEST_RE = re.compile(r"^\s*#\[cfg\([^\]]*\btest\b")


@dataclass(frozen=True)
class Violation:
    file: str
    line: int
    rule: str
    message: str
    snippet: str


def strip_line_comment_and_strings(line: str) -> str:
    """Remove string literals and trailing // comments for lightweight token matching."""
    out: list[str] = []
    i = 0
    n = len(line)
    in_str = False
    while i < n:
        ch = line[i]
        if in_str:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == '"':
                in_str = False
            i += 1
            continue
        if ch == "/" and i + 1 < n and line[i + 1] == "/":
            break
        if ch == '"':
            in_str = True
            out.append('""')
            i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def is_test_path(rel_path: str) -> bool:
    norm = "/" + rel_path.replace("\\", "/")
    return any(m in norm for m in TEST_PATH_MARKERS)


def compute_line_scopes(lines: list[str]) -> tuple[set[int], set[int]]:
    """Return (test_lines, fn_body_lines) using lightweight brace depth tracking."""
    test_lines: set[int] = set()
    fn_body_lines: set[int] = set()

    brace_depth = 0
    pending_test = False
    test_depths: list[int] = []
    pending_fn = False
    fn_depths: list[int] = []

    for lineno, raw in enumerate(lines, start=1):
        code = strip_line_comment_and_strings(raw)
        stripped = code.strip()

        if CFG_TEST_RE.match(stripped) or re.match(r"^\s*#\[(?:tokio::)?test\b", stripped):
            pending_test = True

        if re.match(
            r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:const\s+)?(?:async\s+)?(?:unsafe\s+)?fn\s+[A-Za-z_]",
            stripped,
        ):
            pending_fn = True

        if test_depths or pending_test:
            test_lines.add(lineno)
        if fn_depths:
            fn_body_lines.add(lineno)

        opens = code.count("{")
        closes = code.count("}")

        if opens > 0:
            if pending_test:
                test_depths.append(brace_depth)
                pending_test = False
            if pending_fn:
                fn_depths.append(brace_depth)
                pending_fn = False
        elif stripped.endswith(";"):
            pending_test = False
            pending_fn = False

        brace_depth = max(0, brace_depth + opens - closes)

        while test_depths and brace_depth <= test_depths[-1]:
            test_depths.pop()
        while fn_depths and brace_depth <= fn_depths[-1]:
            fn_depths.pop()

    return test_lines, fn_body_lines


def check_file(rel_path: str, text: str, target_lines: set[int] | None = None) -> list[Violation]:
    lines = text.splitlines()
    test_file = is_test_path(rel_path)
    test_lines, fn_body_lines = compute_line_scopes(lines)
    violations: list[Violation] = []

    def in_scope(lineno: int) -> bool:
        return target_lines is None or lineno in target_lines

    for idx, raw in enumerate(lines):
        lineno = idx + 1
        if not in_scope(lineno):
            continue

        code = strip_line_comment_and_strings(raw)
        stripped = code.strip()
        if not stripped:
            continue
        in_test = test_file or (lineno in test_lines)

        if ALLOW_ATTR_RE.search(code):
            violations.append(
                Violation(
                    file=rel_path,
                    line=lineno,
                    rule="no-allow-attr",
                    message='Use #[expect(lint, reason = "...")] instead of #[allow(...)] (or a type alias for type_complexity).',
                    snippet=raw.strip(),
                )
            )

        if OK_OR_ELSE_EYRE_RE.search(code):
            violations.append(
                Violation(
                    file=rel_path,
                    line=lineno,
                    rule="no-ok-or-else-eyre",
                    message="Use .ok_or_eyre(...) instead of .ok_or_else(|| eyre!(...)).",
                    snippet=raw.strip(),
                )
            )

        if RESULT_STRING_RE.search(code):
            violations.append(
                Violation(
                    file=rel_path,
                    line=lineno,
                    rule="no-result-string",
                    message="Use a typed thiserror error instead of Result<_, String>.",
                    snippet=raw.strip(),
                )
            )

        if not in_test and UNWRAP_RE.search(code):
            violations.append(
                Violation(
                    file=rel_path,
                    line=lineno,
                    rule="no-unwrap-in-prod",
                    message='Avoid .unwrap() outside tests; propagate with ? or use .expect("why") only for invariants.',
                    snippet=raw.strip(),
                )
            )

        if not in_test and lineno in fn_body_lines and USE_STMT_RE.match(code):
            violations.append(
                Violation(
                    file=rel_path,
                    line=lineno,
                    rule="no-fn-local-use",
                    message="Place use imports at module top, not inside function bodies.",
                    snippet=raw.strip(),
                )
            )

        if idx > 0 and USE_STMT_RE.match(code):
            prev_code = strip_line_comment_and_strings(lines[idx - 1]).strip()
            if CFG_FEATURE_RE.match(prev_code):
                violations.append(
                    Violation(
                        file=rel_path,
                        line=lineno,
                        rule="no-cfg-feature-use",
                        message="Do not gate use imports with #[cfg(feature = ...)]; qualify the path at the call site.",
                        snippet=raw.strip(),
                    )
                )

        m_alias = USE_AS_RE.match(code)
        if m_alias:
            alias = m_alias.group(1)
            if alias != "_" and not re.match(r"^[a-z][a-z0-9]*_\d+$", alias):
                violations.append(
                    Violation(
                        file=rel_path,
                        line=lineno,
                        rule="no-use-as-alias",
                        message=f"Do not alias imports (as {alias}); it breaks grep.",
                        snippet=raw.strip(),
                    )
                )

        if (
            not in_test
            and not rel_path.startswith("crates/alloy/")
            and RAW_REQUEST_VALUE_RE.search(code)
            and "Value" in code
        ):
            violations.append(
                Violation(
                    file=rel_path,
                    line=lineno,
                    rule="no-raw-request-json-value",
                    message="Use typed alloy Provider methods instead of raw_request with serde_json::Value.",
                    snippet=raw.strip(),
                )
            )

        if MOD_TESTS_RE.match(code):
            window = "\n".join(lines[idx + 1 : min(len(lines), idx + 8)])
            if "use super::*;" not in window:
                violations.append(
                    Violation(
                        file=rel_path,
                        line=lineno,
                        rule="test-mod-uses-super",
                        message="mod tests should start with use super::*;",
                        snippet=raw.strip(),
                    )
                )

    return violations


def added_lines_from_git_diff(root: Path, base: str) -> dict[str, set[int]]:
    cmd = ["git", "-C", str(root), "diff", "--unified=0", "--diff-filter=AM", base, "--", "*.rs"]
    proc = subprocess.run(cmd, capture_output=True, text=True, check=True)
    added: dict[str, set[int]] = {}
    current_file: str | None = None
    for line in proc.stdout.splitlines():
        if line.startswith("+++ b/"):
            current_file = line[6:]
            added.setdefault(current_file, set())
        elif line.startswith("@@ ") and current_file is not None:
            m = re.search(r"\+(\d+)(?:,(\d+))?", line)
            if not m:
                continue
            start = int(m.group(1))
            count = int(m.group(2)) if m.group(2) is not None else 1
            for ln in range(start, start + count):
                added[current_file].add(ln)
    untracked = subprocess.run(
        ["git", "-C", str(root), "ls-files", "--others", "--exclude-standard", "--", "*.rs"],
        capture_output=True,
        text=True,
        check=True,
    )
    for rel in untracked.stdout.splitlines():
        rel = rel.strip()
        if rel:
            p = root / rel
            if p.is_file():
                n_lines = len(p.read_text(encoding="utf-8", errors="replace").splitlines())
                added[rel] = set(range(1, n_lines + 1))
    return added


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parent.parent)
    parser.add_argument("--base", type=str, help="Git ref to diff against (checks added lines + untracked .rs files)")
    parser.add_argument("--files", nargs="*", help="Explicit repo-relative .rs files to check in full")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output")
    args = parser.parse_args()

    if not args.base and not args.files:
        parser.error("provide --base <git-ref> or --files <paths...>")

    violations: list[Violation] = []
    if args.files:
        for rel in args.files:
            p = args.root / rel
            if p.is_file():
                violations.extend(check_file(rel, p.read_text(encoding="utf-8", errors="replace")))
    else:
        added_map = added_lines_from_git_diff(args.root, args.base)
        for rel, line_nums in sorted(added_map.items()):
            if not line_nums:
                continue
            p = args.root / rel
            if p.is_file():
                violations.extend(
                    check_file(rel, p.read_text(encoding="utf-8", errors="replace"), line_nums)
                )

    if args.as_json:
        print(json.dumps([asdict(v) for v in violations], indent=2))
    else:
        for v in violations:
            print(f"{v.file}:{v.line}: [{v.rule}] {v.message}\n  > {v.snippet}", file=sys.stderr)
        if not violations:
            print("Rust style diff check passed (0 violations).")

    return 1 if violations else 0


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""
check-workflow-security.py – Scan GitHub Actions workflow YAML files for
common security misconfigurations.

Rules:
  [PERMISSIONS]     – Missing top-level permissions block or write-all usage.
  [PINNED-SHA]      – Remote actions not pinned to a full 40-char commit SHA.
  [PWN-REQUEST]     – pull_request_target combined with PR head ref checkout.
  [SCRIPT-INJECTION] – Dangerous expression interpolation inside run: blocks.

Exit 0 if clean, exit 1 if any violation is found.
"""

import argparse
import os
import re
import sys
from pathlib import Path

try:
    import yaml
except ImportError:
    yaml = None


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

SHA_PATTERN = re.compile(r"^[0-9a-f]{40}$")

DANGEROUS_EXPRS = [
    r"github\.event\.pull_request\.title",
    r"github\.event\.pull_request\.body",
    r"github\.event\.issue\.title",
    r"github\.event\.comment\.body",
    r"github\.head_ref",
]

DANGEROUS_RE = re.compile(
    r"\$\{\{.*?(" + "|".join(DANGEROUS_EXPRS) + r").*?\}\}",
    re.IGNORECASE,
)

USES_RE = re.compile(r"^uses:\s*(.+)$")
RUN_RE = re.compile(r"^run:\s*(.*)$")

# Patterns that indicate a remote action reference (owner/repo@ref)
REMOTE_ACTION_RE = re.compile(
    r"^(?!\./)(?!docker://)([^\s@/]+/[^\s@/]+)@(.+)$"
)


def find_yaml_files(directory: str) -> list:
    """Return sorted list of .yml/.yaml files in directory (recursive)."""
    results = []
    for root, _dirs, files in os.walk(directory):
        for fname in files:
            if fname.endswith(".yml") or fname.endswith(".yaml"):
                results.append(os.path.join(root, fname))
    return sorted(results)


def load_yaml(filepath: str):
    """Load YAML file, returning parsed content or None on error."""
    if yaml is not None:
        try:
            with open(filepath, "r", encoding="utf-8") as f:
                return yaml.safe_load(f)
        except Exception:
            return None
    return None


# ---------------------------------------------------------------------------
# Line-level scanning (works without PyYAML)
# ---------------------------------------------------------------------------

def scan_lines(filepath: str, strict: bool):
    """
    Scan a workflow file line-by-line for security issues.
    Returns list of (line_number, rule, message) tuples.
    """
    violations = []

    try:
        with open(filepath, "r", encoding="utf-8") as f:
            lines = f.readlines()
    except OSError as e:
        violations.append((0, "ERROR", f"Cannot read file: {e}"))
        return violations

    # --- Rule 1: PERMISSIONS ---
    has_permissions_block = False
    for i, line in enumerate(lines, 1):
        stripped = line.lstrip()
        # Top-level permissions: (no leading whitespace or exactly 0 indent)
        if re.match(r"^permissions\s*:", line):
            has_permissions_block = True
        # Check for write-all in any permissions key (ignore comments/shell strings)
        if re.match(r"^\s*permissions\s*:\s*['\"]?write-all['\"]?\b", line):
            violations.append((i, "PERMISSIONS",
                              "Workflow uses 'write-all' permission"))

    if not has_permissions_block:
        violations.append((1, "PERMISSIONS",
                          "Workflow lacks a top-level 'permissions:' block"))

    # --- Rule 2: PINNED-SHA ---
    for i, line in enumerate(lines, 1):
        m = USES_RE.match(line.strip())
        if not m:
            continue
        uses_value = m.group(1).strip()
        # Remove trailing comment
        uses_value = re.sub(r"\s+#.*$", "", uses_value)
        remote_match = REMOTE_ACTION_RE.match(uses_value)
        if remote_match:
            ref = remote_match.group(2).strip()
            if not SHA_PATTERN.match(ref):
                violations.append((i, "PINNED-SHA",
                                  f"Action '{uses_value}' is not pinned to a "
                                  f"40-character commit SHA"))

    # --- Rule 3: PWN-REQUEST ---
    has_pwn_request = False
    has_head_ref_checkout = False
    pwn_request_line = 0
    head_ref_line = 0

    for i, line in enumerate(lines, 1):
        if re.search(r"pull_request_target", line):
            has_pwn_request = True
            pwn_request_line = i
        if re.search(r"github\.event\.pull_request\.head", line) or \
           re.search(r"github\.head_ref", line):
            # Check if it's in a checkout/ref context
            if re.search(r"(ref|github\.event\.pull_request\.head|"
                         r"github\.head_ref)", line):
                has_head_ref_checkout = True
                head_ref_line = i

    if has_pwn_request and has_head_ref_checkout:
        violations.append((pwn_request_line, "PWN-REQUEST",
                          "Workflow uses 'pull_request_target' with PR head "
                          "ref checkout – potential pwn request"))

    # --- Rule 4: SCRIPT-INJECTION ---
    in_run_block = False
    run_indent = 0
    for i, line in enumerate(lines, 1):
        stripped = line.rstrip("\n")

        # Detect start of a run: block
        run_match = re.match(r"^(\s*)run:\s*(.*)", stripped)
        if run_match:
            indent = len(run_match.group(1))
            inline_content = run_match.group(2)
            # Check inline content
            if DANGEROUS_RE.search(inline_content):
                violations.append((i, "SCRIPT-INJECTION",
                                  f"Dangerous expression interpolated in "
                                  f"'run:' block"))
            # Check if it's a multiline block (| or |+)
            if re.search(r"run:\s*[|>]", inline_content):
                in_run_block = True
                run_indent = indent
            else:
                in_run_block = False
            continue

        if in_run_block:
            # Check if we've left the run block (line with less or equal indent
            # that isn't empty)
            if stripped.strip() and not stripped.strip().startswith("#"):
                current_indent = len(stripped) - len(stripped.lstrip())
                if current_indent <= run_indent:
                    in_run_block = False
                else:
                    # Still inside run block – check for dangerous expressions
                    if DANGEROUS_RE.search(stripped):
                        violations.append((i, "SCRIPT-INJECTION",
                                          f"Dangerous expression interpolated "
                                          f"in 'run:' block"))
        else:
            # Also check any line that contains a dangerous expression in a
            # run context (e.g., env vars used in run)
            pass

    # Deduplicate violations by (line, rule)
    seen = set()
    deduped = []
    for v in violations:
        key = (v[0], v[1])
        if key not in seen:
            seen.add(key)
            deduped.append(v)

    return deduped


# ---------------------------------------------------------------------------
# AST-based scanning (when PyYAML is available)
# ---------------------------------------------------------------------------

def scan_ast(filepath: str, strict: bool):
    """
    Scan using parsed YAML AST for more accurate detection.
    Falls back to line-based if parsing fails.
    Returns list of (line_number, rule, message) tuples.
    """
    if yaml is None:
        return scan_lines(filepath, strict)

    try:
        with open(filepath, "r", encoding="utf-8") as f:
            content = f.read()
        data = yaml.safe_load(content)
    except Exception:
        return scan_lines(filepath, strict)

    if not isinstance(data, dict):
        return []

    violations = []

    # --- Rule 1: PERMISSIONS ---
    if "permissions" not in data:
        violations.append((1, "PERMISSIONS",
                          "Workflow lacks a top-level 'permissions:' block"))
    else:
        perms = data["permissions"]
        if isinstance(perms, str) and perms == "write-all":
            violations.append((1, "PERMISSIONS",
                              "Top-level permissions set to 'write-all'"))
        elif isinstance(perms, dict):
            for key, val in perms.items():
                if val == "write":
                    violations.append((1, "PERMISSIONS",
                                      f"Permission '{key}' set to 'write' "
                                      f"(consider least-privilege)"))

    # --- Rule 2: PINNED-SHA ---
    def walk_steps(obj, path=""):
        """Recursively find 'uses' keys in workflow steps."""
        if isinstance(obj, dict):
            for k, v in obj.items():
                if k == "uses" and isinstance(v, str):
                    yield (path, v)
                yield from walk_steps(v, f"{path}/{k}")
        elif isinstance(obj, list):
            for idx, item in enumerate(obj):
                yield from walk_steps(item, f"{path}[{idx}]")

    for path, uses_val in walk_steps(data):
        uses_clean = re.sub(r"\s+#.*$", "", uses_val.strip())
        remote_match = REMOTE_ACTION_RE.match(uses_clean)
        if remote_match:
            ref = remote_match.group(2).strip()
            if not SHA_PATTERN.match(ref):
                # Find line number
                line_num = _find_line_for_uses(content, uses_val)
                violations.append((line_num, "PINNED-SHA",
                                  f"Action '{uses_val}' is not pinned to a "
                                  f"40-character commit SHA"))

    # --- Rule 3: PWN-REQUEST ---
    on_triggers = data.get("on", data.get(True, {}))
    # YAML parses 'on' as boolean True in some cases
    if isinstance(on_triggers, str):
        on_triggers = [on_triggers]
    elif isinstance(on_triggers, dict):
        on_triggers = list(on_triggers.keys())

    has_prt = "pull_request_target" in on_triggers

    if has_prt:
        # Check for head ref usage anywhere in the file
        dangerous_patterns = [
            r"github\.event\.pull_request\.head",
            r"github\.head_ref",
        ]
        for pattern in dangerous_patterns:
            if re.search(pattern, content):
                line_num = _find_line_for_pattern(content, pattern)
                violations.append((line_num, "PWN-REQUEST",
                                  "Workflow uses 'pull_request_target' with "
                                  "PR head ref checkout"))
                break

    # --- Rule 4: SCRIPT-INJECTION ---
    def walk_run_blocks(obj):
        """Recursively find 'run' keys with string values."""
        if isinstance(obj, dict):
            for k, v in obj.items():
                if k == "run" and isinstance(v, str):
                    yield v
                yield from walk_run_blocks(v)
        elif isinstance(obj, list):
            for item in obj:
                yield from walk_run_blocks(item)

    for run_content in walk_run_blocks(data):
        if DANGEROUS_RE.search(run_content):
            line_num = _find_line_for_pattern(content, r"\$\{\{")
            violations.append((line_num, "SCRIPT-INJECTION",
                              "Dangerous expression interpolated in "
                              "'run:' block"))

    # Deduplicate
    seen = set()
    deduped = []
    for v in violations:
        key = (v[0], v[1])
        if key not in seen:
            seen.add(key)
            deduped.append(v)

    return sorted(deduped, key=lambda x: x[0])


def _find_line_for_uses(content: str, uses_value: str) -> int:
    """Find line number containing a specific uses: value."""
    for i, line in enumerate(content.splitlines(), 1):
        if "uses:" in line and uses_value.split("@")[0] in line:
            return i
    return 0


def _find_line_for_pattern(content: str, pattern: str) -> int:
    """Find first line number matching a regex pattern."""
    try:
        regex = re.compile(pattern)
        for i, line in enumerate(content.splitlines(), 1):
            if regex.search(line):
                return i
    except re.error:
        pass
    return 0


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(
        description="Scan GitHub Actions workflows for security issues."
    )
    parser.add_argument(
        "path",
        nargs="?",
        default=".github/workflows",
        help="Directory containing workflow YAML files "
             "(default: .github/workflows)",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Treat warnings as errors (currently all findings are errors)",
    )
    args = parser.parse_args()

    target_dir = args.path
    if not os.path.isdir(target_dir):
        print(f"Error: '{target_dir}' is not a valid directory.",
              file=sys.stderr)
        sys.exit(2)

    yaml_files = find_yaml_files(target_dir)
    if not yaml_files:
        print(f"No .yml/.yaml files found in '{target_dir}'.")
        sys.exit(0)

    all_violations = []

    for filepath in yaml_files:
        violations = scan_lines(filepath, args.strict)
        for line_num, rule, message in violations:
            all_violations.append((filepath, line_num, rule, message))

    # Output
    if all_violations:
        print(f"Found {len(all_violations)} violation(s) "
              f"in {len(yaml_files)} file(s):\n")
        for filepath, line_num, rule, message in sorted(
            all_violations, key=lambda x: (x[0], x[1])
        ):
            print(f"{filepath}:{line_num} [{rule}] {message}")
        print(f"\n✗ Security check FAILED ({len(all_violations)} issue(s))")
        sys.exit(1)
    else:
        print(f"✓ All {len(yaml_files)} workflow file(s) passed security "
              f"checks.")
        sys.exit(0)


if __name__ == "__main__":
    main()

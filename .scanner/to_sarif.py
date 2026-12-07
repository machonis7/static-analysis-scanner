#!/usr/bin/env python3
"""Convert clang-tidy text output and ShellCheck JSON output to SARIF 2.1.0."""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from pathlib import Path
from typing import Any, Dict, List

SARIF_SCHEMA = (
    "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/"
    "Schemata/sarif-schema-2.1.0.json"
)

CLANG_TIDY_RE = re.compile(
    r"^(?P<file>.+?):(?P<line>\d+):(?P<col>\d+):\s+"
    r"(?P<severity>warning|error|note):\s+(?P<message>.+?)\s+"
    r"\[(?P<rule>[^\]]+)\]\s*$"
)


def normalize_uri(raw_path: str, workspace: Path) -> str:
    """Return a repository-relative POSIX path when possible."""
    cleaned = raw_path
    if cleaned.startswith("file://"):
        cleaned = cleaned[len("file://") :]
    path = Path(cleaned)
    try:
        resolved = path.resolve()
        ws_resolved = workspace.resolve()
        if resolved.is_relative_to(ws_resolved):
            return resolved.relative_to(ws_resolved).as_posix()
    except OSError:
        pass
    ws_prefix = str(workspace.resolve()).rstrip("/") + "/"
    if cleaned.startswith(ws_prefix):
        return cleaned[len(ws_prefix) :]
    return cleaned.lstrip("./")


def build_sarif(tool_name: str, info_uri: str, rules: Dict[str, Dict[str, Any]], results: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Assemble a valid SARIF 2.1.0 document."""
    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": tool_name,
                        "informationUri": info_uri,
                        "rules": list(rules.values()),
                    }
                },
                "results": results,
            }
        ],
    }


def convert_clang_tidy(raw_text: str, workspace: Path) -> Dict[str, Any]:
    """Parse clang-tidy diagnostic lines into SARIF 2.1.0."""
    rules: Dict[str, Dict[str, Any]] = {}
    results: List[Dict[str, Any]] = []
    seen = set()

    for line in raw_text.splitlines():
        match = CLANG_TIDY_RE.match(line.strip())
        if not match:
            continue

        severity = match.group("severity")
        if severity == "note":
            continue

        rule_id = match.group("rule")
        # Strip optional -warnings-as-errors suffix
        clean_rule = rule_id.split(",")[0].strip()
        if "-warnings-as-errors" in rule_id or severity == "error":
            level = "error"
        else:
            level = "warning"

        uri = normalize_uri(match.group("file"), workspace)
        start_line = max(1, int(match.group("line")))
        start_col = max(1, int(match.group("col")))
        message = match.group("message").strip()

        dedup_key = (clean_rule, uri, start_line, start_col, message)
        if dedup_key in seen:
            continue
        seen.add(dedup_key)

        if clean_rule not in rules:
            rules[clean_rule] = {
                "id": clean_rule,
                "shortDescription": {"text": clean_rule},
            }

        results.append(
            {
                "ruleId": clean_rule,
                "level": level,
                "message": {"text": message},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {
                                "uri": uri,
                                "uriBaseId": "%SRCROOT%",
                            },
                            "region": {
                                "startLine": start_line,
                                "startColumn": start_col,
                            },
                        }
                    }
                ],
            }
        )

    return build_sarif(
        tool_name="clang-tidy",
        info_uri="https://clang.llvm.org/extra/clang-tidy/",
        rules=rules,
        results=results,
    )


def convert_shellcheck(raw_text: str, workspace: Path) -> Dict[str, Any]:
    """Parse ShellCheck JSON output into SARIF 2.1.0."""
    rules: Dict[str, Dict[str, Any]] = {}
    results: List[Dict[str, Any]] = []

    raw_stripped = raw_text.strip()
    if not raw_stripped:
        return build_sarif(
            tool_name="ShellCheck",
            info_uri="https://www.shellcheck.net/",
            rules=rules,
            results=results,
        )

    items = json.loads(raw_stripped)
    level_map = {
        "error": "error",
        "warning": "warning",
        "info": "note",
        "style": "note",
    }

    for item in items:
        code = f"SC{item['code']}"
        level = level_map.get(item.get("level", "warning"), "warning")
        uri = normalize_uri(item["file"], workspace)
        start_line = max(1, int(item.get("line", 1)))
        start_col = max(1, int(item.get("column", 1)))
        end_line = max(start_line, int(item.get("endLine", start_line)))
        end_col = max(start_col, int(item.get("endColumn", start_col)))

        if code not in rules:
            rules[code] = {
                "id": code,
                "shortDescription": {"text": f"ShellCheck {code}"},
                "helpUri": f"https://www.shellcheck.net/wiki/{code}",
            }

        results.append(
            {
                "ruleId": code,
                "level": level,
                "message": {"text": item.get("message", code)},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {
                                "uri": uri,
                                "uriBaseId": "%SRCROOT%",
                            },
                            "region": {
                                "startLine": start_line,
                                "startColumn": start_col,
                                "endLine": end_line,
                                "endColumn": end_col,
                            },
                        }
                    }
                ],
            }
        )

    return build_sarif(
        tool_name="ShellCheck",
        info_uri="https://www.shellcheck.net/",
        rules=rules,
        results=results,
    )


def prune_empty_sarif(report_dir: Path, workspace: Path) -> None:
    """Normalize artifact URIs and remove 0-byte or invalid SARIF files."""
    if not report_dir.exists():
        return

    for sarif_file in sorted(report_dir.glob("*.sarif")):
        if sarif_file.stat().st_size == 0:
            sarif_file.unlink()
            continue
        try:
            data = json.loads(sarif_file.read_text(encoding="utf-8"))
            if not isinstance(data, dict) or not data.get("runs"):
                sarif_file.unlink()
                continue
            changed = False
            for run in data.get("runs", []):
                for result in run.get("results", []):
                    for loc in result.get("locations", []):
                        art = loc.get("physicalLocation", {}).get("artifactLocation", {})
                        uri = art.get("uri")
                        if isinstance(uri, str):
                            norm = normalize_uri(uri, workspace)
                            if norm != uri:
                                art["uri"] = norm
                                art["uriBaseId"] = "%SRCROOT%"
                                changed = True
            if changed:
                sarif_file.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
        except (OSError, json.JSONDecodeError):
            sarif_file.unlink()


def main() -> int:
    parser = argparse.ArgumentParser(description="SARIF 2.1.0 converter and sanitizer")
    parser.add_argument("--tool", choices=["clang-tidy", "shellcheck"], help="Input format")
    parser.add_argument("--input", help="Path to raw tool output")
    parser.add_argument("--output", help="Path to output SARIF file")
    parser.add_argument("--workspace", default=".", help="Repository root path")
    parser.add_argument("--prune-empty", help="Directory of SARIF files to sanitize")
    args = parser.parse_args()

    workspace = Path(args.workspace)

    if args.prune_empty:
        prune_empty_sarif(Path(args.prune_empty), workspace)
        return 0

    if not args.tool or not args.input or not args.output:
        parser.error("--tool, --input, and --output are required unless --prune-empty is used")

    raw_path = Path(args.input)
    raw_text = raw_path.read_text(encoding="utf-8", errors="replace") if raw_path.exists() else ""

    if args.tool == "clang-tidy":
        sarif = convert_clang_tidy(raw_text, workspace)
    else:
        sarif = convert_shellcheck(raw_text, workspace)

    out_path = Path(args.output)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(sarif, indent=2) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())

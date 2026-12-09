#!/usr/bin/env python3
"""SARIF 2.1.0 helper for the unified static scanner.

Subcommands:
  convert    Convert clang-tidy text, ShellCheck JSON or Vulture text output to SARIF.
  normalize  Make artifact URIs repository-relative, enrich jscpd reports, drop empty files.
  filter     Keep only results that touch lines/files changed in the pull request.
  gate       Summarize findings and decide whether the quality gate fails.
  compile-db Copy compile_commands.json with absolute source and include paths.
"""

from __future__ import annotations

import argparse
import json
import re
import shlex
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, Iterable, Iterator, List, Optional, Set, Tuple

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"

CLANG_TIDY_RE = re.compile(
    r"^(?P<file>.+?):(?P<line>\d+):(?P<col>\d+):\s+"
    r"(?P<severity>warning|error|note):\s+(?P<message>.+?)\s+"
    r"\[(?P<rule>[^\]]+)\]\s*$"
)
VULTURE_RE = re.compile(
    r"^(?P<file>.+?):(?P<line>\d+): (?P<message>.+?) "
    r"\((?P<confidence>\d+)% confidence(?:, (?P<size>\d+) lines?)?\)\s*$"
)
JSCPD_FRAGMENT_RE = re.compile(
    r"(?P<file>[^\s,\[\]]+)\[(?P<start>\d+):\d+ - (?P<end>\d+):\d+\]"
)
OPENGREP_RULE_PREFIX_RE = re.compile(r"^(?:[\w-]*\.)*?rules\.(?:(?:custom|registry)\.)?")
HUNK_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(?P<start>\d+)(?:,(?P<count>\d+))? @@")

LineMap = Dict[str, Set[int]]


# --------------------------------------------------------------------------- #
# Generic helpers
# --------------------------------------------------------------------------- #
def normalize_uri(raw_path: str, workspace: Path) -> str:
    """Return a repository-relative POSIX path when possible."""
    cleaned = raw_path
    if cleaned.startswith("file://"):
        cleaned = cleaned[len("file://") :]
    ws = workspace.resolve()
    path = Path(cleaned)
    if path.is_absolute():
        try:
            return path.resolve().relative_to(ws).as_posix()
        except (OSError, ValueError):
            return cleaned
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    return cleaned


def build_sarif(
    tool_name: str,
    info_uri: str,
    rules: Dict[str, Dict[str, Any]],
    results: List[Dict[str, Any]],
) -> Dict[str, Any]:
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


def make_location(
    uri: str,
    start_line: int,
    start_col: int = 1,
    end_line: Optional[int] = None,
    end_col: Optional[int] = None,
) -> Dict[str, Any]:
    region: Dict[str, Any] = {"startLine": max(1, start_line), "startColumn": max(1, start_col)}
    if end_line is not None:
        region["endLine"] = max(region["startLine"], end_line)
    if end_col is not None and end_line is not None:
        region["endColumn"] = max(1, end_col)
    return {
        "physicalLocation": {
            "artifactLocation": {"uri": uri, "uriBaseId": "%SRCROOT%"},
            "region": region,
        }
    }


def iter_physical_locations(result: Dict[str, Any]) -> Iterator[Dict[str, Any]]:
    """Yield every physicalLocation of a result, including data-flow steps."""
    for key in ("locations", "relatedLocations"):
        for loc in result.get(key) or []:
            phys = loc.get("physicalLocation")
            if phys:
                yield phys
    for flow in result.get("codeFlows") or []:
        for thread in flow.get("threadFlows") or []:
            for step in thread.get("locations") or []:
                phys = (step.get("location") or {}).get("physicalLocation")
                if phys:
                    yield phys


def walk_artifact_locations(node: Any) -> Iterator[Dict[str, Any]]:
    """Yield every artifactLocation object anywhere in a SARIF document."""
    if isinstance(node, dict):
        for key, value in node.items():
            if key == "artifactLocation" and isinstance(value, dict):
                yield value
            elif key == "artifacts" and isinstance(value, list):
                for artifact in value:
                    if isinstance(artifact, dict) and isinstance(artifact.get("location"), dict):
                        yield artifact["location"]
            else:
                yield from walk_artifact_locations(value)
    elif isinstance(node, list):
        for item in node:
            yield from walk_artifact_locations(item)


def read_sarif(path: Path) -> Optional[Dict[str, Any]]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    if not isinstance(data, dict) or not isinstance(data.get("runs"), list) or not data["runs"]:
        return None
    return data


def write_sarif(path: Path, data: Dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")


def sarif_files(report_dir: Path) -> List[Path]:
    return sorted(p for p in report_dir.glob("*.sarif") if p.is_file())


def result_level(result: Dict[str, Any], run: Dict[str, Any]) -> str:
    level = result.get("level")
    if level:
        return level
    rules = ((run.get("tool") or {}).get("driver") or {}).get("rules") or []
    rule: Optional[Dict[str, Any]] = None
    index = result.get("ruleIndex")
    if isinstance(index, int) and 0 <= index < len(rules):
        rule = rules[index]
    else:
        rule = next((r for r in rules if r.get("id") == result.get("ruleId")), None)
    if rule:
        default_level = (rule.get("defaultConfiguration") or {}).get("level")
        if default_level:
            return default_level
    return "warning"


# --------------------------------------------------------------------------- #
# convert
# --------------------------------------------------------------------------- #
def convert_clang_tidy(raw_text: str, workspace: Path) -> Dict[str, Any]:
    """Critical checks (listed in --warnings-as-errors) become `error`, the rest `note`."""
    rules: Dict[str, Dict[str, Any]] = {}
    results: List[Dict[str, Any]] = []
    seen: Set[Tuple[Any, ...]] = set()

    for line in raw_text.splitlines():
        match = CLANG_TIDY_RE.match(line.strip())
        if not match or match.group("severity") == "note":
            continue

        raw_rule = match.group("rule")
        rule_id = raw_rule.split(",")[0].strip()
        if rule_id.startswith("clang-diagnostic-"):
            # Compiler diagnostics usually reflect the build environment, not code defects.
            level = "note"
        elif "-warnings-as-errors" in raw_rule:
            level = "error"
        else:
            level = "note"

        uri = normalize_uri(match.group("file"), workspace)
        start_line = int(match.group("line"))
        start_col = int(match.group("col"))
        message = match.group("message").strip()

        key = (rule_id, uri, start_line, start_col, message)
        if key in seen:
            continue
        seen.add(key)

        rules.setdefault(
            rule_id,
            {
                "id": rule_id,
                "shortDescription": {"text": rule_id},
                "helpUri": "https://clang.llvm.org/extra/clang-tidy/checks/list.html",
            },
        )
        results.append(
            {
                "ruleId": rule_id,
                "level": level,
                "message": {"text": message},
                "locations": [make_location(uri, start_line, start_col)],
            }
        )

    return build_sarif("clang-tidy", "https://clang.llvm.org/extra/clang-tidy/", rules, results)


def iter_json_arrays(raw_text: str) -> Iterator[Dict[str, Any]]:
    """Yield items from one or more concatenated JSON arrays (parallel ShellCheck output)."""
    decoder = json.JSONDecoder()
    pos = 0
    while True:
        while pos < len(raw_text) and raw_text[pos].isspace():
            pos += 1
        if pos >= len(raw_text):
            return
        chunk, pos = decoder.raw_decode(raw_text, pos)
        yield from chunk


def convert_shellcheck(raw_text: str, workspace: Path) -> Dict[str, Any]:
    rules: Dict[str, Dict[str, Any]] = {}
    results: List[Dict[str, Any]] = []
    level_map = {"error": "error", "warning": "warning", "info": "note", "style": "note"}

    for item in iter_json_arrays(raw_text):
        code = f"SC{item['code']}"
        start_line = int(item.get("line", 1))
        start_col = int(item.get("column", 1))
        rules.setdefault(
            code,
            {
                "id": code,
                "shortDescription": {"text": f"ShellCheck {code}"},
                "helpUri": f"https://www.shellcheck.net/wiki/{code}",
            },
        )
        results.append(
            {
                "ruleId": code,
                "level": level_map.get(item.get("level", "warning"), "warning"),
                "message": {"text": item.get("message", code)},
                "locations": [
                    make_location(
                        normalize_uri(item["file"], workspace),
                        start_line,
                        start_col,
                        int(item.get("endLine", start_line)),
                        int(item.get("endColumn", start_col)),
                    )
                ],
            }
        )

    return build_sarif("ShellCheck", "https://www.shellcheck.net/", rules, results)


def convert_vulture(raw_text: str, workspace: Path) -> Dict[str, Any]:
    rules: Dict[str, Dict[str, Any]] = {}
    results: List[Dict[str, Any]] = []

    for line in raw_text.splitlines():
        match = VULTURE_RE.match(line.strip())
        if not match:
            continue
        message = match.group("message")
        kind = message.split(" '")[0].strip().lower().replace(" ", "-")
        if kind == "unused-import":
            # Already reported by Ruff F401.
            continue
        rule_id = f"vulture/{kind}"
        rules.setdefault(
            rule_id,
            {
                "id": rule_id,
                "shortDescription": {"text": f"Dead code: {kind.replace('-', ' ')}"},
                "helpUri": "https://github.com/jendrikseipp/vulture",
            },
        )
        start_line = int(match.group("line"))
        size = match.group("size")
        end_line = start_line + int(size) - 1 if size else None
        results.append(
            {
                "ruleId": rule_id,
                "level": "warning",
                "message": {"text": f"{message} ({match.group('confidence')}% confidence)"},
                "locations": [make_location(normalize_uri(match.group("file"), workspace), start_line, 1, end_line)],
            }
        )

    return build_sarif("Vulture", "https://github.com/jendrikseipp/vulture", rules, results)


CONVERTERS = {
    "clang-tidy": convert_clang_tidy,
    "shellcheck": convert_shellcheck,
    "vulture": convert_vulture,
}


def cmd_convert(args: argparse.Namespace) -> int:
    raw_path = Path(args.input)
    raw_text = raw_path.read_text(encoding="utf-8", errors="replace") if raw_path.exists() else ""
    sarif = CONVERTERS[args.tool](raw_text, Path(args.workspace))
    write_sarif(Path(args.output), sarif)
    return 0


# --------------------------------------------------------------------------- #
# normalize
# --------------------------------------------------------------------------- #
def enrich_jscpd(data: Dict[str, Any], workspace: Path) -> None:
    """jscpd only reports one fragment per clone; add the other one as relatedLocation."""
    for run in data["runs"]:
        for result in run.get("results") or []:
            text = (result.get("message") or {}).get("text", "")
            fragments = JSCPD_FRAGMENT_RE.findall(text)
            if len(fragments) < 2:
                continue
            primary = {
                (phys.get("artifactLocation", {}).get("uri"), (phys.get("region") or {}).get("startLine"))
                for phys in iter_physical_locations(result)
            }
            related = result.setdefault("relatedLocations", [])
            for idx, (raw_uri, start, end) in enumerate(fragments, start=1):
                uri = normalize_uri(raw_uri, workspace)
                if (uri, int(start)) in primary:
                    continue
                loc = make_location(uri, int(start), 1, int(end))
                loc["id"] = idx
                loc["message"] = {"text": "Duplicated fragment"}
                related.append(loc)


def shorten_opengrep_rule_ids(data: Dict[str, Any]) -> None:
    """`opt.scanner.rules.custom.py-taint-x` -> `py-taint-x` (path-derived prefixes are noise)."""
    for run in data["runs"]:
        for rule in ((run.get("tool") or {}).get("driver") or {}).get("rules") or []:
            if isinstance(rule.get("id"), str):
                rule["id"] = OPENGREP_RULE_PREFIX_RE.sub("", rule["id"])
        for result in run.get("results") or []:
            if isinstance(result.get("ruleId"), str):
                result["ruleId"] = OPENGREP_RULE_PREFIX_RE.sub("", result["ruleId"])


def dedupe_results(data: Dict[str, Any]) -> int:
    """Drop identical findings (e.g. a file compiled twice in compile_commands.json)."""
    removed = 0
    for run in data["runs"]:
        seen: Set[Tuple[Any, ...]] = set()
        unique = []
        for result in run.get("results") or []:
            phys = next(iter_physical_locations(result), {})
            key = (
                result.get("ruleId"),
                (phys.get("artifactLocation") or {}).get("uri"),
                (phys.get("region") or {}).get("startLine"),
                (result.get("message") or {}).get("text"),
            )
            if key in seen:
                removed += 1
                continue
            seen.add(key)
            unique.append(result)
        run["results"] = unique
    return removed


def apply_advisory_paths(data: Dict[str, Any], pattern: "re.Pattern[str]") -> None:
    """Findings whose primary location is test/fuzz/example code are reported as notes."""
    for run in data["runs"]:
        for result in run.get("results") or []:
            phys = next(iter_physical_locations(result), {})
            uri = (phys.get("artifactLocation") or {}).get("uri") or ""
            if pattern.search(uri):
                result["level"] = "note"


def parse_demotions(specs: List[str]) -> Dict[str, Dict[str, str]]:
    """Parse `tool:from=to` specs, e.g. `cppcheck:warning=note`."""
    demotions: Dict[str, Dict[str, str]] = {}
    for spec in specs:
        tool, _, mapping = spec.partition(":")
        src, _, dst = mapping.partition("=")
        if tool and src and dst:
            demotions.setdefault(tool, {})[src] = dst
    return demotions


def apply_demotions(data: Dict[str, Any], mapping: Dict[str, str]) -> None:
    for run in data["runs"]:
        for result in run.get("results") or []:
            level = result_level(result, run)
            if level in mapping:
                result["level"] = mapping[level]


def parse_rule_levels(specs: List[str]) -> Dict[str, List[Tuple["re.Pattern[str]", str]]]:
    """Parse `tool:regex=level` specs, e.g. `ruff:^(E|W|UP)=note`."""
    overrides: Dict[str, List[Tuple["re.Pattern[str]", str]]] = {}
    for spec in specs:
        tool, _, mapping = spec.partition(":")
        pattern, _, level = mapping.rpartition("=")
        if tool and pattern and level:
            overrides.setdefault(tool, []).append((re.compile(pattern), level))
    return overrides


def apply_rule_levels(data: Dict[str, Any], overrides: List[Tuple["re.Pattern[str]", str]]) -> None:
    for run in data["runs"]:
        for result in run.get("results") or []:
            rule_id = result.get("ruleId") or ""
            for pattern, level in overrides:
                if pattern.search(rule_id):
                    result["level"] = level
                    break


def drop_untracked(data: Dict[str, Any], tracked: Set[str]) -> int:
    """Drop findings located in files git does not track (build output, generated scripts)."""
    removed = 0
    for run in data["runs"]:
        kept = []
        for result in run.get("results") or []:
            phys = next(iter_physical_locations(result), {})
            uri = (phys.get("artifactLocation") or {}).get("uri")
            if uri is None or uri in tracked:
                kept.append(result)
            else:
                removed += 1
        run["results"] = kept
    return removed


def cmd_normalize(args: argparse.Namespace) -> int:
    report_dir = Path(args.report_dir)
    workspace = Path(args.workspace)
    demotions = parse_demotions(args.demote or [])
    rule_levels = parse_rule_levels(args.rule_level or [])
    advisory_paths = re.compile(args.advisory_paths) if args.advisory_paths else None
    path_exempt = {name.strip() for name in (args.advisory_paths_exempt or "").split(",") if name.strip()}
    tracked: Optional[Set[str]] = None
    if args.tracked_files:
        tracked = set(Path(args.tracked_files).read_text(encoding="utf-8").splitlines())
    if not report_dir.exists():
        return 0
    for path in sarif_files(report_dir):
        data = read_sarif(path)
        if data is None:
            print(f"normalize: removing empty or invalid SARIF {path.name}", file=sys.stderr)
            path.unlink()
            continue
        for art in walk_artifact_locations(data):
            uri = art.get("uri")
            if isinstance(uri, str):
                norm = normalize_uri(uri, workspace)
                if norm != uri or "uriBaseId" not in art:
                    art["uri"] = norm
                    art["uriBaseId"] = "%SRCROOT%"
        ws_prefix = str(workspace.resolve()).rstrip("/") + "/"
        for run in data["runs"]:
            for result in run.get("results") or []:
                message = result.get("message") or {}
                if isinstance(message.get("text"), str):
                    message["text"] = message["text"].replace(ws_prefix, "")
        if path.stem == "opengrep":
            shorten_opengrep_rule_ids(data)
        if path.stem.startswith("jscpd"):
            enrich_jscpd(data, workspace)
        if tracked is not None:
            removed = drop_untracked(data, tracked)
            if removed:
                print(f"normalize: {path.stem}: dropped {removed} finding(s) in files not tracked by git")
        if path.stem in demotions:
            apply_demotions(data, demotions[path.stem])
        if path.stem in rule_levels:
            apply_rule_levels(data, rule_levels[path.stem])
        if advisory_paths is not None and path.stem not in path_exempt:
            apply_advisory_paths(data, advisory_paths)
        dedupe_results(data)
        write_sarif(path, data)
    return 0


# --------------------------------------------------------------------------- #
# filter
# --------------------------------------------------------------------------- #
def changed_lines(diff_base: str, workspace: Path) -> LineMap:
    """Map each added/modified file to the set of line numbers added in HEAD."""
    proc = subprocess.run(
        ["git", "diff", "--no-color", "--no-ext-diff", "-U0", "--diff-filter=ACMR", f"{diff_base}...HEAD"],
        cwd=workspace,
        capture_output=True,
        text=True,
        check=True,
    )
    return parse_unified_diff(proc.stdout)


def parse_unified_diff(diff_text: str) -> LineMap:
    lines: LineMap = {}
    current: Optional[str] = None
    for line in diff_text.splitlines():
        if line.startswith("+++ "):
            target = line[4:].strip()
            current = None if target == "/dev/null" else target[2:] if target.startswith("b/") else target
            if current is not None:
                lines.setdefault(current, set())
            continue
        match = HUNK_RE.match(line)
        if match and current is not None:
            start = int(match.group("start"))
            count = int(match.group("count")) if match.group("count") is not None else 1
            lines[current].update(range(start, start + count))
    return lines


def result_is_new(result: Dict[str, Any], changes: LineMap, scope: str) -> bool:
    for phys in iter_physical_locations(result):
        uri = (phys.get("artifactLocation") or {}).get("uri")
        if uri not in changes:
            continue
        if scope == "files":
            return True
        region = phys.get("region") or {}
        start = int(region.get("startLine", 1))
        end = int(region.get("endLine", start))
        if any(line in changes[uri] for line in range(start, end + 1)):
            return True
    return False


def filter_report(data: Dict[str, Any], changes: LineMap, scope: str) -> Tuple[int, int]:
    total = kept = 0
    for run in data["runs"]:
        results = run.get("results") or []
        total += len(results)
        run["results"] = [r for r in results if result_is_new(r, changes, scope)]
        kept += len(run["results"])
    return total, kept


def cmd_filter(args: argparse.Namespace) -> int:
    report_dir = Path(args.report_dir)
    workspace = Path(args.workspace)
    exempt = {name.strip() for name in args.exempt.split(",") if name.strip()}
    full_dir = report_dir / "full"
    full_dir.mkdir(parents=True, exist_ok=True)

    changes = changed_lines(args.diff_base, workspace)
    for path in sarif_files(report_dir):
        data = read_sarif(path)
        if data is None:
            continue
        write_sarif(full_dir / f"{path.stem}.json", data)
        if path.stem in exempt:
            continue
        total, kept = filter_report(data, changes, args.scope)
        print(f"filter: {path.stem}: {kept}/{total} result(s) touch changed {args.scope}")
        write_sarif(path, data)
    return 0


# --------------------------------------------------------------------------- #
# gate
# --------------------------------------------------------------------------- #
def count_results(path: Path) -> int:
    data = read_sarif(path)
    return sum(len(run.get("results") or []) for run in data["runs"]) if data else 0


def describe(result: Dict[str, Any]) -> str:
    phys = next(iter_physical_locations(result), {})
    uri = (phys.get("artifactLocation") or {}).get("uri", "?")
    line = (phys.get("region") or {}).get("startLine", "?")
    text = " ".join(((result.get("message") or {}).get("text") or "").split())
    if len(text) > 160:
        text = text[:157] + "..."
    return f"`{uri}:{line}` **{result.get('ruleId', '?')}** {text}"


def cmd_gate(args: argparse.Namespace) -> int:
    report_dir = Path(args.report_dir)
    blocking_levels = {lvl.strip() for lvl in args.levels.split(",") if lvl.strip()}
    advisory = {name.strip() for name in args.advisory.split(",") if name.strip()}

    rows: List[Tuple[Any, ...]] = []
    blocking: List[str] = []
    for path in sarif_files(report_dir):
        data = read_sarif(path)
        if data is None:
            continue
        tool = path.stem
        is_advisory = tool in advisory
        new = block = 0
        by_level = {"error": 0, "warning": 0, "note": 0}
        for run in data["runs"]:
            for result in run.get("results") or []:
                new += 1
                level = result_level(result, run)
                by_level[level if level in by_level else "note"] += 1
                if not is_advisory and level in blocking_levels:
                    block += 1
                    blocking.append(f"{tool}: {describe(result)}")
        full_report = report_dir / "full" / f"{tool}.json"
        total = count_results(full_report) if full_report.exists() else new
        rows.append((tool, total, new, by_level["error"], by_level["warning"], by_level["note"], block,
                     "advisory only" if is_advisory else "gating"))

    failed = bool(blocking)
    lines = [
        "## Static analysis gate: " + ("❌ FAILED" if failed else "✅ PASSED"),
        "",
        f"Scope: `{args.scope}` · blocking levels: `{', '.join(sorted(blocking_levels)) or 'none (report only)'}`",
        "",
        "| Tool | Findings (scanned files) | New in this change | error | warning | note | Blocking | Mode |",
        "|---|---:|---:|---:|---:|---:|---:|---|",
    ]
    lines += ["| " + " | ".join(str(cell) for cell in row) + " |" for row in rows]
    if blocking:
        lines += ["", f"### Blocking findings ({len(blocking)})", ""]
        lines += [f"- {item}" for item in blocking[: args.max_items]]
        if len(blocking) > args.max_items:
            lines.append(f"- … and {len(blocking) - args.max_items} more (see SARIF artifacts)")
    summary = "\n".join(lines) + "\n"

    print(summary)
    if args.summary:
        Path(args.summary).write_text(summary, encoding="utf-8")
    return 1 if failed else 0


# --------------------------------------------------------------------------- #
# compile-db
# --------------------------------------------------------------------------- #
PATH_FLAGS = ("-I", "-isystem", "-iquote", "-idirafter", "-include", "-imacros", "--include-directory")


def absolutize_entry(entry: Dict[str, Any]) -> Dict[str, Any]:
    """Make file and include paths absolute so diagnostics carry repository-relative paths.

    Make/autotools builds compile from subdirectories (directory=src, file=x.c, -I.); clang tools
    then report `x.c` instead of `src/x.c`, which breaks mapping findings to changed lines.
    """
    directory = Path(entry.get("directory", "."))

    def absolute(value: str) -> str:
        path = Path(value)
        return str(path if path.is_absolute() else (directory / path).resolve())

    args = list(entry["arguments"]) if "arguments" in entry else shlex.split(entry.get("command", ""))
    fixed: List[str] = []
    expect_path = False
    for arg in args:
        if expect_path:
            fixed.append(absolute(arg))
            expect_path = False
        elif arg in PATH_FLAGS:
            fixed.append(arg)
            expect_path = True
        else:
            flag = next((f for f in PATH_FLAGS if arg.startswith(f) and len(arg) > len(f)), None)
            fixed.append(flag + absolute(arg[len(flag):]) if flag else arg)
    source = absolute(entry["file"])
    # The source argument may be spelled differently from "file" (bear: absolute file, relative argument).
    fixed = [source if not arg.startswith("-") and absolute(arg) == source else arg for arg in fixed]
    return {"directory": str(directory), "file": source, "arguments": fixed}


def cmd_compile_db(args: argparse.Namespace) -> int:
    entries = json.loads(Path(args.input).read_text(encoding="utf-8"))
    out = Path(args.output_dir)
    out.mkdir(parents=True, exist_ok=True)
    (out / "compile_commands.json").write_text(
        json.dumps([absolutize_entry(e) for e in entries], indent=1) + "\n", encoding="utf-8")
    return 0


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #
def parse_args(argv: Iterable[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("convert", help="Convert raw tool output to SARIF")
    p.add_argument("--tool", choices=sorted(CONVERTERS), required=True)
    p.add_argument("--input", required=True)
    p.add_argument("--output", required=True)
    p.add_argument("--workspace", default=".")
    p.set_defaults(func=cmd_convert)

    p = sub.add_parser("normalize", help="Normalize URIs and drop invalid SARIF files")
    p.add_argument("--report-dir", required=True)
    p.add_argument("--workspace", default=".")
    p.add_argument("--demote", action="append", help="Level remap per report, e.g. cppcheck:warning=note")
    p.add_argument("--rule-level", action="append", help="Set level by ruleId regex, e.g. ruff:^(E|W)=note")
    p.add_argument("--advisory-paths", help="Regex of file paths whose findings never block (tests, fuzzing)")
    p.add_argument("--advisory-paths-exempt", default="gitleaks", help="Reports not affected by --advisory-paths")
    p.add_argument("--tracked-files", help="File listing git-tracked paths; findings elsewhere are dropped")
    p.set_defaults(func=cmd_normalize)

    p = sub.add_parser("filter", help="Keep only results touching changed code")
    p.add_argument("--report-dir", required=True)
    p.add_argument("--workspace", default=".")
    p.add_argument("--diff-base", required=True)
    p.add_argument("--scope", choices=["lines", "files"], default="lines")
    p.add_argument("--exempt", default="gitleaks", help="Comma-separated report names never filtered")
    p.set_defaults(func=cmd_filter)

    p = sub.add_parser("gate", help="Summarize findings and compute the gate result")
    p.add_argument("--report-dir", required=True)
    p.add_argument("--levels", default="error,warning")
    p.add_argument("--advisory", default="jscpd,vulture")
    p.add_argument("--scope", default="lines")
    p.add_argument("--summary", help="Write the Markdown summary to this file")
    p.add_argument("--max-items", type=int, default=50)
    p.set_defaults(func=cmd_gate)

    p = sub.add_parser("compile-db", help="Absolutize paths in a compile_commands.json")
    p.add_argument("--input", required=True)
    p.add_argument("--output-dir", required=True)
    p.set_defaults(func=cmd_compile_db)

    return parser.parse_args(list(argv))


def main(argv: Iterable[str]) -> int:
    args = parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

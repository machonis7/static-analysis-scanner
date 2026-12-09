import importlib.util
import json
import tempfile
import unittest
from pathlib import Path

SPEC = importlib.util.spec_from_file_location(
    "to_sarif", Path(__file__).resolve().parents[1] / ".scanner" / "to_sarif.py"
)
to_sarif = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(to_sarif)

DIFF = """\
diff --git a/app/web.py b/app/web.py
--- a/app/web.py
+++ b/app/web.py
@@ -10,0 +11,2 @@ def handler():
+    name = request.args["name"]
+    util.run(name)
@@ -20 +22 @@ def other():
-    old()
+    new()
diff --git a/new.sh b/new.sh
--- /dev/null
+++ b/new.sh
@@ -0,0 +1,3 @@
+#!/bin/bash
+echo hi
+ls
"""


def result(uri, line, end=None, flow=None, level=None, rule="r"):
    res = {
        "ruleId": rule,
        "message": {"text": "m"},
        "locations": [to_sarif.make_location(uri, line, 1, end)],
    }
    if level:
        res["level"] = level
    if flow:
        res["codeFlows"] = [
            {"threadFlows": [{"locations": [{"location": to_sarif.make_location(uri_, line_)} for uri_, line_ in flow]}]}
        ]
    return res


class DiffFilterTest(unittest.TestCase):
    def setUp(self):
        self.changes = to_sarif.parse_unified_diff(DIFF)

    def test_parse_unified_diff(self):
        self.assertEqual(self.changes["app/web.py"], {11, 12, 22})
        self.assertEqual(self.changes["new.sh"], {1, 2, 3})

    def test_line_and_file_scope(self):
        self.assertTrue(to_sarif.result_is_new(result("app/web.py", 12), self.changes, "lines"))
        self.assertFalse(to_sarif.result_is_new(result("app/web.py", 15), self.changes, "lines"))
        self.assertTrue(to_sarif.result_is_new(result("app/web.py", 15), self.changes, "files"))
        self.assertFalse(to_sarif.result_is_new(result("other.py", 1), self.changes, "files"))

    def test_multiline_region_overlapping_change(self):
        self.assertTrue(to_sarif.result_is_new(result("app/web.py", 5, end=11), self.changes, "lines"))

    def test_taint_sink_in_unchanged_file_kept_when_source_changed(self):
        res = result("app/util.py", 4, flow=[("app/web.py", 11), ("app/util.py", 4)])
        self.assertTrue(to_sarif.result_is_new(res, self.changes, "lines"))


class NormalizeAndGateTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, name, results):
        doc = to_sarif.build_sarif(name, "", {}, results)
        (self.dir / f"{name}.sarif").write_text(json.dumps(doc))

    def test_jscpd_second_fragment_becomes_related_location(self):
        res = result("/ws/a.py", 79, end=95)
        res["message"]["text"] = "Clone detected in python, - /ws/a.py[79:28 - 95:68] and /ws/b.py[60:27 - 76:68]"
        self.write("jscpd", [res])
        to_sarif.main(["normalize", "--report-dir", str(self.dir), "--workspace", "/ws"])
        out = json.loads((self.dir / "jscpd.sarif").read_text())["runs"][0]["results"][0]
        uris = [loc["physicalLocation"]["artifactLocation"]["uri"] for loc in out["locations"] + out["relatedLocations"]]
        self.assertEqual(uris, ["a.py", "b.py"])

    def test_opengrep_rule_ids_and_workspace_paths_are_cleaned(self):
        res = result("/ws/a.py", 1, rule="opt.scanner.rules.custom.py-taint-command-injection")
        res["message"]["text"] = "secret found in /ws/a.py"
        self.write("opengrep", [res])
        to_sarif.main(["normalize", "--report-dir", str(self.dir), "--workspace", "/ws"])
        out = json.loads((self.dir / "opengrep.sarif").read_text())["runs"][0]["results"][0]
        self.assertEqual(out["ruleId"], "py-taint-command-injection")
        self.assertEqual(out["message"]["text"], "secret found in a.py")

    def test_duplicates_removed_and_test_paths_demoted(self):
        dup = result("src/a.c", 5, level="error", rule="nullPointer")
        self.write("cppcheck", [dup, dup, result("tests/t.c", 1, level="error", rule="memleak")])
        self.write("gitleaks", [result("tests/key.pem", 1, level="warning", rule="private-key")])
        to_sarif.main(["normalize", "--report-dir", str(self.dir), "--advisory-paths", r"(^|/)tests/"])
        cpp = json.loads((self.dir / "cppcheck.sarif").read_text())["runs"][0]["results"]
        self.assertEqual([(r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"], r["level"]) for r in cpp],
                         [("src/a.c", "error"), ("tests/t.c", "note")])
        leak = json.loads((self.dir / "gitleaks.sarif").read_text())["runs"][0]["results"][0]
        self.assertEqual(leak["level"], "warning")

    def test_findings_in_untracked_files_are_dropped(self):
        self.write("opengrep", [result("src/a.c", 1, level="error"), result("libtool", 9, level="warning")])
        tracked = self.dir / "tracked.txt"
        tracked.write_text("src/a.c\nREADME\n")
        to_sarif.main(["normalize", "--report-dir", str(self.dir), "--tracked-files", str(tracked)])
        out = json.loads((self.dir / "opengrep.sarif").read_text())["runs"][0]["results"]
        self.assertEqual([r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] for r in out], ["src/a.c"])

    def test_rule_level_override_and_gate(self):
        normalize = ["normalize", "--report-dir", str(self.dir), "--rule-level", "ruff:^(E|W)=note"]
        gate = ["gate", "--report-dir", str(self.dir), "--advisory", "jscpd"]
        self.write("jscpd", [result("a.py", 3, level="warning")])

        self.write("ruff", [result("a.py", 1, level="error", rule="E501"), result("a.py", 2, level="error", rule="B006")])
        to_sarif.main(normalize)
        self.assertEqual(to_sarif.main(gate), 1)

        self.write("ruff", [result("a.py", 1, level="error", rule="E501")])
        to_sarif.main(normalize)
        self.assertEqual(to_sarif.main(gate), 0)

    def test_first_matching_rule_level_wins(self):
        self.write("ruff", [result("a.py", 1, level="error", rule="F821"),
                            result("a.py", 2, level="error", rule="E501"),
                            result("a.py", 3, level="error", rule="B019")])
        to_sarif.main(["normalize", "--report-dir", str(self.dir),
                       "--rule-level", "ruff:^F82=error", "--rule-level", "ruff:^E=note",
                       "--rule-level", "ruff:.*=warning"])
        out = json.loads((self.dir / "ruff.sarif").read_text())["runs"][0]["results"]
        self.assertEqual([(r["ruleId"], r["level"]) for r in out],
                         [("F821", "error"), ("E501", "note"), ("B019", "warning")])
        self.assertEqual(to_sarif.main(["gate", "--report-dir", str(self.dir)]), 1)
        self.write("ruff", [result("a.py", 3, level="warning", rule="B019")])
        self.assertEqual(to_sarif.main(["gate", "--report-dir", str(self.dir)]), 0)

    def test_level_falls_back_to_rule_default(self):
        run = {"tool": {"driver": {"rules": [{"id": "x", "defaultConfiguration": {"level": "note"}}]}}}
        self.assertEqual(to_sarif.result_level({"ruleId": "x"}, run), "note")
        self.assertEqual(to_sarif.result_level({"ruleId": "y"}, run), "warning")


class CompileDbTest(unittest.TestCase):
    def test_autotools_entry_becomes_absolute(self):
        entry = {"directory": "/ws/src", "file": "usrstore.c",
                 "arguments": ["gcc", "-DHAVE_CONFIG_H", "-I.", "-I", "../include", "-isystem/opt/sdk",
                               "-c", "-o", "usrstore.o", "usrstore.c"]}
        out = to_sarif.absolutize_entry(entry)
        self.assertEqual(out["file"], "/ws/src/usrstore.c")
        self.assertEqual(out["arguments"], ["gcc", "-DHAVE_CONFIG_H", "-I/ws/src", "-I", "/ws/include",
                                            "-isystem/opt/sdk", "-c", "-o", "usrstore.o", "/ws/src/usrstore.c"])

    def test_bear_style_absolute_file_relative_argument(self):
        entry = {"directory": "/ws/src", "file": "/ws/src/tool.c",
                 "arguments": ["/usr/bin/gcc", "-I.", "-c", "-o", "tool.o", "tool.c"]}
        out = to_sarif.absolutize_entry(entry)
        self.assertEqual(out["arguments"], ["/usr/bin/gcc", "-I/ws/src", "-c", "-o", "tool.o", "/ws/src/tool.c"])

    def test_command_string_is_supported(self):
        out = to_sarif.absolutize_entry({"directory": "/ws/b", "file": "../a.c", "command": "cc -I.. -c ../a.c"})
        self.assertEqual(out["arguments"], ["cc", "-I/ws", "-c", "/ws/a.c"])


class ConvertTest(unittest.TestCase):
    def test_clang_tidy_only_warnings_as_errors_block(self):
        text = (
            "/ws/src/a.cpp:9:12: error: Dereference of null pointer "
            "[clang-analyzer-core.NullDereference,-warnings-as-errors]\n"
            "/ws/src/a.cpp:20:5: warning: function has high complexity "
            "[readability-function-cognitive-complexity]\n"
            "/ws/src/a.cpp:1:10: error: 'x.h' file not found [clang-diagnostic-error]\n"
        )
        results = to_sarif.convert_clang_tidy(text, Path("/ws"))["runs"][0]["results"]
        self.assertEqual(
            [(r["ruleId"], r["level"]) for r in results],
            [
                ("clang-analyzer-core.NullDereference", "error"),
                ("readability-function-cognitive-complexity", "note"),
                ("clang-diagnostic-error", "note"),
            ],
        )
        self.assertEqual(results[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"], "src/a.cpp")

    def test_shellcheck_accepts_concatenated_arrays(self):
        item = '{"file": "/ws/a.sh", "line": 3, "column": 1, "level": "warning", "code": 2034, "message": "x"}'
        raw = f"[{item}]\n[]\n[{item}, {item}]\n"
        results = to_sarif.convert_shellcheck(raw, Path("/ws"))["runs"][0]["results"]
        self.assertEqual(len(results), 3)
        self.assertEqual(results[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"], "a.sh")

    def test_vulture_skips_unused_imports(self):
        text = (
            "app/h.py:6: unused import 'os' (90% confidence)\n"
            "app/h.py:12: unused function 'parse' (60% confidence, 4 lines)\n"
        )
        results = to_sarif.convert_vulture(text, Path("/ws"))["runs"][0]["results"]
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["ruleId"], "vulture/unused-function")
        self.assertEqual(results[0]["locations"][0]["physicalLocation"]["region"]["endLine"], 15)


if __name__ == "__main__":
    unittest.main()

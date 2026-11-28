"""Compile failures shown by the manual GUI include the real diagnostic."""

from __future__ import annotations

import unittest

from rcr.workflow import manual_gui

GCC_OUTPUT = """\
In file included from func.cpp:1:
func.cpp: In function 'void sub_001fd520()':
func.cpp:7:18: error: 'dso_handl' was not declared in this scope
     FUN_0020b8f0((int)&dso_handl[0]);
                  ^~~~~~~~~
"""

MSVC_OUTPUT = """\
func.cpp(9): error C2065: 'FUN_0020b8f1': undeclared identifier
func.cpp(9): error C2065: 'FUN_0020b8f1': undeclared identifier
"""


class ManualGuiResultTests(unittest.TestCase):
    def test_gcc_error_is_shown_in_results_and_popup(self) -> None:
        result = {
            "score": 0,
            "reason": "compile_failed",
            "error": "the compiler returned 1",
            "compiler_output": GCC_OUTPUT,
        }
        formatted = manual_gui._format_result(result)
        popup = manual_gui._result_error_text(result)

        self.assertIn("compiler diagnostics:", formatted)
        self.assertIn("'dso_handl' was not declared", formatted)
        self.assertIn("'dso_handl' was not declared", popup)
        self.assertLess(formatted.index("compiler diagnostics:"),
                        formatted.index("compiler output (full):"))

    def test_candidate_failures_keep_their_compiler_output(self) -> None:
        result = {
            "score": 0,
            "reason": "compile_failed",
            "error": "all_candidates_failed",
            "candidate_attempts": [{
                "candidate": "baseline",
                "compiler": "cc.exe",
                "reason": "compile_failed",
                "error": "the compiler returned 1",
                "compiler_output": MSVC_OUTPUT,
            }],
        }

        popup = manual_gui._result_error_text(result)
        self.assertIn("[baseline]", popup)
        self.assertIn("C2065", popup)
        self.assertIn("'FUN_0020b8f1': undeclared identifier", popup)

    def test_diagnostic_excerpt_skips_unrelated_warnings(self) -> None:
        output = """\
warning: unused variable 'x' [-Wunused-variable]
func.cpp:3:9: warning: unused variable 'x' [-Wunused-variable]
func.cpp:4:1: error: expected ';' before '}' token
  return 1
         ^
"""
        excerpt = manual_gui._diagnostic_excerpt(output)
        self.assertNotIn("warning", excerpt)
        self.assertIn("expected ';'", excerpt)

    def test_server_submit_failure_without_error_field_still_shows_popup(self) -> None:
        result = {
            "addr": "001fd520",
            "reason": "compile_failed",
            "message": "score=0 (compile_failed)",
            "candidate_attempts": [{
                "candidate": "android-ndk",
                "reason": "compile_failed",
                "compiler_output": "func.cpp:4:2: error: unknown type name 'Foo'",
            }],
        }
        popup = manual_gui._result_error_text(result)
        self.assertIn("unknown type name 'Foo'", popup)
        self.assertEqual(manual_gui._error_status_text(result),
                         "Failed: func.cpp:4:2: error: unknown type name 'Foo'")

    def test_non_compile_error_is_not_decorated_with_diagnostics(self) -> None:
        result = {"error": "network timeout", "reason": "submit_failed"}
        self.assertEqual(manual_gui._result_error_text(result), "network timeout")
        self.assertEqual(manual_gui._compile_error_text(result), "")


if __name__ == "__main__":
    unittest.main()

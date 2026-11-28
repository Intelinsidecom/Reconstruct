"""The manual editor must not let a human rewrite the whole function file."""

from __future__ import annotations

import unittest
from pathlib import Path

from rcr.workflow import manual

ADDR = "00123456"
SOURCE = """// addr: 00123456
// roc-flags: -O2
#include <cstdint>

static int helper(int x) { return x + 1; }

int sub_00123456(int x)
{
    return helper(x);
}
"""


def make_session() -> manual.ManualSession:
    prefix, body, suffix, signature = manual.split_function_source(
        SOURCE, ADDR, {"sub_" + ADDR})
    return manual.ManualSession(
        client="test",
        addr=ADDR,
        source_path=Path("src/%s.cpp" % ADDR),
        prefix=prefix,
        body=body,
        suffix=suffix,
        signature=signature,
        flags="-O2",
        trusted_flags="-O2",
        allowed_names=("sub_" + ADDR,),
    )


class ManualEditingTests(unittest.TestCase):
    def test_split_keeps_the_header_helper_and_signature_outside_the_body(self) -> None:
        prefix, body, suffix, signature = manual.split_function_source(
            SOURCE, ADDR, {"sub_" + ADDR})
        self.assertIn("// addr: 00123456", prefix)
        self.assertIn("static int helper(int x)", prefix)
        self.assertTrue(prefix.rstrip().endswith("{"))
        self.assertEqual(body.strip(), "return helper(x);")
        self.assertTrue(suffix.lstrip().startswith("}"))
        self.assertIn("sub_00123456", signature)

    def test_composing_only_changes_flags_and_the_body(self) -> None:
        session = make_session()
        candidate = manual.compose_source(
            session, "    return helper(x) * 2;", "-O1 -fPIC")
        self.assertIn("// roc-flags: -O1 -fPIC", candidate)
        self.assertIn("static int helper(int x) { return x + 1; }", candidate)
        self.assertIn("int sub_00123456(int x)", candidate)
        self.assertTrue(candidate.endswith("}\n"))
        manual.validate_candidate(session, candidate)
        manual.validate_candidate(session, candidate, None)

    def test_flags_cannot_inject_a_line_outside_the_comment(self) -> None:
        session = make_session()
        candidate = manual.compose_source(
            session, session.body, "-O2\nvoid injected_function(){}")
        for line in candidate.splitlines():
            if "void injected_function()" in line:
                self.assertTrue(line.lstrip().startswith("//"))
        self.assertEqual(candidate.count("// roc-flags:"), 1)

    def test_body_cannot_close_the_function_or_add_a_preprocessor_line(self) -> None:
        session = make_session()
        with self.assertRaisesRegex(manual.ManualEditError, "closes the function"):
            manual.compose_source(session, "}\nvoid other() {", "")
        with self.assertRaisesRegex(manual.ManualEditError, "preprocessor"):
            manual.compose_source(session, "#include <evil.h>", "")

    def test_unsafe_code_is_still_rejected_by_the_verifier_rules(self) -> None:
        session = make_session()
        with self.assertRaisesRegex(manual.ManualEditError,
                                    "inline_asm_rejected"):
            manual.compose_source(session, "__asm { nop }", "")

    def test_split_refuses_to_edit_an_unrelated_function(self) -> None:
        with self.assertRaises(manual.ManualEditError):
            manual.split_function_source("void other() {}", ADDR)


if __name__ == "__main__":
    unittest.main()

"""Regression tests for generated constructor and destructor signatures."""

from __future__ import annotations

import contextlib
import io
import unittest
from unittest import mock

from rcr.client.main import FunctionInfo
from rcr.client.worker import RemoteMatchingWorker
from rcr.workflow.agent import normalize_cxx_special_members


class CandidateNormalizationTests(unittest.TestCase):
    def test_destructor_void_return_and_leading_attribute_are_repaired(self) -> None:
        source = (
            "void __attribute__((regparm(3))) TouchControl::~TouchControl() {\n"
            "}\n"
        )
        self.assertEqual(
            normalize_cxx_special_members(source),
            "TouchControl::~TouchControl() __attribute__((regparm(3))) {\n}\n",
        )

    def test_attribute_before_destructor_name_is_repaired(self) -> None:
        source = (
            "__attribute__((regparm(3))) "
            "GameConnectionInfo::~GameConnectionInfo() {\n}\n"
        )
        self.assertEqual(
            normalize_cxx_special_members(source),
            "GameConnectionInfo::~GameConnectionInfo() "
            "__attribute__((regparm(3))) {\n}\n",
        )

    def test_constructor_void_return_is_repaired_with_initializer_list(self) -> None:
        source = (
            "void GameConnectionInfo::GameConnectionInfo(int value) : value_(value) {\n"
            "}\n"
        )
        self.assertEqual(
            normalize_cxx_special_members(source),
            "GameConnectionInfo::GameConnectionInfo(int value) : value_(value) {\n}\n",
        )

    def test_ordinary_member_function_is_unchanged(self) -> None:
        source = (
            "void __attribute__((regparm(3))) GameConnectionInfo::refresh() {\n"
            "}\n"
        )
        self.assertEqual(normalize_cxx_special_members(source), source)

    def test_comments_are_not_rewritten(self) -> None:
        source = (
            "// void __attribute__((regparm(3))) Class::~Class() {}\n"
            "void Class::~Class() {}\n"
        )
        self.assertEqual(
            normalize_cxx_special_members(source),
            "// void __attribute__((regparm(3))) Class::~Class() {}\n"
            "Class::~Class() {}\n",
        )


class RemoteWorkerCandidateTests(unittest.TestCase):
    class _Client:
        def get_function(self, address: str) -> dict[str, str]:
            return {"pseudo": "void f();", "asm": "ret", "src": ""}

        def submit(self, address: str, source: str, notes: str = "") -> dict:
            self.submitted_source = source
            return {"verified": True, "score": 0, "status": "unmatched"}

        def release(self, address: str, reason: str = "") -> dict:
            return {"released": True}

    def test_bad_destructor_is_normalized_before_compile_and_submit(self) -> None:
        client = self._Client()
        worker = RemoteMatchingWorker(
            client, "mcpe0132_ax86", max_attempts=1, verbose=False)
        agent = mock.Mock()
        agent._call_llm.return_value = "candidate"
        agent._parse_llm_response.return_value = [{
            "number": 1,
            "code": (
                "void __attribute__((regparm(3))) "
                "TouchControl::~TouchControl() {}\n"
            ),
            "explanation": "destructor repair",
        }]
        agent._validate_source.return_value = (True, "")
        worker._agent = agent
        function = FunctionInfo(
            addr="001fb8c0", name="sub_001fb8c0", size=12,
            status="unmatched", score=0)

        output = io.StringIO()
        with mock.patch.object(worker, "_compile_locally", return_value=(True, "")), \
                mock.patch.object(worker, "_cache_source"), \
                contextlib.redirect_stdout(output):
            worker._work_function(function)

        expected = "TouchControl::~TouchControl() __attribute__((regparm(3))) {}"
        self.assertEqual(getattr(client, "submitted_source", ""), expected)
        agent._validate_source.assert_called_once_with(expected)


if __name__ == "__main__":
    unittest.main()

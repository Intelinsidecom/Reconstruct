"""Tests for the distributed matching worker's claim/submit loop."""

from __future__ import annotations

import contextlib
import io
import unittest
from types import SimpleNamespace
from unittest import mock

from rcr.client.main import FunctionInfo
from rcr.client.worker import RemoteMatchingWorker, _is_linker_plt_thunk


class _FakeClient:
    def __init__(self, submit_response: dict | None = None) -> None:
        self.claims: list[str] = []
        self.submissions: list[tuple[str, str]] = []
        self.releases: list[str] = []
        self.statuses: list[tuple[str, str, str]] = []
        self.classification_response = {
            "detected": 0,
            "classified": 0,
            "addresses": [],
        }
        self.stub_classification_response = {
            "detected": 0,
            "classified": 0,
            "addresses": [],
        }
        self.submit_response = submit_response or {
            "verified": True,
            "score": 0,
            "reason": "no_candidate",
        }

    def list_functions(self, status=None, limit=50):
        return [FunctionInfo(
            addr="001fb8c0",
            name="sub_001fb8c0",
            size=12,
            status=status or "unmatched",
            score=0,
        )]

    def claim(self, addr, lease_hours=2.0):
        self.claims.append(addr)
        return {"addr": addr, "lease_token": "lease", "expires_at": 0}

    def get_function(self, addr):
        return {"pseudo": "int sub_001fb8c0();", "asm": "", "src": ""}

    def submit(self, addr, source, notes=""):
        self.submissions.append((addr, source))
        return dict(self.submit_response)

    def release(self, addr, reason=""):
        self.releases.append(addr)
        return {"addr": addr, "released": True}

    def set_status(self, addr, status, score=None, notes=""):
        self.statuses.append((addr, status, notes))
        return {"addr": addr, "status": status, "score": score}

    def classify_linker_generated(self):
        return dict(self.classification_response)

    def classify_trivial_stubs(self):
        return dict(self.stub_classification_response)

    def set_client(self, client_name):
        self.client_name = client_name


class _FakeAgent:
    def _call_llm(self, prompt):
        return "ALTERNATIVE 1: test"

    def _parse_llm_response(self, response):
        return [{
            "code": "int sub_001fb8c0() { return 0; }\n",
            "explanation": "test candidate",
        }]

    def _validate_source(self, source, expected_symbol=""):
        if "__asm__" in source:
            return False, "Forbidden pattern: __asm"
        return True, ""


class ClientWorkerTests(unittest.TestCase):
    def test_pic_plt_thunks_are_detected(self) -> None:
        plt0 = """
001fb8c0  ffb304000000             push dword ptr [ebx + 4]
001fb8c6  ffa308000000             jmp dword ptr [ebx + 8]
"""
        plt_entry = """
001fb8d0  ffa30c000000             jmp dword ptr [ebx + 0xc]
"""
        regular = """
001fb930  55                      push ebp
001fb931  89e5                    mov ebp, esp
001fb933  c3                      ret
"""
        self.assertTrue(_is_linker_plt_thunk(plt0))
        self.assertTrue(_is_linker_plt_thunk(plt_entry))
        self.assertFalse(_is_linker_plt_thunk(regular))

    def test_server_bulk_classification_is_counted(self) -> None:
        client = _FakeClient()
        client.classification_response = {
            "detected": 422,
            "classified": 422,
            "addresses": ["001fb8d0"],
        }
        worker = RemoteMatchingWorker(
            client, "mcpe0132_ax86", verbose=True)
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            classified = worker.classify_linker_generated_targets()
        self.assertEqual(classified, 422)
        self.assertEqual(worker.result.skipped, 422)
        self.assertIn("Server classified 422", output.getvalue())

    def test_trivial_stub_classification_is_counted(self) -> None:
        client = _FakeClient()
        client.stub_classification_response = {
            "detected": 29,
            "classified": 29,
            "addresses": ["0020fc30"],
        }
        worker = RemoteMatchingWorker(
            client, "mcpe0132_ax86", verbose=True)
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            classified = worker.classify_trivial_stubs()
        self.assertEqual(classified, 29)
        self.assertEqual(worker.result.skipped, 29)
        self.assertIn("trivial compiler stub(s)", output.getvalue())

    def test_plt_thunk_is_skipped_without_a_model_call(self) -> None:
        client = _FakeClient()
        worker = RemoteMatchingWorker(
            client, "mcpe0132_ax86", max_attempts=1, verbose=True)
        agent = mock.Mock()
        worker._agent = agent
        function = FunctionInfo(
            addr="001fb8d0",
            name="sub_001fb8d0",
            size=6,
            status="unmatched",
            score=0,
        )
        output = io.StringIO()
        with mock.patch.object(client, "get_function", return_value={
            "asm": (
                "001fb8d0  ffa30c000000             "
                "jmp dword ptr [ebx + 0xc]"
            ),
            "pseudo": "",
            "src": "",
        }), contextlib.redirect_stdout(output):
            outcome = worker._work_function(function)
        self.assertEqual(outcome, "skipped")
        agent._call_llm.assert_not_called()
        self.assertEqual(client.statuses[0][0], "001fb8d0")
        self.assertEqual(client.statuses[0][1], "skipped")
        self.assertIn("linker-generated", client.statuses[0][2])
        self.assertIn("skipped - linker-generated", output.getvalue())

    def test_invalid_saved_token_re_registers_the_same_worker(self) -> None:
        client = mock.Mock()
        client.worker = SimpleNamespace(
            worker_id="integration-worker",
            name="Integration worker",
            username="Integration-worker",
            token="saved-token",
        )
        client.heartbeat.return_value = False
        worker = RemoteMatchingWorker(
            client, "mcpe0132_ax86", verbose=False)
        worker.ensure_authenticated()
        client.register_worker.assert_called_once_with(
            "integration-worker", "Integration-worker",
            token="saved-token", username="Integration-worker",
            chosen=False)

    def test_valid_saved_token_reuses_the_worker(self) -> None:
        client = mock.Mock()
        client.worker = SimpleNamespace(
            worker_id="integration-worker",
            name="Integration worker",
        )
        client.heartbeat.return_value = True
        worker = RemoteMatchingWorker(
            client, "mcpe0132_ax86", verbose=False)
        worker.ensure_authenticated()
        client.register_worker.assert_not_called()

    def test_next_function_claims_before_returning(self) -> None:
        client = _FakeClient()
        worker = RemoteMatchingWorker(client, "mcpe0132_ax86", verbose=False)
        selection = worker._next_function()
        self.assertIsNotNone(selection)
        function, lease = selection
        self.assertEqual(function.addr, "001fb8c0")
        self.assertEqual(lease["lease_token"], "lease")
        self.assertEqual(client.claims, ["001fb8c0"])

    def test_target_address_is_claimed_without_scanning_the_queue(self) -> None:
        client = _FakeClient()
        client.get_function = mock.Mock(return_value={
            "function": {
                "addr": "001fd4cb",
                "name": "sub_001fd4cb",
                "size": 42,
                "status": "partial",
                "score": 71,
            },
        })
        worker = RemoteMatchingWorker(
            client,
            "mcpe0132_ax86",
            verbose=False,
            target_address="001fd4cb",
        )
        selection = worker._next_function()
        self.assertIsNotNone(selection)
        function, lease = selection
        self.assertEqual(function["addr"], "001fd4cb")
        self.assertEqual(lease["lease_token"], "lease")
        self.assertEqual(client.claims, ["001fd4cb"])

    def test_target_address_rejects_a_skipped_function(self) -> None:
        client = _FakeClient()
        client.get_function = mock.Mock(return_value={
            "function": {
                "addr": "001fd4cb",
                "status": "skipped",
                "score": 0,
            },
        })
        worker = RemoteMatchingWorker(
            client,
            "mcpe0132_ax86",
            verbose=False,
            target_address="001fd4cb",
        )
        with self.assertRaisesRegex(RuntimeError, "is skipped"):
            worker._next_function()
        self.assertEqual(client.claims, [])

    def test_target_run_accepts_dictionary_function_metadata(self) -> None:
        client = _FakeClient()
        client.get_function = mock.Mock(return_value={
            "function": {
                "addr": "001fd4cb",
                "status": "partial",
                "score": 71,
            },
        })
        worker = RemoteMatchingWorker(
            client,
            "mcpe0132_ax86",
            verbose=False,
            target_address="001fd4cb",
        )
        with mock.patch.object(worker, "ensure_authenticated"), \
                mock.patch.object(worker, "pull_project_manifest"), \
                mock.patch.object(worker, "pull_toolchain"), \
                mock.patch.object(
                    worker, "classify_linker_generated_targets", return_value=0
                ), mock.patch.object(
                    worker, "_work_function", return_value="partial"
                ) as work_function:
            result = worker.run()

        self.assertEqual(result.processed, 1)
        self.assertEqual(result.partial, 1)
        self.assertTrue(result.stopped)
        work_function.assert_called_once()
        self.assertEqual(client.claims, ["001fd4cb"])

    def test_target_run_releases_a_claim_when_processing_raises(self) -> None:
        client = _FakeClient()
        client.get_function = mock.Mock(return_value={
            "function": {
                "addr": "001fd4cb",
                "status": "partial",
                "score": 71,
            },
        })
        worker = RemoteMatchingWorker(
            client,
            "mcpe0132_ax86",
            verbose=False,
            target_address="001fd4cb",
        )
        with mock.patch.object(worker, "ensure_authenticated"), \
                mock.patch.object(worker, "pull_project_manifest"), \
                mock.patch.object(worker, "pull_toolchain"), \
                mock.patch.object(
                    worker, "classify_linker_generated_targets", return_value=0
                ), mock.patch.object(
                    worker, "_work_function", side_effect=RuntimeError("boom")
                ):
            with self.assertRaisesRegex(RuntimeError, "boom"):
                worker.run()

        self.assertEqual(client.claims, ["001fd4cb"])
        self.assertEqual(client.releases, ["001fd4cb"])

    def test_function_info_is_accepted_and_lease_is_released(self) -> None:
        client = _FakeClient()
        worker = RemoteMatchingWorker(client, "mcpe0132_ax86", verbose=False)
        worker._agent = _FakeAgent()
        function = FunctionInfo(
            addr="001fb8c0",
            name="sub_001fb8c0",
            size=12,
            status="unmatched",
            score=0,
        )
        with mock.patch.object(worker, "_compile_locally", return_value=(True, "")), \
                mock.patch.object(worker, "_cache_source", return_value=None):
            outcome = worker._work_function(function)
        self.assertEqual(outcome, "failed")
        self.assertEqual(client.submissions[0][0], "001fb8c0")
        self.assertEqual(client.releases, ["001fb8c0"])

    def test_termux_pull_toolchain_skips_the_local_ndk(self) -> None:
        client = _FakeClient()
        worker = RemoteMatchingWorker(client, "mcpe0132_ax86", verbose=False)
        termux_host = mock.Mock(
            server_side_verification=True,
            notes="Termux client: server-side verification.",
        )
        with mock.patch("rcr.client.worker.detect_host", return_value=termux_host):
            toolchain = worker.pull_toolchain()
        self.assertIsNone(toolchain)
        self.assertTrue(worker.server_side_only)

    def test_explicit_server_side_mode_skips_the_local_ndk(self) -> None:
        client = _FakeClient()
        worker = RemoteMatchingWorker(
            client, "mcpe0132_ax86", verbose=False, server_side_only=True)
        ordinary_host = mock.Mock(server_side_verification=False, notes="")
        with mock.patch("rcr.client.worker.detect_host", return_value=ordinary_host):
            toolchain = worker.pull_toolchain()
        self.assertIsNone(toolchain)
        self.assertTrue(worker.server_side_only)

    def test_server_side_only_submits_without_local_compilation(self) -> None:
        client = _FakeClient({
            "verified": True,
            "score": 100,
            "exact": True,
            "status": "matched",
        })
        worker = RemoteMatchingWorker(
            client, "mcpe0132_ax86", max_attempts=1, verbose=False,
            server_side_only=True)
        worker._agent = _FakeAgent()
        function = FunctionInfo(
            addr="001fb8c0",
            name="sub_001fb8c0",
            size=12,
            status="unmatched",
            score=0,
        )
        with mock.patch.object(
                worker,
                "_compile_locally",
                side_effect=AssertionError("must not compile locally"),
        ), mock.patch.object(worker, "_cache_source", return_value=None):
            outcome = worker._work_function(function)
        self.assertEqual(outcome, "matched")
        self.assertEqual(len(client.submissions), 1)
        self.assertEqual(client.submissions[0][0], "001fb8c0")

    def test_server_score_and_improvement_are_reported(self) -> None:
        client = _FakeClient({
            "verified": True,
            "score": 65,
            "reason": "partial",
            "status": "partial",
        })
        worker = RemoteMatchingWorker(
            client, "mcpe0132_ax86", max_attempts=1, verbose=True)
        worker._agent = _FakeAgent()
        function = FunctionInfo(
            addr="001fb8c0",
            name="sub_001fb8c0",
            size=12,
            status="unmatched",
            score=0,
        )
        output = io.StringIO()
        with mock.patch.object(worker, "_compile_locally", return_value=(True, "")), \
                mock.patch.object(worker, "_cache_source", return_value=None), \
                contextlib.redirect_stdout(output):
            outcome = worker._work_function(function)
        text = output.getvalue()
        self.assertEqual(outcome, "partial")
        self.assertIn("starting server score 0%", text)
        self.assertIn("server score 65% (partial)", text)
        self.assertIn("improvement +65%", text)
        self.assertIn("0% -> 65% (+65%)", text)

    def test_compile_failure_still_shows_score_and_no_improvement(self) -> None:
        client = _FakeClient()
        worker = RemoteMatchingWorker(
            client, "mcpe0132_ax86", max_attempts=1, verbose=True)
        worker._agent = _FakeAgent()
        function = FunctionInfo(
            addr="001fb8c0",
            name="sub_001fb8c0",
            size=12,
            status="unmatched",
            score=0,
        )
        output = io.StringIO()
        with mock.patch.object(
            worker,
            "_compile_locally",
            return_value=(False, "error: expected ';'"),
        ), contextlib.redirect_stdout(output):
            outcome = worker._work_function(function)
        text = output.getvalue()
        self.assertEqual(outcome, "failed")
        self.assertIn("local compile failed", text)
        self.assertIn("error: expected ';'", text)
        self.assertIn("0% -> 0% (+0%)", text)
        self.assertIn("no improvement", text)

    def test_compiler_error_is_not_hidden_behind_an_earlier_warning(self) -> None:
        client = _FakeClient()
        worker = RemoteMatchingWorker(
            client, "mcpe0132_ax86", max_attempts=1, verbose=True)
        worker._agent = _FakeAgent()
        function = FunctionInfo(
            addr="001fb8c0",
            name="sub_001fb8c0",
            size=12,
            status="unmatched",
            score=0,
        )
        output = io.StringIO()
        with mock.patch.object(
            worker,
            "_compile_locally",
            return_value=(
                False,
                "candidate.cpp:1: warning: harmless warning\n"
                "candidate.cpp:4: error: 'FILE' was not declared",
            ),
        ), contextlib.redirect_stdout(output):
            outcome = worker._work_function(function)
        text = output.getvalue()
        self.assertEqual(outcome, "failed")
        self.assertIn("'FILE' was not declared", text)
        self.assertNotIn("    harmless warning", text)

    def test_zero_score_is_reported_as_a_warning(self) -> None:
        client = _FakeClient()
        worker = RemoteMatchingWorker(
            client, "mcpe0132_ax86", max_attempts=1, verbose=True)
        worker._agent = _FakeAgent()
        function = FunctionInfo(
            addr="001fb8c0",
            name="sub_001fb8c0",
            size=12,
            status="unmatched",
            score=0,
        )
        output = io.StringIO()
        with mock.patch.object(worker, "_compile_locally", return_value=(True, "")), \
                mock.patch.object(worker, "_cache_source", return_value=None), \
                contextlib.redirect_stdout(output):
            outcome = worker._work_function(function)
        self.assertEqual(outcome, "failed")
        self.assertIn("0% is not progress", output.getvalue())

    def test_inline_assembly_is_rejected_before_local_compile(self) -> None:
        client = _FakeClient()
        worker = RemoteMatchingWorker(
            client, "mcpe0132_ax86", max_attempts=1, verbose=True)
        agent = mock.Mock()
        agent._call_llm.return_value = "candidate"
        agent._parse_llm_response.return_value = [{
            "number": 1,
            "code": "void f() { __asm__(\"nop\"); }",
            "explanation": "unsafe",
        }]
        agent._validate_source.return_value = (
            False, "Forbidden pattern: __asm")
        worker._agent = agent
        function = FunctionInfo(
            addr="001fb8c0",
            name="sub_001fb8c0",
            size=12,
            status="unmatched",
            score=0,
        )
        output = io.StringIO()
        with mock.patch.object(worker, "_compile_locally") as compile_source, \
                contextlib.redirect_stdout(output):
            outcome = worker._work_function(function)
        self.assertEqual(outcome, "failed")
        compile_source.assert_not_called()
        self.assertIn("rejected: Forbidden pattern: __asm", output.getvalue())

    def test_unreachable_only_candidate_is_rejected_before_submission(self) -> None:
        client = _FakeClient()
        worker = RemoteMatchingWorker(
            client, "mcpe0132_ax86", max_attempts=1, verbose=True)
        agent = mock.Mock()
        agent._call_llm.return_value = "candidate"
        agent._parse_llm_response.return_value = [{
            "number": 1,
            "code": "void sub_001fb8c0(void) { __builtin_unreachable(); }",
            "explanation": "unreachable",
        }]
        agent._validate_source.return_value = (True, "")
        worker._agent = agent
        function = FunctionInfo(
            addr="001fb8c0",
            name="sub_001fb8c0",
            size=12,
            status="unmatched",
            score=0,
        )
        output = io.StringIO()
        with mock.patch.object(worker, "_compile_locally") as compile_source, \
                contextlib.redirect_stdout(output):
            outcome = worker._work_function(function)
        self.assertEqual(outcome, "failed")
        compile_source.assert_not_called()
        self.assertEqual(client.submissions, [])
        self.assertIn("__builtin_unreachable", output.getvalue())

    def test_remote_prompt_forbids_inline_assembly(self) -> None:
        worker = RemoteMatchingWorker(
            _FakeClient(), "mcpe0132_ax86", verbose=False)
        prompt = worker._prompt(
            {"addr": "001fb8c0", "name": "sub_001fb8c0", "size": 12},
            {"pseudo": "void f();", "asm": "ret", "src": ""},
            [],
        )
        self.assertIn("Do not use inline assembly", prompt)
        self.assertIn("server rejects", prompt)
        self.assertIn("__attribute__((regparm(3)))", prompt)
        self.assertIn("position-independent code", prompt)
        self.assertIn("Preserve every register-carried parameter", prompt)
        self.assertIn("compiler-generated PC-relative thunk", prompt)
        self.assertIn("Preserve every semantic call and every argument", prompt)
        self.assertIn("Treat the current source as a baseline", prompt)
        self.assertIn("For an ordinary function, put a GCC function attribute before the function", prompt)
        self.assertIn("A constructor or", prompt)
        self.assertIn("Class::~Class() __attribute__((regparm(3)))", prompt)
        self.assertIn("`strerror` is a normal library function", prompt)

    def test_server_exact_result_is_authoritative(self) -> None:
        client = _FakeClient({
            "verified": True,
            "exact": True,
            "score": 100,
            "reason": "exact",
            "status": "matched",
        })
        worker = RemoteMatchingWorker(
            client, "mcpe0132_ax86", max_attempts=1, verbose=False)
        worker._agent = _FakeAgent()
        function = FunctionInfo(
            addr="001fb8c0",
            name="sub_001fb8c0",
            size=12,
            status="unmatched",
            score=0,
        )
        with mock.patch.object(worker, "_compile_locally", return_value=(True, "")), \
                mock.patch.object(worker, "_cache_source", return_value=None):
            outcome = worker._work_function(function)
        self.assertEqual(outcome, "matched")
        self.assertEqual(worker.result.submitted, 1)
        self.assertEqual(worker.result.server_validated, 1)

    def test_unverified_server_response_cannot_mark_a_match(self) -> None:
        client = _FakeClient({
            "verified": False,
            "exact": True,
            "score": 100,
            "status": "matched",
            "error": "verification crashed",
        })
        worker = RemoteMatchingWorker(
            client, "mcpe0132_ax86", max_attempts=1, verbose=False)
        worker._agent = _FakeAgent()
        function = FunctionInfo(
            addr="001fb8c0",
            name="sub_001fb8c0",
            size=12,
            status="unmatched",
            score=0,
        )
        with mock.patch.object(worker, "_compile_locally", return_value=(True, "")), \
                mock.patch.object(worker, "_cache_source", return_value=None):
            outcome = worker._work_function(function)
        self.assertEqual(outcome, "failed")
        self.assertEqual(worker.result.submitted, 1)
        self.assertEqual(worker.result.server_validated, 0)
        self.assertEqual(worker.result.submit_errors, 1)


if __name__ == "__main__":
    unittest.main()

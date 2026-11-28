"""Tests for native ``rcr://`` work links."""

from __future__ import annotations

import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from rcr.client import main as client_main
from rcr.client.main import MatchingClient, resolve_server_url, translate_protocol_argv
from rcr.client.protocol_registration import (
    _macos_info_plist,
    _register_linux_protocol,
    _register_macos_protocol,
    _register_windows_protocol,
    windows_command_line,
)
from rcr.work_protocol import (
    build_work_link,
    normalize_address,
    parse_work_link,
)


class WorkProtocolTests(unittest.TestCase):
    def test_builds_and_parses_a_targeted_work_link(self) -> None:
        link = build_work_link(
            "mcpe0132_ax86",
            "001FF100",
            server="https://matching.example.test",
            verify_ssl=True,
        )
        self.assertTrue(link.startswith("rcr://work?"))
        launch = parse_work_link(link)
        self.assertEqual(launch.project, "mcpe0132_ax86")
        self.assertEqual(launch.address, "001ff100")
        self.assertEqual(launch.server, "https://matching.example.test")
        self.assertTrue(launch.verify_ssl)

    def test_project_link_does_not_invent_an_address(self) -> None:
        launch = parse_work_link(build_work_link("mcpe0132_ax86"))
        self.assertEqual(launch.project, "mcpe0132_ax86")
        self.assertEqual(launch.address, "")

    def test_rejects_invalid_addresses_and_unsafe_servers(self) -> None:
        with self.assertRaises(ValueError):
            normalize_address("not-random")
        with self.assertRaises(ValueError):
            normalize_address("001fd4c")
        with self.assertRaises(ValueError):
            build_work_link(
                "mcpe0132_ax86", server="http://matching.example.test")
        with self.assertRaises(ValueError):
            build_work_link(
                "mcpe0132_ax86",
                server="https://matching.example.test",
                verify_ssl=False,
            )
        with self.assertRaises(ValueError):
            parse_work_link(
                "rcr://work?project=mcpe0132_ax86"
                "&server=https%3A%2F%2Fmatching.example.test"
                "&verify_ssl=false")

    def test_loopback_http_is_allowed(self) -> None:
        link = build_work_link(
            "mcpe0132_ax86",
            server="http://127.0.0.1:8766",
        )
        launch = parse_work_link(link)
        self.assertEqual(launch.server, "http://127.0.0.1:8766")

    def test_translates_protocol_url_to_the_existing_work_command(self) -> None:
        translated = translate_protocol_argv([
            "rcr://work?project=mcpe0132_ax86&addr=001ff100"
            "&server=https%3A%2F%2Fmatching.example.test"
            "&verify_ssl=true",
        ], configured_server="https://matching.example.test")
        self.assertEqual(translated, [
            "--server", "https://matching.example.test",
            "--verify-ssl",
            "work", "mcpe0132_ax86",
            "--addr", "001ff100",
        ])
        self.assertIsNone(translate_protocol_argv(["work", "demo"]))

    def test_protocol_link_cannot_redirect_the_worker_to_another_origin(self) -> None:
        translated = translate_protocol_argv([
            "rcr://work?project=mcpe0132_ax86"
            "&server=https%3A%2F%2Fattacker.example",
        ], configured_server="https://matching.example.test")
        self.assertEqual(translated, [
            "--server", "https://matching.example.test",
            "--verify-ssl",
            "work", "mcpe0132_ax86",
        ])
        self.assertNotIn("attacker.example", " ".join(translated))

    def test_effective_remote_server_always_uses_tls_verification(self) -> None:
        translated = translate_protocol_argv([
            "rcr://work?project=mcpe0132_ax86",
        ], configured_server="https://matching.example.test")
        self.assertEqual(translated, [
            "--server", "https://matching.example.test",
            "--verify-ssl",
            "work", "mcpe0132_ax86",
        ])

    def test_project_only_link_dispatches_whole_project_work(self) -> None:
        translated = translate_protocol_argv([
            "rcr://work?project=mcpe0132_ax86",
        ], configured_server="http://127.0.0.1:8766")
        self.assertEqual(translated, [
            "--server", "http://127.0.0.1:8766",
            "work", "mcpe0132_ax86",
        ])

    def test_saved_token_is_not_loaded_for_another_server_origin(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            config = Path(temporary) / "client_config.json"
            config.write_text(json.dumps({
                "worker_id": "saved-worker",
                "token": "saved-token",
                "server_url": "https://matching.example.test",
                "name": "Saved worker",
            }), encoding="utf-8")
            with mock.patch("rcr.client.main.CONFIG_FILE", config):
                trusted = MatchingClient("https://matching.example.test")
                self.assertTrue(trusted.load_config())
                self.assertEqual(trusted.worker.token, "saved-token")

                attacker = MatchingClient("https://attacker.example")
                self.assertFalse(attacker.load_config())
                self.assertIsNone(attacker.worker)

    def test_effective_server_rejects_remote_plain_http(self) -> None:
        with mock.patch.dict(
                os.environ,
                {"RCR_SERVER": "http://matching.example.test"},
                clear=True):
            with self.assertRaises(ValueError):
                resolve_server_url()

    def test_windows_protocol_command_uses_an_argument_vector(self) -> None:
        command = windows_command_line([
            r"C:\Program Files\RCR\rcr-client.exe",
        ])
        self.assertIn('"%1"', command)
        self.assertNotIn("&", command)

    def test_linux_registration_is_per_user_and_reports_failure(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            home = Path(temporary)
            with mock.patch("pathlib.Path.home", return_value=home), \
                    mock.patch(
                        "rcr.client.protocol_registration.shutil.which",
                        return_value=None):
                with self.assertRaises(RuntimeError):
                    _register_linux_protocol(["/tmp/rcr-client"])

            desktop = home / ".local" / "share" / "applications" / "rcr.desktop"
            self.assertTrue(desktop.is_file())
            content = desktop.read_text(encoding="utf-8")
            self.assertIn("MimeType=x-scheme-handler/rcr;", content)
            self.assertIn("Exec=", content)

    def test_macos_bundle_declares_the_rcr_scheme(self) -> None:
        plist = _macos_info_plist()
        self.assertIn("CFBundleURLTypes", plist)
        self.assertIn("<string>rcr</string>", plist)

    def test_windows_registration_is_scoped_to_the_current_user(self) -> None:
        writes = []

        class FakeKey:
            def __init__(self, path: str) -> None:
                self.path = path

            def __enter__(self):
                return self

            def __exit__(self, *_args) -> None:
                return None

        def create_key(hive, path, _access, _flags):
            self.assertEqual(hive, "current-user")
            return FakeKey(path)

        def set_value(key, name, _reserved, _kind, value):
            writes.append((key.path, name, value))

        fake_winreg = SimpleNamespace(
            HKEY_CURRENT_USER="current-user",
            KEY_WRITE=1,
            REG_SZ=1,
            CreateKeyEx=create_key,
            SetValueEx=set_value,
        )
        with mock.patch.dict(sys.modules, {"winreg": fake_winreg}), \
                mock.patch(
                    "rcr.client.protocol_registration."
                    "_notify_windows_association_change") as notify:
            registered = _register_windows_protocol([
                r"C:\Program Files\RCR\rcr-client.exe",
            ])

        self.assertEqual(registered, r"Software\Classes\rcr")
        self.assertIn(
            (r"Software\Classes\rcr", "URL Protocol", ""), writes)
        command_writes = [row for row in writes if row[0].endswith("command")]
        self.assertEqual(len(command_writes), 1)
        self.assertIn('"%1"', command_writes[0][2])
        notify.assert_called_once_with()

    def test_browser_launch_uses_a_user_gesture_and_keeps_a_fallback(self) -> None:
        repository = Path(__file__).resolve().parents[1]
        script = (repository / "rcr" / "web" / "static" / "app.js").read_text(
            encoding="utf-8")
        self.assertIn('contributionForm.addEventListener("submit"', script)
        self.assertIn("event.preventDefault()", script)
        self.assertIn(
            "launchProtocol(protocolUrlFor(project, address))", script)
        self.assertIn("window.requestAnimationFrame", script)
        self.assertIn("data-protocol-launch", script)
        self.assertNotIn('workQuery.set("server"', script)

    def test_macos_registration_reports_a_missing_helper(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            home = Path(temporary)
            with mock.patch("pathlib.Path.home", return_value=home), \
                    mock.patch("pathlib.Path.is_file", return_value=False):
                with self.assertRaises(RuntimeError) as caught:
                    _register_macos_protocol(["python", "-m", "rcr.client"])

        self.assertIn("LaunchServices registration command is unavailable",
                      str(caught.exception))

    def test_setup_reports_protocol_registration_failure(self) -> None:
        class FakeClient:
            server_url = "https://matching.example.test"
            verify_ssl = True
            worker = SimpleNamespace(
                worker_id="worker-one",
                name="Worker One",
                username="Worker One",
                username_chosen=True,
                verify_ssl=True,
            )

            def load_config(self) -> bool:
                return True

            def set_verify_ssl(self, value: bool) -> None:
                self.verify_ssl = value

            def heartbeat(self) -> bool:
                return True

            def _save_config(self) -> None:
                return None

        args = SimpleNamespace(
            server="https://matching.example.test",
            verify_ssl=None,
        )
        with mock.patch(
                "rcr.client.main.MatchingClient", return_value=FakeClient()), \
                mock.patch.object(
                    client_main, "ensure_client_identity", create=True), \
                mock.patch.object(sys, "frozen", True, create=True), \
                mock.patch(
                    "rcr.client.protocol_registration.register_protocol",
                    side_effect=RuntimeError("helper failed")), \
                mock.patch("rcr.workflow.config.interactive_setup"), \
                mock.patch("sys.stdout", new_callable=io.StringIO) as output:
            result = client_main.cmd_setup(args)

        self.assertEqual(result, 0)
        self.assertIn(
            "Warning: could not register the rcr:// protocol handler: "
            "helper failed",
            output.getvalue(),
        )


if __name__ == "__main__":
    unittest.main()

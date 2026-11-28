"""Register the native client as the local ``rcr://`` URL handler.

Registration is deliberately local to the current user.  It never changes a
machine-wide system setting and never gives the portal permission to execute
anything: the browser asks the operating system to open the already-installed
native client, which then starts normal matching work.
"""

from __future__ import annotations

import os
import shlex
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Optional, Sequence


PROTOCOL_NAME = "rcr"
PROTOCOL_DESCRIPTION = "URL:RCR Matching Client"


def protocol_command() -> list[str]:
    """Return the command that receives a protocol URL as its first argument."""
    executable = str(Path(sys.executable).resolve())
    if getattr(sys, "frozen", False):
        return [executable]
    return [executable, "-m", "rcr.client"]


def windows_command_line(command: Sequence[str]) -> str:
    """Format a Windows URL-handler command without invoking a shell."""
    executable = " ".join(
        subprocess.list2cmdline([value]) for value in command)
    # Quote the protocol URL explicitly.  Query strings contain ``&``, which
    # would otherwise be interpreted as a command separator by cmd.exe.
    return f'{executable} "%1"'


def _notify_windows_association_change() -> None:
    """Tell Windows that URL-protocol associations changed.

    Chrome and other long-running browsers can cache protocol associations.
    Without this notification, a handler registered after the browser started
    can appear to be missing until the browser is restarted.
    """
    import ctypes
    from ctypes import wintypes

    shell32 = ctypes.WinDLL("shell32", use_last_error=True)
    shell32.SHChangeNotify.argtypes = [
        wintypes.DWORD,
        wintypes.UINT,
        ctypes.c_void_p,
        ctypes.c_void_p,
    ]
    shell32.SHChangeNotify.restype = None
    shcne_assoc_changed = 0x08000000
    shcnf_idlist = 0x0000
    shell32.SHChangeNotify(shcne_assoc_changed, shcnf_idlist, None, None)


def _register_windows_protocol(command: Sequence[str]) -> str:
    import winreg

    key_path = rf"Software\Classes\{PROTOCOL_NAME}"
    with winreg.CreateKeyEx(
            winreg.HKEY_CURRENT_USER,
            key_path,
            0,
            winreg.KEY_WRITE) as protocol_key:
        winreg.SetValueEx(
            protocol_key, "", 0, winreg.REG_SZ, PROTOCOL_DESCRIPTION)
        # The presence of this empty value marks the key as a URL protocol.
        winreg.SetValueEx(protocol_key, "URL Protocol", 0, winreg.REG_SZ, "")
        winreg.SetValueEx(
            protocol_key,
            "DefaultIcon",
            0,
            winreg.REG_SZ,
            f'"{command[0]}",0',
        )
    with winreg.CreateKeyEx(
            winreg.HKEY_CURRENT_USER,
            rf"{key_path}\shell\open\command",
            0,
            winreg.KEY_WRITE) as command_key:
        winreg.SetValueEx(
            command_key, "", 0, winreg.REG_SZ,
            windows_command_line(command))
    _notify_windows_association_change()
    return key_path


def _desktop_exec(command: Sequence[str]) -> str:
    def quote(value: str) -> str:
        return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'

    return " ".join(quote(value) for value in command) + " %u"


def _run_optional(command: Sequence[str], *, required: bool = False) -> bool:
    """Run a registration helper and report whether it succeeded."""
    executable = shutil.which(command[0])
    if not executable:
        if required:
            raise RuntimeError(
                f"required protocol-registration command is unavailable: "
                f"{command[0]}")
        return False
    try:
        subprocess.run(
            [executable, *command[1:]],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=15,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        if required:
            raise RuntimeError(
                f"protocol-registration command failed: {command[0]}") from exc
        return False
    return True


def _register_linux_protocol(command: Sequence[str]) -> str:
    applications = Path.home() / ".local" / "share" / "applications"
    applications.mkdir(parents=True, exist_ok=True)
    desktop_path = applications / "rcr.desktop"
    desktop_path.write_text(
        "[Desktop Entry]\n"
        "Type=Application\n"
        "Name=RCR Matching Client\n"
        "Comment=Start RCR matching work\n"
        "NoDisplay=true\n"
        "Terminal=true\n"
        "Categories=Utility;\n"
        "MimeType=x-scheme-handler/rcr;\n"
        f"Exec={_desktop_exec(command)}\n",
        encoding="utf-8",
    )
    _run_optional(["update-desktop-database", str(applications)])
    _run_optional([
        "xdg-mime", "default", desktop_path.name,
        "x-scheme-handler/rcr",
    ], required=True)
    try:
        result = subprocess.run(
            [
                shutil.which("xdg-mime") or "xdg-mime",
                "query", "default", "x-scheme-handler/rcr",
            ],
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=15,
        )
        selected = Path(result.stdout.strip()).name
    except (OSError, subprocess.SubprocessError) as exc:
        raise RuntimeError(
            "could not verify the x-scheme-handler/rcr association") from exc
    if selected != desktop_path.name:
        raise RuntimeError(
            "the x-scheme-handler/rcr association was not registered")
    return str(desktop_path)


def _macos_info_plist() -> str:
    return """<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleExecutable</key>
  <string>RCR Client</string>
  <key>CFBundleIdentifier</key>
  <string>com.rcr.matching.client</string>
  <key>CFBundleName</key>
  <string>RCR Client</string>
  <key>CFBundlePackageType</key>
  <string>APPL</string>
  <key>CFBundleShortVersionString</key>
  <string>1.0</string>
  <key>CFBundleVersion</key>
  <string>1.0</string>
  <key>CFBundleURLTypes</key>
  <array>
    <dict>
      <key>CFBundleTypeRole</key>
      <string>Viewer</string>
      <key>CFBundleURLName</key>
      <string>com.rcr.matching.work</string>
      <key>CFBundleURLSchemes</key>
      <array>
        <string>rcr</string>
      </array>
    </dict>
  </array>
</dict>
</plist>
"""


def _register_macos_protocol(command: Sequence[str]) -> str:
    app_path = Path.home() / "Applications" / "RCR Client.app"
    contents = app_path / "Contents"
    executable_dir = contents / "MacOS"
    executable_dir.mkdir(parents=True, exist_ok=True)
    executable_path = executable_dir / "RCR Client"

    if len(command) == 1:
        executable_path.unlink(missing_ok=True)
        executable_path.symlink_to(Path(command[0]).resolve())
    else:
        repository_root = Path(__file__).resolve().parents[2]
        script = (
            "#!/bin/sh\n"
            f"export PYTHONPATH={shlex.quote(str(repository_root))}"
            "${PYTHONPATH:+:$PYTHONPATH}\n"
            f"exec {shlex.join(command)} \"$@\"\n"
        )
        executable_path.write_text(script, encoding="utf-8")
        executable_path.chmod(0o755)

    (contents / "Info.plist").write_text(
        _macos_info_plist(), encoding="utf-8")
    lsregister = Path(
        "/System/Library/Frameworks/CoreServices.framework/Frameworks/"
        "LaunchServices.framework/Support/lsregister")
    if not lsregister.is_file():
        raise RuntimeError(
            "macOS LaunchServices registration command is unavailable")
    _run_optional([str(lsregister), "-f", str(app_path)], required=True)
    return str(app_path)


def register_protocol(command: Optional[Sequence[str]] = None) -> str:
    """Register ``rcr://`` for the current user and return the created path."""
    selected = list(command or protocol_command())
    if not selected:
        raise ValueError("the RCR protocol handler command is empty")
    if os.name == "nt":
        return _register_windows_protocol(selected)
    if sys.platform.startswith("linux"):
        return _register_linux_protocol(selected)
    if sys.platform == "darwin":
        return _register_macos_protocol(selected)
    raise RuntimeError(
        f"automatic rcr:// registration is not supported on {sys.platform}")

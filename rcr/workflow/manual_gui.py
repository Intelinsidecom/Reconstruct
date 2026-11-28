"""Cross-platform Tk window for human function work.

Tk is in the Python standard library and runs on Windows, macOS and Linux,
so this command needs no extra GUI dependency.  Verification and work-queue
requests run in worker threads because they may take a few seconds; all Tk
updates happen back on the main thread.
"""
from __future__ import annotations

import os
import queue as queue_lib
import re
import threading
import tkinter as tk
from dataclasses import dataclass
from tkinter import messagebox, ttk
from tkinter.scrolledtext import ScrolledText
from typing import Any, Callable

from .. import store
from ..util import out_dir
from . import manual
from .manual_queue import ManualWorkQueue, WorkItem
from .match import check_function_detailed, submit_function


@dataclass
class SwitchTo:
    """A queued action finished by selecting another function."""

    item: WorkItem


def _read_only(parent: tk.Widget, text: str, height: int = 16) -> ScrolledText:
    widget = ScrolledText(parent, height=height, wrap="none")
    widget.insert("1.0", text)
    widget.configure(state="disabled")
    return widget


def _set_text(widget: ScrolledText, text: str) -> None:
    widget.configure(state="normal")
    widget.delete("1.0", "end")
    widget.insert("1.0", text)
    widget.configure(state="disabled")


_DIAGNOSTIC_RE = re.compile(
    r"(?im)(?:(?:^|[:\s])(?:fatal\s+)?error(?:\s+[A-Z]\d+)?\s*:|"
    r"undefined reference to)")


def _diagnostic_excerpt(output: str, limit: int = 12) -> str:
    """Return the part of compiler output a human needs to see first."""
    lines = [line.rstrip() for line in
             str(output or "").replace("\r\n", "\n").splitlines()]
    start = next((index for index, line in enumerate(lines)
                  if _DIAGNOSTIC_RE.search(line)), None)
    if start is None:
        return "\n".join([line for line in lines if line.strip()][:limit])
    # GCC prints an "In function ..." line immediately before the error; it
    # is useful context rather than noise.
    if start > 0 and "In function" in lines[start - 1]:
        start -= 1
    return "\n".join(
        line for line in lines[start:start + limit] if line.strip())


def _compiler_diagnostics(result: dict[str, Any]) -> str:
    """Find a compiler diagnostic, including multi-candidate results."""
    output = str(result.get("compiler_output") or "")
    candidate = str(result.get("failed_candidate") or "")
    if not output.strip():
        for attempt in result.get("candidate_attempts") or []:
            if not isinstance(attempt, dict):
                continue
            if attempt.get("reason") != "compile_failed":
                continue
            text = str(attempt.get("compiler_output") or "")
            if text.strip():
                output = text
                candidate = str(attempt.get("candidate") or "")
                break
    if not output.strip():
        return ""
    excerpt = _diagnostic_excerpt(output)
    if not excerpt:
        return ""
    if candidate:
        return "[%s]\n%s" % (candidate, excerpt)
    return excerpt


def _compile_error_text(result: Any) -> str:
    """Turn a generic compiler failure into an actionable message."""
    if not isinstance(result, dict):
        return ""
    error = str(result.get("error") or "")
    reason = str(result.get("reason") or "").lower()
    looks_like_compile_failure = (
        reason == "compile_failed" or
        "all_candidates_failed" in error.lower() or
        "compiler returned" in error.lower())
    if not looks_like_compile_failure:
        return ""
    parts: list[str] = []
    if error:
        parts.append("error: %s" % error)
    diagnostics = _compiler_diagnostics(result)
    if diagnostics:
        parts.append("compiler diagnostics:\n%s" % diagnostics)
    else:
        parts.append("compiler diagnostics: (no compiler message captured)")
    return "\n\n".join(parts)


def _result_error_text(result: Any) -> str:
    """The text to show in the compile/verification popup.

    The server's submit response reports ``reason=compile_failed`` through
    ``candidate_attempts`` and may have no top-level ``error`` at all, so a
    compile failure must be recognized even without that field.
    """
    if not isinstance(result, dict):
        return ""
    error = result.get("error")
    if not error and result.get("reason") != "compile_failed":
        return ""
    return _compile_error_text(result) or str(error or "compilation failed")


def _error_status_text(result: Any) -> str:
    """A short status-bar line, preferring the real compiler diagnostic."""
    if not isinstance(result, dict):
        return "Failed: %s" % result
    diagnostics = _compiler_diagnostics(result)
    for line in diagnostics.splitlines():
        if _DIAGNOSTIC_RE.search(line):
            return "Failed: %s" % line.strip()
    return "Failed: %s" % (result.get("error") or "verification problem")


def _format_result(result: Any) -> str:
    if not isinstance(result, dict):
        return str(result)
    lines = [
        "score:  %s" % result.get("score", 0),
        "reason: %s" % result.get("reason", ""),
    ]
    error_text = _compile_error_text(result)
    if error_text:
        lines.extend(("", error_text))
    elif result.get("error"):
        lines.extend(("", "error: %s" % result["error"]))
    for key in ("exact", "flags", "build", "lang", "compiler", "expected_name",
                "reloc_source", "candidate_size", "differences"):
        if result.get(key) not in (None, ""):
            lines.append("%s: %s" % (key, result[key]))
    if result.get("compiler_output"):
        lines.extend(("", "compiler output (full):",
                      str(result["compiler_output"])[:3000]))
    if result.get("status"):
        lines.append("status: %s" % result["status"])
    diff = str(result.get("asm_diff", "") or "")
    if diff:
        lines.append("")
        lines.append("assembly diff (first 120 lines):")
        lines.extend(diff.splitlines()[:120])
    return "\n".join(lines)


class ManualWindow:
    """The editable body sits beside read-only evidence."""

    def __init__(self, root: tk.Tk, work: ManualWorkQueue, item: WorkItem,
                 session: manual.ManualSession, info: dict[str, str]) -> None:
        self.root = root
        self.work = work
        self.work_item = item
        self.session = session
        self.info = info
        self.conn = store.connect(session.client)
        self.results_queue: queue_lib.Queue[tuple[str, Any]] = queue_lib.Queue()
        self.busy = False
        self.initial_body = session.body
        self.initial_flags = session.flags
        self.attempted = {item.addr}
        self.buttons: list[tk.Widget] = []

        root.title("rcr manual - %s %s" % (session.client, session.addr))
        root.columnconfigure(0, weight=1)
        root.rowconfigure(1, weight=1)
        self._build_widgets()
        self._refresh_status_note()

    def _build_widgets(self) -> None:
        head = ttk.Frame(self.root, padding=(10, 8, 10, 4))
        head.grid(row=0, column=0, sticky="ew")
        head.columnconfigure(1, weight=1)
        ttk.Label(head, text="Function", font=("TkDefaultFont", 11, "bold")).grid(
            row=0, column=0, sticky="w")
        self.addr_label = ttk.Label(
            head, text="%s  %s" % (self.session.client, self.session.addr))
        self.addr_label.grid(row=0, column=1, sticky="w", padx=(8, 0))
        ttk.Label(head, text="Locked signature:").grid(row=1, column=0, sticky="w")
        self.signature_entry = ttk.Entry(head)
        self._set_signature(self.session.signature)
        self.signature_entry.grid(row=1, column=1, sticky="ew",
                                  padx=(8, 0), pady=(2, 0))
        ttk.Label(
            head,
            text="Only the function body and the roc-flags note are editable. "
                 "Names, the signature, includes, metadata and helpers are locked.",
            foreground="#7a4b00",
        ).grid(row=2, column=0, columnspan=2, sticky="w", pady=(6, 0))

        self.book = ttk.Notebook(self.root)
        self.book.grid(row=1, column=0, sticky="nsew", padx=10, pady=6)

        self.cpp_tab = ttk.Frame(self.book)
        self.book.add(self.cpp_tab, text="C++ (editable body)")
        self.cpp_tab.columnconfigure(0, weight=1)
        self.cpp_tab.rowconfigure(1, weight=1)
        ttk.Label(self.cpp_tab,
                  text="Function body (the outer braces are kept for you):").grid(
            row=0, column=0, sticky="w")
        self.body_text = ScrolledText(self.cpp_tab, height=24, wrap="none")
        self.body_text.insert("1.0", self.session.body)
        self.body_text.configure(font="TkFixedFont")
        self.body_text.grid(row=1, column=0, sticky="nsew")

        flags = ttk.Frame(self.book)
        self.book.add(flags, text="Flags")
        flags.columnconfigure(1, weight=1)
        ttk.Label(flags, text="Compiler flags note (// roc-flags):").grid(
            row=0, column=0, sticky="w", pady=(8, 2))
        self.flags_var = tk.StringVar(value=self.session.flags)
        ttk.Entry(flags, textvariable=self.flags_var).grid(
            row=0, column=1, sticky="ew", pady=(8, 2))
        ttk.Label(flags, text="Trusted flags from the analysis database:").grid(
            row=1, column=0, sticky="w")
        self.trusted_text = _read_only(
            flags, self.session.trusted_flags or "(none recorded)", height=2)
        self.trusted_text.grid(row=1, column=1, sticky="ew")
        ttk.Label(
            flags,
            text="Verification always uses the trusted flags above. This note "
                 "is recorded with the candidate; it cannot select compiler options.",
        ).grid(row=2, column=0, columnspan=2, sticky="w", pady=(8, 0))
        ttk.Label(flags, text="Note for submit:").grid(
            row=3, column=0, sticky="w", pady=(10, 2))
        self.notes_var = tk.StringVar()
        ttk.Entry(flags, textvariable=self.notes_var).grid(
            row=3, column=1, sticky="ew", pady=(10, 2))

        asm = ttk.Frame(self.book)
        self.book.add(asm, text="Assembly (read only)")
        asm.columnconfigure(0, weight=1)
        asm.rowconfigure(0, weight=1)
        self.asm_text = _read_only(asm, self.info["asm"], 24)
        self.asm_text.grid(row=0, column=0, sticky="nsew")

        target = ttk.Frame(self.book)
        self.book.add(target, text="Calls / GOT")
        target.columnconfigure(0, weight=1)
        target.rowconfigure(0, weight=1)
        self.target_text = _read_only(
            target, self.info.get("target", "No decoded facts available."), 24)
        self.target_text.grid(row=0, column=0, sticky="nsew")

        names = ttk.Frame(self.book)
        self.book.add(names, text="Names, locals & info")
        names.columnconfigure(0, weight=1)
        names.rowconfigure(0, weight=1)
        self.info_text = _read_only(names, self.info["info"], 24)
        self.info_text.grid(row=0, column=0, sticky="nsew")

        pseudo = ttk.Frame(self.book)
        self.book.add(pseudo, text="Decompiled (read only)")
        pseudo.columnconfigure(0, weight=1)
        pseudo.rowconfigure(0, weight=1)
        self.pseudo_text = _read_only(pseudo, self.info["pseudo"], 24)
        self.pseudo_text.grid(row=0, column=0, sticky="nsew")

        self.results_tab = ttk.Frame(self.book)
        self.book.add(self.results_tab, text="Results")
        self.results_tab.columnconfigure(0, weight=1)
        self.results_tab.rowconfigure(0, weight=1)
        self.results_text = _read_only(
            self.results_tab, "Press Check to compile without saving, or "
            "Submit to save and record the result.", 24)
        self.results_text.grid(row=0, column=0, sticky="nsew")

        bottom = ttk.Frame(self.root, padding=(10, 2, 10, 8))
        bottom.grid(row=2, column=0, sticky="ew")
        bottom.columnconfigure(0, weight=1)
        self.status_var = tk.StringVar(value="Ready")
        ttk.Label(bottom, textvariable=self.status_var).grid(
            row=0, column=0, columnspan=7, sticky="w")

        ttk.Label(bottom, text="Address:").grid(row=1, column=0, sticky="w")
        self.addr_var = tk.StringVar()
        self.addr_entry = ttk.Entry(bottom, textvariable=self.addr_var, width=12)
        self.addr_entry.grid(row=1, column=1, sticky="w")
        self.open_button = ttk.Button(bottom, text="Open", command=self.on_open)
        self.random_button = ttk.Button(bottom, text="Random",
                                        command=self.on_random)
        self.next_button = ttk.Button(bottom, text="Next", command=self.on_next)
        self.check_button = ttk.Button(bottom, text="Check", command=self.on_check)
        self.submit_button = ttk.Button(bottom, text="Submit", command=self.on_submit)
        self.close_button = ttk.Button(bottom, text="Close", command=self.on_close)
        self.open_button.grid(row=1, column=2, padx=(4, 0))
        self.random_button.grid(row=1, column=3, padx=(4, 0))
        self.next_button.grid(row=1, column=4, padx=(4, 0))
        self.check_button.grid(row=1, column=5, padx=(12, 0))
        self.submit_button.grid(row=1, column=6, padx=(4, 0))
        self.close_button.grid(row=1, column=7, padx=(4, 0))
        self.buttons = [
            self.open_button, self.random_button, self.next_button,
            self.check_button, self.submit_button, self.close_button,
        ]
        self.root.protocol("WM_DELETE_WINDOW", self.on_close)
        self.root.bind("<Control-s>", lambda _event: self.on_submit())
        self.root.bind("<Command-s>", lambda _event: self.on_submit())

    # -- shared UI helpers -------------------------------------------------

    def _set_signature(self, signature: str) -> None:
        self.signature_entry.configure(state="normal")
        self.signature_entry.delete("0", "end")
        self.signature_entry.insert("0", signature or "(no signature found)")
        self.signature_entry.configure(state="readonly")

    def _refresh_status_note(self) -> None:
        note = self.work_item.note
        self.status_var.set("Opened %s from %s%s" % (
            self.work_item.addr, self.work_item.source,
            " (%s)" % note if note else ""))

    def _dirty(self) -> bool:
        return (self.body_text.get("1.0", "end-1c") != self.initial_body or
                self.flags_var.get() != self.initial_flags)

    def _discard_ok(self) -> bool:
        if not self._dirty():
            return True
        return bool(messagebox.askyesno(
            "Discard changes?",
            "Your edits to %s have not been submitted. Continue anyway?"
            % self.work_item.addr,
            parent=self.root))

    def _draft(self) -> str | None:
        body = self.body_text.get("1.0", "end-1c")
        try:
            return manual.build_candidate(
                self.session, body, self.flags_var.get(), self.conn)
        except manual.ManualEditError as exc:
            messagebox.showerror("Cannot use this draft", str(exc),
                                 parent=self.root)
            self.status_var.set("Rejected: %s" % exc)
            return None

    def _release_current(self) -> None:
        try:
            self.work.release(self.work_item)
        except Exception:
            pass

    def _start(self, label: str, action: Callable[[], Any]) -> None:
        if self.busy:
            return
        self.busy = True
        for button in self.buttons:
            button.configure(state="disabled")
        self.status_var.set(label)
        self.root.update_idletasks()

        def work() -> None:
            try:
                result = ("ok", action())
            except Exception as exc:  # reported on the UI thread
                result = ("error", exc)
            self.results_queue.put(result)

        threading.Thread(target=work, daemon=True).start()
        self.root.after(100, self._poll)

    def _poll(self) -> None:
        while True:
            try:
                kind, value = self.results_queue.get_nowait()
            except queue_lib.Empty:
                break
            self.busy = False
            for button in self.buttons:
                button.configure(state="normal")
            if kind == "error":
                self.status_var.set("Failed: %s" % value)
                messagebox.showerror("rcr", str(value), parent=self.root)
                continue
            if isinstance(value, SwitchTo):
                self._apply_switch(value.item)
                continue
            score = value.get("score", 0) if isinstance(value, dict) else ""
            error_text = _result_error_text(value)
            if error_text:
                self.status_var.set(_error_status_text(value))
            else:
                self.status_var.set("Done: score %s" % score)
            _set_text(self.results_text, _format_result(value))
            self.book.select(self.results_tab)
            if error_text:
                messagebox.showwarning("Verification problem", error_text,
                                       parent=self.root)
        if self.busy:
            self.root.after(100, self._poll)

    def _apply_switch(self, item: WorkItem) -> None:
        session = manual.load_session(
            self.session.client, item.addr, worker=self.work.worker,
            claim=False)
        info = manual.build_info(session)
        self.work_item = item
        self.session = session
        self.info = info
        self.attempted.add(item.addr)
        self.initial_body = session.body
        self.initial_flags = session.flags

        self.addr_label.configure(
            text="%s  %s" % (session.client, session.addr))
        self._set_signature(session.signature)
        self.body_text.delete("1.0", "end")
        self.body_text.insert("1.0", session.body)
        self.flags_var.set(session.flags)
        self.notes_var.set("")
        _set_text(self.trusted_text,
                  session.trusted_flags or "(none recorded)")
        _set_text(self.asm_text, info["asm"])
        _set_text(self.target_text, info.get("target", "No decoded facts available."))
        _set_text(self.info_text, info["info"])
        _set_text(self.pseudo_text, info["pseudo"])
        _set_text(self.results_text, "Opened %s from %s." % (
            item.addr, item.source))
        self.root.title("rcr manual - %s %s" % (session.client, session.addr))
        self._refresh_status_note()
        self.book.select(self.cpp_tab)

    # -- button handlers ---------------------------------------------------

    def on_next(self) -> None:
        if not self._discard_ok():
            return
        attempted = set(self.attempted)

        def action() -> SwitchTo:
            self._release_current()
            return SwitchTo(self.work.next(attempted))

        self._start("Getting next function...", action)

    def on_random(self) -> None:
        if not self._discard_ok():
            return
        attempted = set(self.attempted)

        def action() -> SwitchTo:
            self._release_current()
            return SwitchTo(self.work.random(attempted))

        self._start("Getting random function...", action)

    def on_open(self) -> None:
        from ..client.main import normalize_function_address

        raw = self.addr_var.get().strip()
        addr = normalize_function_address(raw)
        if not addr:
            messagebox.showerror(
                "Invalid address",
                "Enter exactly eight hexadecimal digits, e.g. 001fb8c0.",
                parent=self.root)
            return
        if addr == self.work_item.addr:
            self.status_var.set("Already open: %s" % addr)
            return
        if not self._discard_ok():
            return

        def action() -> SwitchTo:
            self._release_current()
            return SwitchTo(self.work.open(addr))

        self._start("Opening %s..." % addr, action)

    def on_check(self) -> None:
        source = self._draft()
        if source is None:
            return
        check_path = (out_dir(self.session.client) / "match" / "src"
                      / (".%s.manual-check.cpp" % self.session.addr))

        def action() -> dict:
            check_path.parent.mkdir(parents=True, exist_ok=True)
            check_path.write_text(source, encoding="utf-8")
            try:
                return check_function_detailed(
                    self.session.client, self.session.addr,
                    source_file=check_path, persist=False)
            finally:
                try:
                    check_path.unlink()
                except OSError:
                    pass

        self._start("Checking...", action)

    def on_submit(self) -> None:
        source = self._draft()
        if source is None:
            return
        path = self.session.source_path
        addr = self.session.addr
        notes = self.notes_var.get().strip() or "manual GUI"

        def action() -> dict:
            path.parent.mkdir(parents=True, exist_ok=True)
            temporary = path.with_name(path.name + ".manual.tmp")
            temporary.write_text(source, encoding="utf-8")
            os.replace(temporary, path)
            if self.work_item.source == "server" and self.work.remote:
                return self.work.remote.submit(addr, source, notes=notes)
            return submit_function(self.session.client, addr,
                                   source_file=path, model="human",
                                   notes=notes)

        self._start("Submitting...", action)

    def on_close(self) -> None:
        if self.busy:
            messagebox.showinfo("Still working",
                                "Wait for the current request to finish.",
                                parent=self.root)
            return
        if not self._discard_ok():
            return
        self._release_current()
        self.conn.close()
        self.root.destroy()


def open_manual_window(client: str, addr: str | None = None,
                       worker: str = "human", server: str = "",
                       verify_ssl: bool | None = None,
                       local_only: bool = False) -> int:
    """Open the GUI; return a process exit status for the CLI.

    With no ``addr``, the next function from the matching server is opened.
    """
    try:
        work = ManualWorkQueue(client, server=server, worker=worker,
                               verify_ssl=verify_ssl, local_only=local_only)
        item = work.open(addr) if addr else work.next()
        session = manual.load_session(client, item.addr, worker=worker,
                                      claim=False)
        info = manual.build_info(session)
    except Exception as exc:
        print("cannot open manual editor: %s" % exc, flush=True)
        return 2
    try:
        root = tk.Tk()
    except tk.TclError as exc:
        print("cannot open a GUI window on this display: %s" % exc, flush=True)
        work.release(item)
        print("The source is at %s; you can edit it and use "
              "'rcr workflow check' / 'rcr workflow submit'." % session.source_path,
              flush=True)
        return 2
    try:
        ManualWindow(root, work, item, session, info)
    except Exception as exc:
        root.destroy()
        work.release(item)
        print("cannot build the manual editor: %s" % exc, flush=True)
        return 2
    root.mainloop()
    return 0

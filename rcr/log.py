"""Progress reporting for the long steps.

Every step in this project that can take minutes says what it is
doing, how far it has got and how long it has taken.  A silent run is
indistinguishable from a hung one, and a hung one wastes an hour before
anyone notices.

The logger writes to stderr and to a log file under ``work/<client>/``,
so a run that was started in the background can be checked afterwards.
"""

from __future__ import annotations

import sys
import time
from pathlib import Path
from typing import Any, Callable, Optional


class Logger:
    """A progress logger that says what is happening and how long it took."""

    def __init__(self, path: Path | None = None, echo: bool = True,
                 quiet: bool = False) -> None:
        self.path = Path(path) if path else None
        self.echo = echo
        self.quiet = quiet
        self.started = time.time()
        self._handle = None
        if self.path is not None:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self._handle = open(self.path, "a", encoding="utf-8")

    # -- output -----------------------------------------------------------
    def log(self, message: str, level: str = "info") -> None:
        stamp = time.strftime("%H:%M:%S")
        elapsed = time.time() - self.started
        line = "[%s +%6.1fs] %-5s %s" % (stamp, elapsed, level, message)
        if self.echo and not self.quiet:
            print(line, file=sys.stderr, flush=True)
        if self._handle is not None:
            self._handle.write(line + "\n")
            self._handle.flush()

    def info(self, message: str) -> None:
        self.log(message, "info")

    def step(self, message: str) -> None:
        self.log(message, "step")

    def warn(self, message: str) -> None:
        self.log(message, "warn")

    def error(self, message: str) -> None:
        self.log(message, "error")

    # -- progress ---------------------------------------------------------
    def progress(self, label: str, done: int, total: int,
                 every: int = 1000, extra: str = "") -> None:
        """Report progress on a loop.

        The report is written to the log file every time, but printed
        only every ``every`` steps, so the console stays readable.
        """
        elapsed = time.time() - self.started
        message = "%s: %d/%d (%.0f%%)%s" % (
            label, done, total, (100.0 * done / total) if total else 100.0,
            (" " + extra) if extra else "")
        if self._handle is not None:
            self._handle.write("[%s +%6.1fs] prog  %s\n" % (
                time.strftime("%H:%M:%S"), elapsed, message))
            self._handle.flush()
        if self.echo and not self.quiet and (done % every == 0 or done == total):
            print("[%s +%6.1fs] prog  %s" % (
                time.strftime("%H:%M:%S"), elapsed, message),
                file=sys.stderr, flush=True)

    def done(self, label: str, seconds: float) -> None:
        self.log("%s took %.1fs" % (label, seconds), "done")

    def close(self) -> None:
        if self._handle is not None:
            self._handle.close()
            self._handle = None


def get_logger(client: str = "", path: Path | None = None,
               echo: bool = True) -> Logger:
    """A logger that writes into the client's work directory."""
    if path is None and client:
        from .util import client_dir
        path = client_dir(client) / "rcr.log"
    return Logger(path=path, echo=echo)


class Timer:
    """Report how long a block took, through a logger."""

    def __init__(self, logger: Logger, label: str) -> None:
        self.logger = logger
        self.label = label
        self.start = 0.0

    def __enter__(self) -> "Timer":
        self.start = time.time()
        self.logger.step("%s ..." % self.label)
        return self

    def __exit__(self, *exc: Any) -> None:
        elapsed = time.time() - self.start
        if exc[0] is None:
            self.logger.done(self.label, elapsed)
        else:
            self.logger.error("%s failed after %.1fs" % (self.label, elapsed))

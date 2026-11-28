"""Safe local process launcher for server-backed portal workers."""

from __future__ import annotations

import os
import subprocess
import sys
import threading
import time
import uuid
from collections import deque
from dataclasses import dataclass, field
from typing import Any, Optional

from ..util import WORKSPACE
from .catalog import Catalog, Project
from .preflight import matching_server_settings


@dataclass
class Job:
    """One local RCR worker process."""

    job_id: str
    project_id: str
    command: list[str]
    process: Optional[subprocess.Popen] = None
    started_at: float = field(default_factory=time.time)
    finished_at: float = 0.0
    exit_code: Optional[int] = None
    status: str = "starting"
    log: deque[str] = field(default_factory=lambda: deque(maxlen=1200))
    lock: threading.Lock = field(default_factory=threading.Lock)

    def as_dict(self, include_log: bool = False) -> dict[str, Any]:
        data = {
            "job_id": self.job_id,
            "project_id": self.project_id,
            "command": self.command,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "exit_code": self.exit_code,
            "status": self.status,
            "running": bool(self.process and self.process.poll() is None),
        }
        if include_log:
            with self.lock:
                data["log"] = list(self.log)
        return data


class JobManager:
    """Own local worker processes and their captured logs."""

    def __init__(self, catalog: Catalog) -> None:
        self.catalog = catalog
        self._jobs: dict[str, Job] = {}
        self._by_project: dict[str, str] = {}
        self._lock = threading.RLock()

    def get(self, job_id: str) -> Optional[Job]:
        with self._lock:
            return self._jobs.get(str(job_id or ""))

    def project_job(self, project_id: str) -> Optional[Job]:
        with self._lock:
            job_id = self._by_project.get(str(project_id or ""))
            return self._jobs.get(job_id) if job_id else None

    def list(self) -> list[dict[str, Any]]:
        with self._lock:
            return [job.as_dict() for job in self._jobs.values()]

    def _read_output(self, job: Job) -> None:
        process = job.process
        if process is None or process.stdout is None:
            return
        for line in iter(process.stdout.readline, ""):
            if not line:
                break
            with job.lock:
                job.log.append(line.rstrip("\r\n"))
        code = process.wait()
        job.exit_code = code
        job.finished_at = time.time()
        job.status = "finished" if code == 0 else "failed"
        with self._lock:
            if self._by_project.get(job.project_id) == job.job_id:
                self._by_project.pop(job.project_id, None)

    def start(self, project_id: str) -> Job:
        """Start one project worker, rejecting duplicate project jobs."""
        project: Project = self.catalog.require(project_id)
        with self._lock:
            existing_id = self._by_project.get(project.project_id)
            existing = self._jobs.get(existing_id) if existing_id else None
            if existing and existing.process and existing.process.poll() is None:
                raise RuntimeError(f"{project.project_id} is already running")
            # The local process is the distributed matching client.  It
            # claims functions through the matching server, compiles each
            # candidate locally, and submits the source back to the server
            # for authoritative validation and progress updates.
            settings = matching_server_settings()
            command = [
                sys.executable,
                "-m",
                "rcr.client",
                "--server",
                str(settings["url"]),
                "--verify-ssl" if settings["verify_ssl"] else "--no-verify-ssl",
                "work",
                project.project_id,
            ]
            job = Job(
                job_id=uuid.uuid4().hex,
                project_id=project.project_id,
                command=command,
            )
            environment = os.environ.copy()
            environment["PYTHONUNBUFFERED"] = "1"
            job.process = subprocess.Popen(
                command,
                cwd=str(WORKSPACE),
                env=environment,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                encoding="utf-8",
                errors="replace",
                shell=False,
            )
            job.status = "running"
            self._jobs[job.job_id] = job
            self._by_project[project.project_id] = job.job_id
        thread = threading.Thread(
            target=self._read_output, args=(job,), daemon=True,
            name=f"rcr-job-{job.job_id[:8]}")
        thread.start()
        return job

    def stop(self, job_id: str) -> Job:
        """Stop a running worker process."""
        job = self.get(job_id)
        if job is None:
            raise KeyError(f"unknown job: {job_id}")
        process = job.process
        if process is not None and process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)
            job.finished_at = time.time()
            job.exit_code = process.returncode
            job.status = "stopped"
        return job

    def stop_project(self, project_id: str) -> Job:
        job = self.project_job(project_id)
        if job is None:
            raise KeyError(f"no running job for {project_id}")
        return self.stop(job.job_id)

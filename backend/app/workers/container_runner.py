"""Controlled Docker container and isolated subprocess runner for scanner workers.

Never enables --privileged, never mounts Docker sockets, enforces resource and timeout
limits, mounts target workspaces read-only, and isolates scanner output directories.
"""

from __future__ import annotations

import logging
import os
import shutil
import subprocess
import threading
import time
import uuid
from dataclasses import dataclass
from pathlib import Path

logger = logging.getLogger(__name__)

_FORBIDDEN_FLAGS = frozenset({"--privileged", "--net=host", "--network=host", "--pid=host"})
_FORBIDDEN_MOUNT_MARKERS = ("docker.sock", "docker_engine")


class ContainerSecurityPolicyError(ValueError):
    """Raised when a container launch specification violates isolation invariants."""


@dataclass(frozen=True)
class ContainerSpec:
    """Declarative specification for launching an isolated scanner container."""

    image: str
    command: tuple[str, ...]
    workspace_dir: Path | None = None
    output_dir: Path | None = None
    extra_ro_mounts: tuple[tuple[Path, str], ...] = ()
    allow_network: bool = False
    memory_limit: str = "1g"
    cpu_limit: float = 1.0
    pids_limit: int = 128
    timeout_seconds: int = 180
    user: str = "1000:1000"
    read_only_root: bool = True
    env: tuple[tuple[str, str], ...] = ()


@dataclass(frozen=True)
class WorkerExecutionResult:
    """Standardized output captured from a worker container or subprocess."""

    exit_code: int | None
    stdout: str
    stderr: str
    timed_out: bool = False
    cancelled: bool = False
    container_name: str | None = None
    duration_seconds: float = 0.0


def is_docker_available() -> bool:
    """Return True if the Docker CLI can communicate with a running Docker daemon."""
    if shutil.which("docker") is None:
        return False
    try:
        res = subprocess.run(
            ["docker", "info", "--format", "{{.ServerVersion}}"],
            capture_output=True,
            text=True,
            timeout=5,
            shell=False,
            check=False,
        )
        return res.returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def build_hardened_docker_command(spec: ContainerSpec, container_name: str) -> list[str]:
    """Build a strictly hardened `docker run` command list."""
    if not spec.image or any(ch.isspace() for ch in spec.image):
        raise ContainerSecurityPolicyError(f"Invalid container image name: {spec.image!r}")
    if spec.user.strip() in {"0", "0:0", "root"}:
        raise ContainerSecurityPolicyError("Scanner containers must not run as root.")
    if spec.timeout_seconds <= 0 or spec.timeout_seconds > 1800:
        raise ContainerSecurityPolicyError("Worker timeout must be between 1 and 1800 seconds.")

    for arg in spec.command:
        if arg in _FORBIDDEN_FLAGS:
            raise ContainerSecurityPolicyError(f"Forbidden container argument: {arg}")

    cmd: list[str] = [
        "docker",
        "run",
        "--rm",
        "--init",
        "--name",
        container_name,
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges:true",
        "--user",
        spec.user,
        "--memory",
        spec.memory_limit,
        "--cpus",
        str(spec.cpu_limit),
        "--pids-limit",
        str(spec.pids_limit),
    ]

    if not spec.allow_network:
        cmd.append("--network=none")

    if spec.read_only_root:
        cmd.extend(["--read-only", "--tmpfs", "/tmp:rw,noexec,nosuid,size=128m"])

    def _validate_host_path(path: Path) -> str:
        resolved = str(path.resolve())
        lowered = resolved.lower()
        for marker in _FORBIDDEN_MOUNT_MARKERS:
            if marker in lowered:
                raise ContainerSecurityPolicyError(f"Forbidden mount path: {resolved}")
        return resolved

    if spec.workspace_dir is not None:
        host_ws = _validate_host_path(spec.workspace_dir)
        cmd.extend(["-v", f"{host_ws}:/workspace:ro"])

    if spec.output_dir is not None:
        spec.output_dir.mkdir(parents=True, exist_ok=True)
        host_out = _validate_host_path(spec.output_dir)
        cmd.extend(["-v", f"{host_out}:/output:rw"])

    for src, dst in spec.extra_ro_mounts:
        if any(marker in dst.lower() for marker in _FORBIDDEN_MOUNT_MARKERS):
            raise ContainerSecurityPolicyError(f"Forbidden container target path: {dst}")
        host_extra = _validate_host_path(src)
        cmd.extend(["-v", f"{host_extra}:{dst}:ro"])

    for k, v in spec.env:
        cmd.extend(["-e", f"{k}={v}"])

    cmd.append(spec.image)
    cmd.extend(spec.command)
    return cmd


def _kill_container(container_name: str) -> None:
    try:
        subprocess.run(
            ["docker", "rm", "-f", container_name],
            capture_output=True,
            timeout=10,
            shell=False,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        logger.warning("Failed to force-remove container %s", container_name)


def run_monitored_command(
    command: list[str],
    *,
    timeout_seconds: int,
    cancel_event: threading.Event | None = None,
    container_name: str | None = None,
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
) -> WorkerExecutionResult:
    """Execute a command list with strict timeout and cooperative cancellation."""
    start = time.monotonic()
    proc = subprocess.Popen(
        command,
        cwd=str(cwd) if cwd else None,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
        shell=False,
    )

    timed_out = False
    cancelled = False

    while True:
        ret = proc.poll()
        if ret is not None:
            stdout, stderr = proc.communicate()
            return WorkerExecutionResult(
                exit_code=ret,
                stdout=stdout,
                stderr=stderr,
                timed_out=False,
                cancelled=False,
                container_name=container_name,
                duration_seconds=round(time.monotonic() - start, 3),
            )

        if cancel_event is not None and cancel_event.is_set():
            cancelled = True
            break

        if (time.monotonic() - start) >= timeout_seconds:
            timed_out = True
            break

        time.sleep(0.1)

    if container_name:
        _kill_container(container_name)
    proc.kill()
    try:
        stdout, stderr = proc.communicate(timeout=5)
    except subprocess.TimeoutExpired:
        stdout, stderr = "", ""

    return WorkerExecutionResult(
        exit_code=None,
        stdout=stdout,
        stderr=stderr,
        timed_out=timed_out,
        cancelled=cancelled,
        container_name=container_name,
        duration_seconds=round(time.monotonic() - start, 3),
    )


def run_isolated_container(
    spec: ContainerSpec,
    *,
    cancel_event: threading.Event | None = None,
) -> WorkerExecutionResult:
    """Validate spec, build hardened Docker command, and execute with timeout/cancellation."""
    container_name = f"cybershield-worker-{uuid.uuid4().hex[:12]}"
    cmd = build_hardened_docker_command(spec, container_name)
    return run_monitored_command(
        cmd,
        timeout_seconds=spec.timeout_seconds,
        cancel_event=cancel_event,
        container_name=container_name,
    )


def build_safe_subprocess_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    """Minimal safe UTF-8 environment for trusted host CLI invocations (never target code)."""
    env = {
        "PATH": os.environ.get("PATH", ""),
        "SYSTEMROOT": os.environ.get("SYSTEMROOT", ""),
        "TEMP": os.environ.get("TEMP", ""),
        "TMP": os.environ.get("TMP", ""),
        "HOME": os.environ.get("HOME", os.environ.get("USERPROFILE", "")),
        "PYTHONUTF8": "1",
        "PYTHONIOENCODING": "utf-8",
    }
    if extra:
        env.update(extra)
    return {k: v for k, v in env.items() if v}

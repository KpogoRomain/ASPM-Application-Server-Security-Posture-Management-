"""Run one allowlisted command as a child process and capture a bounded, redacted output.

Standard library only. The argument list is fixed by the registry; there is never a shell (`shell=False`), stdin is
closed, the child gets a filtered environment, runs in its own process group (so a timeout kills everything it
started) and its output is capped at 64 KB, stripped of terminal escapes and scrubbed of secrets.
"""
from __future__ import annotations

import os
import re
import signal
import subprocess
import sys
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping, Optional, Sequence

from ..redaction import MASK, redact_text
from .registry import OUTPUT_LIMIT_BYTES

TRUNCATED_MARK = "\n[output truncated]"        # the identity table has no `output_truncated` column: the marker carries it

# Variables that belong to the API only. The CLI never needs them, so the child never sees them.
API_ONLY_PREFIXES = ("ASPM_SECRET", "ASPM_IDENTITY", "ASPM_TOTP", "ASPM_ARGON2", "ASPM_COOKIE", "ASPM_BOOTSTRAP",
                     "ASPM_TRUSTED", "ASPM_DOJO_WRITE", "ASPM_API_")
_SECRET_NAME = re.compile(r"(TOKEN|PASSWORD|PASSWD|PASS|SECRET|API_?KEY|KEYS?)$", re.I)
_ANSI = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07]*\x07")


@dataclass(frozen=True)
class RunResult:
    status: str                       # succeeded | failed | timed_out
    exit_code: Optional[int]
    output: str                       # redacted, at most OUTPUT_LIMIT_BYTES, ends with TRUNCATED_MARK when cut
    truncated: bool
    error: Optional[str]              # short, safe text; None when succeeded


WRITE_TOKEN_VAR = "ASPM_DOJO_WRITE_TOKEN"
READ_TOKEN_VAR = "DOJO_TOKEN"


def child_environment(source: Mapping[str, str], config_path: Path, *, dojo_write: bool = False) -> dict[str, str]:
    """The source environment without the API-only secrets, plus fixed terminal settings.

    Credential rule (contract 1.2.5): a child gets the API's READ credentials. When `dojo_write` is true (only the
    registry entries that write to DefectDojo) DOJO_TOKEN is replaced by the write token for that child process only.
    The write token variable itself is never passed on, under any name, to anybody."""
    env = {k: v for k, v in source.items() if not k.startswith(API_ONLY_PREFIXES)}
    if dojo_write:
        token = source.get(WRITE_TOKEN_VAR)
        if not token:
            raise ValueError("the DefectDojo write token is not configured")
        env[READ_TOKEN_VAR] = token
    env.update({"ASPM_CONFIG": str(config_path), "PYTHONUNBUFFERED": "1", "NO_COLOR": "1", "TERM": "dumb",
                "COLUMNS": "200"})
    return env


def secret_values(source: Mapping[str, str]) -> list[str]:
    """Values of every secret-looking variable of the API process (also the ones the child does not get).
    Used to mask literal occurrences in the output: a second line of defence behind the pattern redaction."""
    vals = {v for k, v in source.items() if _SECRET_NAME.search(k) and len(v) >= 6}
    return sorted(vals, key=len, reverse=True)


def scrub(text: str, secrets: Sequence[str] = ()) -> str:
    text = _ANSI.sub("", text)
    for s in secrets:
        text = text.replace(s, MASK)
    return redact_text(text) or ""


def command_argv(args: Sequence[str], config_path: Path) -> list[str]:
    return [sys.executable, "-m", "aspm", "--config", str(config_path), *args]


def _kill_group(proc: subprocess.Popen, sig: int) -> None:
    try:
        if hasattr(os, "killpg"):
            os.killpg(os.getpgid(proc.pid), sig)
        else:                                                    # pragma: no cover (non-POSIX)
            proc.terminate()
    except (ProcessLookupError, PermissionError):
        pass


def run_process(argv: Sequence[str], *, env: Mapping[str, str], cwd: Optional[Path], timeout_s: int,
                limit: int = OUTPUT_LIMIT_BYTES, secrets: Sequence[str] = (),
                on_start=None) -> RunResult:
    """Run `argv` and return a RunResult. Never raises for a failing or missing command."""
    try:
        proc = subprocess.Popen(list(argv), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                env=dict(env), cwd=str(cwd) if cwd else None, shell=False,
                                start_new_session=True)
    except OSError:
        return RunResult("failed", None, "", False, "The command could not be started")
    if on_start:
        on_start(proc)
    buf = bytearray()
    over = {"flag": False}

    def drain():
        for chunk in iter(lambda: proc.stdout.read(4096), b""):
            if len(buf) < limit:
                room = limit - len(buf)
                buf.extend(chunk[:room])
                if len(chunk) > room:
                    over["flag"] = True
            else:
                over["flag"] = True                              # keep reading so the child never blocks on a full pipe
    reader = threading.Thread(target=drain, daemon=True)
    reader.start()
    timed_out = False
    try:
        proc.wait(timeout=timeout_s)
    except subprocess.TimeoutExpired:
        timed_out = True
        _kill_group(proc, signal.SIGTERM)
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            _kill_group(proc, signal.SIGKILL)
            proc.wait()
    reader.join(timeout=5)
    try:
        proc.stdout.close()
    except OSError:
        pass
    text = scrub(bytes(buf).decode("utf-8", errors="replace"), secrets)
    truncated = over["flag"]
    if truncated:
        text += TRUNCATED_MARK
    if timed_out:
        return RunResult("timed_out", proc.returncode, text, truncated, f"The command did not finish within {timeout_s} seconds")
    if proc.returncode == 0:
        return RunResult("succeeded", 0, text, truncated, None)
    return RunResult("failed", proc.returncode, text, truncated, f"The command exited with code {proc.returncode}")

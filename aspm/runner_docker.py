"""Run rendered `docker run` commands. What dry-run prints is what executes."""
from __future__ import annotations

import os
import subprocess
from typing import IO, Optional


class StepTimeout(Exception):
    pass


class RunnerError(Exception):
    pass


class DockerRunner:
    def __init__(self, docker: str = "docker"):
        self.docker = docker

    def run_step(self, argv: list[str], name: str, log: IO[bytes], timeout_s: float,
                 env: Optional[dict[str, str]] = None, stdout_to: Optional[str] = None) -> int:
        """argv = ['docker','run','--rm', ...]. Secrets arrive via `env`, not argv.

        stdout_to: path of a file that receives the step's STDOUT (stderr still goes to the log).
        For tools that print their report instead of writing a file."""
        full = [self.docker, "run", "--rm", "--name", name] + argv[3:]
        proc_env = {**os.environ, **(env or {})}
        out_fh = open(stdout_to, "wb") if stdout_to else None
        try:
            if out_fh:
                p = subprocess.run(full, stdout=out_fh, stderr=log, timeout=max(timeout_s, 1), env=proc_env)
            else:
                p = subprocess.run(full, stdout=log, stderr=subprocess.STDOUT,
                                   timeout=max(timeout_s, 1), env=proc_env)
        except subprocess.TimeoutExpired:
            self._run([self.docker, "kill", name])
            raise StepTimeout(f"step exceeded its time limit ({int(timeout_s)}s left)")
        except FileNotFoundError:
            raise RunnerError("docker CLI not found in PATH")
        finally:
            if out_fh:
                out_fh.close()
        return p.returncode

    def compose(self, args: list[str], cwd: str, timeout: int = 1800) -> tuple[int, str]:
        """`docker compose <args>` in cwd. Returns (exit code, combined output)."""
        try:
            p = subprocess.run([self.docker, "compose", *args], cwd=cwd, capture_output=True,
                               text=True, timeout=timeout)
        except subprocess.TimeoutExpired:
            return 124, f"docker compose {' '.join(args[-2:])} timed out after {timeout}s"
        except FileNotFoundError:
            raise RunnerError("docker CLI not found in PATH")
        return p.returncode, (p.stdout or "") + (p.stderr or "")

    def remove_volume(self, name: str) -> None:
        self._run([self.docker, "volume", "rm", "-f", name])

    def image_digest(self, image: str) -> Optional[str]:
        p = self._run([self.docker, "image", "inspect", "--format",
                       "{{if .RepoDigests}}{{index .RepoDigests 0}}{{end}}", image])
        out = (p.stdout or "").strip() if p else ""
        return out or None

    def purge_dir(self, path) -> bool:
        """Delete a folder that contains root-owned files, using a throw-away container."""
        from pathlib import Path
        path = Path(path)
        p = self._run([self.docker, "run", "--rm", "-v", f"{path.parent}:/p", "alpine:3.20",
                       "rm", "-rf", "--", f"/p/{path.name}"])
        return bool(p and p.returncode == 0)

    @staticmethod
    def _run(cmd: list[str]):
        try:
            return subprocess.run(cmd, capture_output=True, text=True, timeout=60)
        except Exception:
            return None

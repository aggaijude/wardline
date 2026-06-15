from __future__ import annotations

import os
import re
import subprocess
import time
from typing import Optional

from config import CLAMAV_DB_PATH, CLAMAV_PATH, CLAMAV_TIMEOUT


class ClamAVScanner:
    def __init__(self) -> None:
        self._path = CLAMAV_PATH
        self._db_path = CLAMAV_DB_PATH
        self._version_cache: str | None = None

        if self.is_available():
            print(f"[clamav] Found ClamAV at: {self._path}")
            if self._db_path:
                print(f"[clamav] Using database at: {self._db_path}")
        else:
            print("[clamav] ClamAV not found - signature scanning disabled")

    def is_available(self) -> bool:
        return bool(self._path and os.path.isfile(self._path))

    def status(self) -> dict:
        db_age = self._database_age_days()
        if not self.is_available():
            message = "clamscan.exe was not found"
        elif self._db_path and db_age is not None:
            message = f"Definitions age: {db_age:.0f} day{'s' if db_age != 1 else ''}"
        elif self._db_path:
            message = "Definition database directory found"
        else:
            message = "No bundled database found; using ClamAV defaults"

        return {
            "available": self.is_available(),
            "path": self._path,
            "database_path": self._db_path,
            "database_age_days": db_age,
            "version": self._version(),
            "message": message,
        }

    def scan(self, file_path: str) -> dict:
        if not self.is_available():
            return {
                "detected": False,
                "error": False,
                "available": False,
                "threat_name": None,
                "source": "ClamAV",
                "raw_output": "ClamAV not available",
            }

        target = os.path.abspath(file_path)
        if not os.path.isfile(target):
            return {
                "detected": False,
                "error": True,
                "available": True,
                "threat_name": None,
                "source": "ClamAV",
                "raw_output": "File not found or not readable",
            }

        try:
            cmd = [self._path, "--no-summary", "--infected"]
            if self._db_path and os.path.isdir(self._db_path):
                cmd.extend(["--database", os.path.abspath(self._db_path)])
            cmd.append(target)

            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=CLAMAV_TIMEOUT,
                cwd=os.path.dirname(self._path) or None,
                env=self._subprocess_env(),
                creationflags=self._creation_flags(),
            )

            output = self._combine_output(result.stdout, result.stderr)

            if result.returncode == 1 or " FOUND" in output:
                return {
                    "detected": True,
                    "error": False,
                    "available": True,
                    "threat_name": self._parse_threat(output),
                    "source": "ClamAV",
                    "raw_output": output,
                }

            if result.returncode == 0:
                return {
                    "detected": False,
                    "error": False,
                    "available": True,
                    "threat_name": None,
                    "source": "ClamAV",
                    "raw_output": output or "OK",
                }

            return {
                "detected": False,
                "error": True,
                "available": True,
                "threat_name": None,
                "source": "ClamAV",
                "raw_output": f"Exit code {result.returncode}: {output or 'No output'}",
            }

        except subprocess.TimeoutExpired:
            return {
                "detected": False,
                "error": True,
                "available": True,
                "threat_name": None,
                "source": "ClamAV",
                "raw_output": f"Scan timed out after {CLAMAV_TIMEOUT}s",
            }
        except FileNotFoundError:
            self._path = None
            return {
                "detected": False,
                "error": True,
                "available": False,
                "threat_name": None,
                "source": "ClamAV",
                "raw_output": "clamscan executable not found",
            }
        except Exception as exc:
            return {
                "detected": False,
                "error": True,
                "available": True,
                "threat_name": None,
                "source": "ClamAV",
                "raw_output": f"Error: {exc}",
            }

    def _version(self) -> str | None:
        if not self.is_available():
            return None
        if self._version_cache is not None:
            return self._version_cache
        try:
            result = subprocess.run(
                [self._path, "--version"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=10,
                cwd=os.path.dirname(self._path) or None,
                env=self._subprocess_env(),
                creationflags=self._creation_flags(),
            )
            self._version_cache = self._combine_output(result.stdout, result.stderr)
        except Exception:
            self._version_cache = None
        return self._version_cache

    def _database_age_days(self) -> float | None:
        if not self._db_path or not os.path.isdir(self._db_path):
            return None

        newest_mtime = 0.0
        try:
            for name in os.listdir(self._db_path):
                if os.path.splitext(name)[1].lower() in {".cvd", ".cld", ".cud"}:
                    try:
                        newest_mtime = max(
                            newest_mtime,
                            os.path.getmtime(os.path.join(self._db_path, name)),
                        )
                    except OSError:
                        pass
        except OSError:
            pass

        if newest_mtime <= 0:
            return None
        return max(0.0, (time.time() - newest_mtime) / 86400)

    def _subprocess_env(self) -> dict:
        env = os.environ.copy()
        if self._path:
            install_dir = os.path.dirname(self._path)
            env["PATH"] = install_dir + os.pathsep + env.get("PATH", "")
        return env

    @staticmethod
    def _creation_flags() -> int:
        return subprocess.CREATE_NO_WINDOW if hasattr(subprocess, "CREATE_NO_WINDOW") else 0

    @staticmethod
    def _combine_output(stdout: str | None, stderr: str | None) -> str:
        parts = [part.strip() for part in (stdout, stderr) if part and part.strip()]
        return "\n".join(parts)

    @staticmethod
    def _parse_threat(output: str) -> Optional[str]:
        match = re.search(r":\s*(.+?)\s+FOUND", output)
        if match:
            return match.group(1).strip()
        return "Unknown Threat"

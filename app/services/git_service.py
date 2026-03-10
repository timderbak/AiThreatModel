from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

import structlog

logger = structlog.get_logger(__name__)

GITHUB_URL_PATTERN = re.compile(
    r"^https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(/)?$"
)
MAX_REPO_SIZE_BYTES = 100 * 1024 * 1024  # 100 MB
CLONE_TIMEOUT_SECONDS = 60


def validate_github_url(url: str) -> str:
    """Validate and normalize a GitHub URL. Raises ValueError if invalid."""
    url = url.strip().rstrip("/")
    if url.endswith(".git"):
        url = url[:-4]
    if not GITHUB_URL_PATTERN.match(url + "/") and not GITHUB_URL_PATTERN.match(url):
        raise ValueError(
            f"Invalid GitHub URL '{url}'. Must be https://github.com/owner/repo"
        )
    return url


def _get_dir_size(path: Path) -> int:
    total = 0
    for dirpath, _, filenames in os.walk(path):
        for f in filenames:
            fp = os.path.join(dirpath, f)
            try:
                total += os.path.getsize(fp)
            except OSError:
                pass
    return total


def clone_repo(github_url: str) -> Path:
    """Clone a GitHub repository to a temp directory.

    Returns the Path to the cloned repo.
    Raises:
        ValueError: invalid URL
        RuntimeError: clone failed, repo too large, or private repo
        TimeoutError: clone timed out
    """
    url = validate_github_url(github_url)
    dest = tempfile.mkdtemp(prefix="aithreatmodel_")

    logger.info("cloning_repo", url=url, dest=dest)

    try:
        result = subprocess.run(
            ["git", "clone", "--depth", "1", "--single-branch", url, dest],
            capture_output=True,
            text=True,
            timeout=CLONE_TIMEOUT_SECONDS,
        )
    except subprocess.TimeoutExpired:
        shutil.rmtree(dest, ignore_errors=True)
        raise TimeoutError(
            f"Repository cloning timed out after {CLONE_TIMEOUT_SECONDS}s. "
            "The repository may be too large or the connection is slow."
        )
    except FileNotFoundError:
        shutil.rmtree(dest, ignore_errors=True)
        raise RuntimeError("git is not installed or not in PATH")

    if result.returncode != 0:
        shutil.rmtree(dest, ignore_errors=True)
        stderr = result.stderr.strip()
        if "Repository not found" in stderr or "not found" in stderr.lower():
            raise RuntimeError(
                "Repository not found. It may be private or the URL is incorrect."
            )
        if "Authentication failed" in stderr:
            raise RuntimeError(
                "Authentication failed. Only public repositories are supported."
            )
        raise RuntimeError(f"git clone failed: {stderr}")

    size = _get_dir_size(Path(dest))
    if size > MAX_REPO_SIZE_BYTES:
        shutil.rmtree(dest, ignore_errors=True)
        raise RuntimeError(
            f"Repository is too large ({size // (1024*1024)} MB). "
            f"Maximum allowed size is {MAX_REPO_SIZE_BYTES // (1024*1024)} MB."
        )

    logger.info("clone_complete", url=url, size_mb=round(size / (1024 * 1024), 1))
    return Path(dest)


def cleanup_repo(path: Path) -> None:
    """Remove the cloned repository from disk."""
    if path and path.exists():
        shutil.rmtree(path, ignore_errors=True)
        logger.info("cleanup_done", path=str(path))

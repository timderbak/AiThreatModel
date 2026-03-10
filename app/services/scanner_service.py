from __future__ import annotations

import os
from pathlib import Path

import structlog

logger = structlog.get_logger(__name__)

# File extensions we consider "source code" worth reading
SOURCE_EXTENSIONS = {
    ".py", ".js", ".ts", ".tsx", ".jsx", ".go", ".rs", ".java", ".kt",
    ".rb", ".php", ".cs", ".swift", ".c", ".cpp", ".h", ".hpp",
    ".vue", ".svelte", ".html", ".css", ".scss",
    ".sql", ".graphql", ".gql", ".proto",
    ".yaml", ".yml", ".toml", ".json", ".env", ".ini", ".cfg",
    ".sh", ".bash", ".dockerfile",
}

# Files that are always important for architecture understanding
PRIORITY_FILENAMES = {
    "main.py", "app.py", "server.py", "index.ts", "index.js", "index.tsx",
    "routes.py", "routes.ts", "routes.js", "router.py", "router.ts",
    "urls.py", "views.py", "controllers.py", "handlers.py",
    "models.py", "schema.py", "schemas.py", "types.ts", "types.py",
    "auth.py", "auth.ts", "auth.js", "middleware.py", "middleware.ts",
    "database.py", "db.py", "db.ts", "prisma.schema",
    "package.json", "requirements.txt", "Cargo.toml", "go.mod", "go.sum",
    "Gemfile", "pom.xml", "build.gradle",
    "docker-compose.yml", "docker-compose.yaml", "Dockerfile",
    "config.py", "config.ts", "config.js", "settings.py",
    ".env.example", "nginx.conf", "Caddyfile",
    "Makefile", "justfile",
}

# Skip these directories entirely
SKIP_DIRS = {
    ".git", "node_modules", "__pycache__", ".next", ".nuxt",
    "dist", "build", ".venv", "venv", "vendor", "target",
    ".idea", ".vscode", "coverage", ".pytest_cache",
    "migrations", "assets", "public", "static",
}


def collect_file_tree(repo_path: Path, max_files: int = 500) -> str:
    """Collect a truncated file tree of the repo for architectural context."""
    lines: list[str] = []
    count = 0
    for root, dirs, files in os.walk(repo_path):
        dirs[:] = [d for d in sorted(dirs) if d not in SKIP_DIRS and not d.startswith(".")]
        level = root.replace(str(repo_path), "").count(os.sep)
        indent = "  " * level
        folder = os.path.basename(root)
        lines.append(f"{indent}{folder}/")
        subindent = "  " * (level + 1)
        for f in sorted(files):
            if count >= max_files:
                lines.append(f"{subindent}... (truncated at {max_files} files)")
                return "\n".join(lines)
            if not f.startswith("."):
                lines.append(f"{subindent}{f}")
                count += 1
    return "\n".join(lines)


def _is_source_file(filename: str) -> bool:
    """Check if a file is source code we should read."""
    ext = os.path.splitext(filename)[1].lower()
    return ext in SOURCE_EXTENSIONS or filename.lower() in {"dockerfile", "makefile", "justfile"}


def read_all_source_code(repo_path: Path, max_bytes: int = 150_000) -> str:
    """Read ALL source files, prioritizing important ones first.

    Strategy:
    1. First pass: read priority files (main.py, routes.py, etc.)
    2. Second pass: read all remaining source files
    3. Stop when we hit max_bytes to stay within Claude's context
    """
    content_parts: list[str] = []
    total_bytes = 0
    seen_paths: set[str] = set()

    def _add_file(fpath: Path, rel: str) -> bool:
        nonlocal total_bytes
        if rel in seen_paths:
            return True
        try:
            text = fpath.read_text(errors="replace")
            # Skip very large files (likely generated/minified)
            if len(text) > 15_000:
                text = text[:15_000] + "\n\n... (file truncated at 15KB) ..."
            chunk = f"\n{'='*60}\n📄 {rel}\n{'='*60}\n{text}\n"
            if total_bytes + len(chunk) > max_bytes:
                return False  # signal to stop
            content_parts.append(chunk)
            total_bytes += len(chunk)
            seen_paths.add(rel)
            return True
        except (OSError, UnicodeDecodeError):
            return True  # skip but continue

    # Pass 1: Priority files
    for root, dirs, files in os.walk(repo_path):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS and not d.startswith(".")]
        for fname in sorted(files):
            if fname.lower() in PRIORITY_FILENAMES:
                fpath = Path(root) / fname
                rel = str(fpath).replace(str(repo_path) + "/", "")
                if not _add_file(fpath, rel):
                    logger.info("source_read_complete", phase="priority", bytes=total_bytes, files=len(seen_paths))
                    return "".join(content_parts)

    # Pass 2: All other source files
    for root, dirs, files in os.walk(repo_path):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS and not d.startswith(".")]
        for fname in sorted(files):
            if _is_source_file(fname):
                fpath = Path(root) / fname
                rel = str(fpath).replace(str(repo_path) + "/", "")
                if not _add_file(fpath, rel):
                    logger.info("source_read_complete", phase="all", bytes=total_bytes, files=len(seen_paths))
                    return "".join(content_parts)

    logger.info("source_read_complete", phase="full", bytes=total_bytes, files=len(seen_paths))
    return "".join(content_parts)

from __future__ import annotations

import hashlib
import json
import os
import re
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .errors import CTFError

SLUG_RE = re.compile(r"[^a-z0-9._-]+")
LOG_SEQ_FILENAME = ".seq"
DEFAULT_FLAG_PATTERN = re.compile(
    r"(?i)\b(?:flag|ctf|htb|picoctf|dasctf|sctf|hgame|nctf|qwb|rctf|actf|xctf|wctf)\{[^}\r\n]{1,256}\}"
)
FLAG_PATTERNS = [DEFAULT_FLAG_PATTERN]
PLACEHOLDER_FLAG_BODIES = frozenset(
    {
        "...",
        "example",
        "your_flag_here",
        "your-flag-here",
        "placeholder",
        "dummy",
        "redacted",
        "xxx",
        "xxxx",
        "flag_here",
        "insert_flag",
        "insert_flag_here",
        "test_flag",
        "sample",
        "fake",
        "todo",
    }
)


def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def slugify(value: str, fallback: str = "item") -> str:
    value = SLUG_RE.sub("-", value.strip().lower()).strip("-.")
    return value or fallback


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def read_yaml(path: Path) -> dict[str, Any]:
    import yaml

    if not path.is_file():
        raise CTFError(f"Missing YAML file: {path}")
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise CTFError(f"Invalid YAML in {path}: {exc}") from exc
    if data is None:
        return {}
    if not isinstance(data, dict):
        raise CTFError(f"Expected mapping in {path}")
    return data


def atomic_write_text(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent, text=True)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, path)
    finally:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)


def write_if_changed(path: Path, content: str) -> bool:
    """Atomically write *content* only when it differs from the current file.

    Returns True when the file was rewritten. Projection files (STATE.md,
    EVIDENCE.md) use this so repeated renders of unchanged canonical data do
    not churn the filesystem.
    """
    if path.is_file():
        try:
            if path.read_text(encoding="utf-8") == content:
                return False
        except OSError:
            pass
    atomic_write_text(path, content)
    return True


def atomic_write_yaml(path: Path, data: dict[str, Any]) -> None:
    import yaml

    atomic_write_text(path, yaml.safe_dump(data, sort_keys=False, allow_unicode=True))


def append_jsonl(path: Path, record: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(record, ensure_ascii=False, sort_keys=True) + "\n")
        handle.flush()
        os.fsync(handle.fileno())


def next_id(path: Path, prefix: str, width: int = 6) -> str:
    highest = 0
    pattern = re.compile(rf"^{re.escape(prefix)}-(\d{{{width}}})$")
    if path.is_file():
        for line in path.read_text(encoding="utf-8").splitlines():
            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                continue
            match = pattern.match(str(record.get("id", "")))
            if match:
                highest = max(highest, int(match.group(1)))
    return f"{prefix}-{highest + 1:0{width}d}"


def _read_log_seq(log_dir: Path) -> int:
    seq_path = log_dir / LOG_SEQ_FILENAME
    if not seq_path.is_file():
        return 0
    try:
        value = int(seq_path.read_text(encoding="utf-8").strip())
    except (OSError, ValueError):
        return 0
    return value if value > 0 else 0


def _scan_highest_log_seq(log_dir: Path) -> int:
    highest = 0
    if log_dir.is_dir():
        for path in log_dir.iterdir():
            if not path.is_file():
                continue
            if path.suffix == ".json":
                try:
                    record = json.loads(path.read_text(encoding="utf-8"))
                except (OSError, json.JSONDecodeError):
                    record = None
                if isinstance(record, dict):
                    match = re.match(r"^LOG-(\d{6})$", str(record.get("id", "")))
                    if match:
                        highest = max(highest, int(match.group(1)))
            match = re.match(r"^(\d{6})-", path.name)
            if match:
                highest = max(highest, int(match.group(1)))
    return highest


def allocate_log_id(log_dir: Path) -> str:
    """Atomically allocate and persist the next ``LOG-*`` id using ``logs/.seq``.

    Callers must hold the challenge runtime lock. When ``.seq`` is absent or
    corrupted, the sequence initializes from the highest existing on-disk log
    (including ``.running`` placeholder files) so concurrent allocations never
    collide.
    """
    log_dir.mkdir(parents=True, exist_ok=True)
    current = _read_log_seq(log_dir)
    if current <= 0:
        current = _scan_highest_log_seq(log_dir)
    next_seq = current + 1
    atomic_write_text(log_dir / LOG_SEQ_FILENAME, f"{next_seq}\n")
    return f"LOG-{next_seq:06d}"


def next_log_id(log_dir: Path) -> str:
    """Return the next ``LOG-*`` id without mutating ``logs/.seq`` (read-only).

    Derived from both ``logs/.seq`` and real on-disk metadata/placeholders.
    Callers that need collision-free allocation across lock-free subprocess
    execution should call :func:`allocate_log_id` while holding the lock.
    """
    highest = max(_scan_highest_log_seq(log_dir), _read_log_seq(log_dir))
    return f"LOG-{highest + 1:06d}"


def is_placeholder_flag(value: str) -> bool:
    """Return True when a flag-shaped string is an obvious documentation placeholder."""
    text = str(value or "").strip()
    start = text.find("{")
    end = text.rfind("}")
    if start == -1 or end <= start:
        return False
    inner = text[start + 1 : end].strip().lower()
    if not inner or inner in PLACEHOLDER_FLAG_BODIES:
        return True
    if set(inner) <= {".", "*", "x", "?"}:
        return True
    return False


def detect_flags(text: str, pattern: str | None = None, limit: int = 20) -> list[str]:
    """Return unique flag-shaped matches in discovery order."""
    if not text or limit <= 0:
        return []
    found: list[str] = []
    seen: set[str] = set()
    if not pattern:
        for compiled in FLAG_PATTERNS:
            for match in compiled.finditer(text):
                value = match.group(0)
                if value not in seen:
                    seen.add(value)
                    found.append(value)
                    if len(found) >= limit:
                        return found
        return found

    try:
        regex = re.compile(pattern)
    except re.error as exc:
        raise CTFError(f"Invalid flag pattern: {exc}") from exc
    for match in regex.finditer(text):
        value = next((group for group in match.groups() if group is not None), match.group(0)) if regex.groups else match.group(0)
        if value and value not in seen:
            seen.add(value)
            found.append(value)
            if len(found) >= limit:
                return found
    return found


def detect_flag(text: str, pattern: str | None = None) -> str | None:
    matches = detect_flags(text, pattern=pattern, limit=1)
    return matches[0] if matches else None


def display_bytes(data: bytes, limit: int) -> str:
    if len(data) <= limit:
        return data.decode("utf-8", errors="replace")
    prefix = data[: limit // 2].decode("utf-8", errors="replace")
    suffix = data[-limit // 2 :].decode("utf-8", errors="replace")
    return f"{prefix}\n... [truncated {len(data) - limit} bytes] ...\n{suffix}"

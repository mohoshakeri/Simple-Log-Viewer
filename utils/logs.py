import json
import os
import re
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Generator

from utils.config import (
    DATA_DIR,
    LOG_CONTEXT_LINES,
    MAX_CONTEXT_TARGET_LINE,
    MAX_LINE_LENGTH,
    MAX_LOG_FILE_BYTES,
    MAX_RESULTS,
    MAX_SCAN_LINES,
    MAX_SELECTED_FILES,
)
from utils.jalali import format_jalali


LEVEL_RE: re.Pattern[str] = re.compile(r"\b(CRITICAL|FATAL|ERROR|WARNING|WARN|INFO|DEBUG|TRACE)\b", re.IGNORECASE)
NGINX_RE: re.Pattern[str] = re.compile(r"\[(?P<date>\d{1,2}/[A-Za-z]{3}/\d{4}:\d{2}:\d{2}:\d{2} [+-]\d{4})\]")
ISO_RE: re.Pattern[str] = re.compile(r"\d{4}-\d{2}-\d{2}[T ][\d:.]+(?:Z|[+-]\d{2}:?\d{2})?")
ALLOWED_LEVELS: set[str] = {"CRITICAL", "FATAL", "ERROR", "WARNING", "INFO", "DEBUG", "TRACE", "TEXT"}

_FILES_CACHE_TTL = 10.0
_READ_CHUNK = 1024 * 1024  # 1 MB — fewer syscalls than 64 KB

# Module-level caches
_files_cache: tuple[float, list["LogFile"]] | None = None
# key: path_str → (st_mtime, st_size, line_count)
_line_count_cache: dict[str, tuple[float, int, int]] = {}


@dataclass
class LogFile:
    key: str
    path: Path
    size: int
    modified_at: datetime


@dataclass
class LogEntry:
    id: str
    file: str
    line_number: int
    timestamp: datetime | None
    level: str
    message: str
    raw: str
    meta: dict[str, Any]


# ---------- File Discovery ----------
def list_log_files() -> list[LogFile]:
    global _files_cache
    now = time.monotonic()
    if _files_cache is not None and now - _files_cache[0] < _FILES_CACHE_TTL:
        return _files_cache[1]

    DATA_DIR.mkdir(exist_ok=True)
    files: list[LogFile] = []
    for path in DATA_DIR.rglob("*"):
        if path.is_symlink() or not path.is_file():
            continue
        if ".log" not in path.name and not path.name.endswith((".txt", ".json")):
            continue
        stat = path.stat()
        if stat.st_size > MAX_LOG_FILE_BYTES:
            continue
        files.append(
            LogFile(
                key=path.relative_to(DATA_DIR).as_posix(),
                path=path,
                size=stat.st_size,
                modified_at=datetime.fromtimestamp(stat.st_mtime),
            )
        )
    result = sorted(files, key=lambda f: f.key)
    _files_cache = (now, result)
    return result


def resolve_log_file(key: str) -> Path:
    cleaned = key.strip().lstrip("/")
    original = DATA_DIR / cleaned
    candidate = original.resolve()
    if original.is_symlink() or DATA_DIR not in candidate.parents or not candidate.is_file():
        raise ValueError("Invalid log file.")
    return candidate


# ---------- Date Parsing ----------
def parse_timestamp(raw: str, parsed_json: dict[str, Any] | None = None) -> datetime | None:
    values: list[str] = []
    if parsed_json:
        for key in ("@timestamp", "timestamp", "time", "datetime", "created_at"):
            value = parsed_json.get(key)
            if isinstance(value, str):
                values.append(value)

    nginx_match = NGINX_RE.search(raw)
    if nginx_match:
        values.append(nginx_match.group("date"))

    iso_match = ISO_RE.search(raw)
    if iso_match:
        values.append(iso_match.group(0))

    for value in values:
        normalized = value.replace("Z", "+00:00")
        try:
            if "/" in normalized and ":" in normalized and normalized[2] == "/":
                return (
                    datetime.strptime(normalized, "%d/%b/%Y:%H:%M:%S %z")
                    .astimezone(timezone.utc)
                    .replace(tzinfo=None)
                )
            dt = datetime.fromisoformat(normalized)
            if dt.tzinfo:
                dt = dt.astimezone(timezone.utc).replace(tzinfo=None)
            return dt
        except Exception:
            continue
    return None


def detect_level(raw: str, parsed_json: dict[str, Any] | None = None) -> str:
    if parsed_json:
        value = parsed_json.get("level") or parsed_json.get("levelname") or parsed_json.get("severity")
        if isinstance(value, str) and value.strip():
            normalized = value.strip().upper().replace("WARN", "WARNING")
            return normalized if normalized in ALLOWED_LEVELS else "TEXT"
    match = LEVEL_RE.search(raw)
    if not match:
        return "TEXT"
    return match.group(1).upper().replace("WARN", "WARNING")


# ---------- Entry Parsing ----------
def parse_line(file_key: str, line_number: int, raw: str) -> LogEntry:
    trimmed = raw.rstrip("\n")
    parsed_json = None
    meta: dict[str, Any] = {}
    message = trimmed

    # Only attempt JSON parse when line actually looks like a JSON object
    if trimmed.startswith("{"):
        try:
            loaded = json.loads(trimmed)
            if isinstance(loaded, dict):
                parsed_json = loaded
                meta = loaded
                message_value = loaded.get("message") or loaded.get("msg")
                extra = loaded.get("extra") if isinstance(loaded.get("extra"), dict) else {}
                if not message_value and extra:
                    message_value = extra.get("message")
                message = str(message_value) if message_value else json.dumps(loaded, ensure_ascii=False)
        except json.JSONDecodeError:
            pass

    timestamp = parse_timestamp(trimmed, parsed_json)
    level = detect_level(trimmed, parsed_json)
    return LogEntry(
        id="{}:{}".format(file_key, line_number),
        file=file_key,
        line_number=line_number,
        timestamp=timestamp,
        level=level,
        message=message[:MAX_LINE_LENGTH],
        raw=trimmed[:MAX_LINE_LENGTH],
        meta=meta,
    )


# ---------- File Reading ----------
def count_file_lines(path: Path) -> int:
    """Count total lines; result is cached by (mtime, size) so re-reads only happen when the file changes."""
    stat = path.stat()
    if stat.st_size == 0:
        return 0
    key = str(path)
    entry = _line_count_cache.get(key)
    if entry is not None:
        mtime, size, count = entry
        if mtime == stat.st_mtime and size == stat.st_size:
            return count

    nl_count = 0
    last_byte = b"\n"
    with path.open("rb") as f:
        while True:
            chunk = f.read(_READ_CHUNK)
            if not chunk:
                break
            nl_count += chunk.count(b"\n")
            last_byte = chunk[-1:]

    total = nl_count + (0 if last_byte == b"\n" else 1)
    _line_count_cache[key] = (stat.st_mtime, stat.st_size, total)
    return total


def _read_tail_bytes(path: Path, lines_from_end: int) -> tuple[bytes, int]:
    """Return (raw_bytes_of_tail, position_in_file) for the last lines_from_end lines."""
    chunks: list[bytes] = []
    nl_count = 0
    with path.open("rb") as f:
        f.seek(0, 2)
        pos = f.tell()
        while pos > 0 and nl_count <= lines_from_end:
            rs = min(_READ_CHUNK, pos)
            pos -= rs
            f.seek(pos)
            chunk = f.read(rs)
            chunks.append(chunk)
            nl_count += chunk.count(b"\n")
    return b"".join(reversed(chunks)), pos


def iter_recent_lines(path: Path, max_lines: int) -> Generator[tuple[int, str], None, None]:
    """Yield (absolute_line_number, text) for the last max_lines lines, newest-first.

    Newest-first ordering lets search_logs stop as soon as it has enough matches
    instead of always scanning the full max_lines window.
    """
    total_lines = count_file_lines(path)
    if total_lines == 0:
        return

    tail, _ = _read_tail_bytes(path, max_lines)
    lines = tail.decode("utf-8", errors="replace").splitlines()
    lines = lines[-max_lines:]
    n = len(lines)
    first_line_num = max(1, total_lines - n + 1)

    for i in range(n - 1, -1, -1):
        yield first_line_num + i, lines[i]


def read_log_context(file_key: str, line_number: int, context_lines: int = LOG_CONTEXT_LINES) -> dict[str, Any]:
    if line_number > MAX_CONTEXT_TARGET_LINE:
        raise ValueError("Invalid target line.")
    path = resolve_log_file(file_key)
    total_lines = count_file_lines(path)
    target_line = max(1, min(line_number, total_lines))
    before = max(0, context_lines)
    start_line = max(1, target_line - before)
    end_line = min(total_lines, target_line + before)

    lines_needed_from_end = total_lines - start_line + 1
    lines_out: list[dict[str, Any]] = []

    if lines_needed_from_end <= total_lines // 2 + 1:
        # Target is in the second half — read backward (fast for recent logs)
        tail, _ = _read_tail_bytes(path, lines_needed_from_end)
        all_lines = tail.decode("utf-8", errors="replace").splitlines()
        tail_start = max(1, total_lines - len(all_lines) + 1)
        for i, raw in enumerate(all_lines):
            ln = tail_start + i
            if ln < start_line:
                continue
            if ln > end_line:
                break
            lines_out.append({"line": ln, "raw": raw[:MAX_LINE_LENGTH], "target": ln == target_line})
    else:
        # Target is in the first half — read forward (avoids reading whole file backward)
        with path.open("r", encoding="utf-8", errors="replace") as handle:
            for current_line, raw in enumerate(handle, start=1):
                if current_line < start_line:
                    continue
                if current_line > end_line:
                    break
                lines_out.append(
                    {
                        "line": current_line,
                        "raw": raw.rstrip("\n")[:MAX_LINE_LENGTH],
                        "target": current_line == target_line,
                    }
                )

    return {
        "file": file_key,
        "line": target_line,
        "context": before,
        "start_line": start_line,
        "end_line": end_line,
        "total_lines": total_lines,
        "lines": lines_out,
    }


# ---------- Query Engine ----------
def _search_file(
    item: LogFile,
    needles: list[str],
    level_set: set[str],
    start_at: datetime | None,
    end_at: datetime | None,
    limit: int,
) -> tuple[list[LogEntry], int, bool]:
    """Search a single file; returns (matched_entries_newest_first, lines_scanned, hit_limit)."""
    file_key_lower = item.key.casefold()
    entries: list[LogEntry] = []
    scanned = 0

    for line_number, line in iter_recent_lines(item.path, MAX_SCAN_LINES):
        scanned += 1

        # Cheap text pre-filter before expensive parse
        if needles:
            hay = line.casefold()
            if not all(n in hay or n in file_key_lower for n in needles):
                continue

        entry = parse_line(item.key, line_number, line)

        if level_set and entry.level not in level_set:
            continue
        if start_at and (not entry.timestamp or entry.timestamp < start_at):
            continue
        if end_at and (not entry.timestamp or entry.timestamp > end_at):
            continue

        entries.append(entry)
        if len(entries) >= limit:
            return entries, scanned, True  # hit limit — there may be more

    return entries, scanned, False


def search_logs(
    files: list[str] | None = None,
    query: str = "",
    levels: list[str] | None = None,
    start_at: datetime | None = None,
    end_at: datetime | None = None,
    recent_minutes: int | None = None,
    limit: int = MAX_RESULTS,
    offset: int = 0,
) -> tuple[list[LogEntry], dict]:
    allowed_files = {item.key: item for item in list_log_files()}
    selected_keys = (files or list(allowed_files.keys()))[:MAX_SELECTED_FILES]
    selected = [allowed_files[key] for key in selected_keys if key in allowed_files]
    level_set = {level.upper() for level in (levels or []) if level}
    needles = [part.casefold() for part in query.split() if part.strip()]
    if recent_minutes:
        start_at = datetime.utcnow() - timedelta(minutes=recent_minutes)
        end_at = None

    effective_limit = max(1, min(limit, MAX_RESULTS))
    safe_offset = max(0, min(offset, MAX_RESULTS))
    # Per-file collection limit: need offset+limit entries to correctly paginate after merge-sort
    fetch_limit = min(safe_offset + effective_limit, MAX_RESULTS)

    all_entries: list[LogEntry] = []
    total_scanned = 0
    any_hit_limit = False

    workers = min(8, len(selected)) if selected else 1
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = {
            pool.submit(_search_file, item, needles, level_set, start_at, end_at, fetch_limit): item
            for item in selected
        }
        for future in as_completed(futures):
            file_entries, scanned, hit_limit = future.result()
            all_entries.extend(file_entries)
            total_scanned += scanned
            if hit_limit:
                any_hit_limit = True

    # Stable sort: timestamp desc, then file+line desc as tiebreaker so pagination is consistent
    all_entries.sort(key=lambda e: (e.timestamp or datetime.min, e.file, e.line_number), reverse=True)
    page = all_entries[safe_offset : safe_offset + effective_limit]
    # has_more: either a file was cut short OR we have more entries beyond the current page
    has_more = any_hit_limit or len(all_entries) > safe_offset + effective_limit

    stats = {
        "scanned": total_scanned,
        "matched": len(all_entries),
        "returned": len(page),
        "has_more": has_more,
        "offset": safe_offset,
        "files": len(selected),
    }
    return page, stats


def serialize_file(item: LogFile) -> dict:
    return {
        "key": item.key,
        "size": item.size,
        "modified_at": item.modified_at.isoformat(timespec="seconds"),
        "modified_jalali": format_jalali(item.modified_at),
    }


def serialize_entry(entry: LogEntry) -> dict:
    return {
        "id": entry.id,
        "file": entry.file,
        "line": entry.line_number,
        "timestamp": entry.timestamp.isoformat(timespec="seconds") if entry.timestamp else None,
        "jalali": format_jalali(entry.timestamp),
        "level": entry.level,
        "message": entry.message,
        "raw": entry.raw,
        "meta": entry.meta,
    }

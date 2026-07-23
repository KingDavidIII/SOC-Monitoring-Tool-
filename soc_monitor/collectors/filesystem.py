from __future__ import annotations

import fnmatch
import hashlib
import os
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ..config import FilesystemCollectorConfig
from ..models import EventCategory, Observation
from .base import BaseCollector


@dataclass(frozen=True, slots=True)
class FileState:
    size: int
    modified_ns: int
    digest: str | None = None


class FilesystemCollector(BaseCollector):
    def __init__(self, *, config: FilesystemCollectorConfig, **kwargs: Any) -> None:
        super().__init__(name="filesystem", **kwargs)
        self._config = config
        self._snapshot: dict[str, FileState] = {}
        self._missing_paths_logged: set[Path] = set()

    def initialise(self) -> None:
        self._snapshot = self._scan()
        self.logger.info("Filesystem baseline contains %d files", len(self._snapshot))

    def collect(self) -> None:
        current = self._scan()
        previous_paths = set(self._snapshot)
        current_paths = set(current)

        for path in sorted(current_paths - previous_paths):
            state = current[path]
            self._emit_change("file.created", path, None, state)

        for path in sorted(previous_paths - current_paths):
            self._emit_change("file.deleted", path, self._snapshot[path], None)

        for path in sorted(previous_paths & current_paths):
            before = self._snapshot[path]
            after = current[path]
            if before.size != after.size or before.modified_ns != after.modified_ns:
                after = FileState(
                    after.size,
                    after.modified_ns,
                    self._hash_if_allowed(Path(path), after.size),
                )
                current[path] = after
                self._emit_change("file.modified", path, before, after)

        self._snapshot = current

    def _scan(self) -> dict[str, FileState]:
        snapshot: dict[str, FileState] = {}
        for path in self._iter_files():
            try:
                stat = path.stat()
                snapshot[str(path)] = FileState(size=stat.st_size, modified_ns=stat.st_mtime_ns)
            except (FileNotFoundError, PermissionError, OSError):
                continue
        return snapshot

    def _iter_files(self) -> Iterator[Path]:
        for monitored_path in self._config.paths:
            if not monitored_path.exists():
                if monitored_path not in self._missing_paths_logged:
                    self.logger.warning("Monitored path does not exist: %s", monitored_path)
                    self._missing_paths_logged.add(monitored_path)
                continue
            self._missing_paths_logged.discard(monitored_path)
            for root, directories, files in os.walk(monitored_path, topdown=True):
                directories[:] = [
                    directory
                    for directory in directories
                    if not self._excluded(Path(root) / directory, is_directory=True)
                ]
                for filename in files:
                    path = Path(root) / filename
                    if not self._excluded(path, is_directory=False):
                        yield path

    def _excluded(self, path: Path, *, is_directory: bool) -> bool:
        normalised = path.as_posix().lower()
        candidate = f"{normalised}/" if is_directory else normalised
        return any(fnmatch.fnmatch(candidate, pattern) for pattern in self._config.exclude_patterns)

    def _hash_if_allowed(self, path: Path, size: int) -> str | None:
        if size > self._config.max_hash_size_mb * 1024 * 1024:
            return None
        try:
            digest = hashlib.sha256()
            with path.open("rb") as handle:
                for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                    digest.update(chunk)
            return digest.hexdigest()
        except (FileNotFoundError, PermissionError, OSError):
            return None

    def _emit_change(
        self,
        event_type: str,
        path: str,
        before: FileState | None,
        after: FileState | None,
    ) -> None:
        verb = event_type.split(".", maxsplit=1)[1]
        attributes: dict[str, object] = {
            "path": path,
            "extension": Path(path).suffix.lower(),
            "before_size": before.size if before else None,
            "after_size": after.size if after else None,
            "before_hash": before.digest if before else None,
            "after_hash": after.digest if after else None,
        }
        self.emit(
            Observation(
                category=EventCategory.FILESYSTEM,
                event_type=event_type,
                title=f"File {verb}",
                message=f"File {verb}: {path}",
                attributes=attributes,
                fingerprint_hint=f"filesystem:{event_type}:{path}",
            )
        )

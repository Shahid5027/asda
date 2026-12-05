"""Safe ZIP archive validation and extraction service.

Protects the host against Zip Slip path traversal, symlink escapes,
decompression bombs, encrypted/corrupt archives, and excessive nesting.
"""

from __future__ import annotations

import hashlib
import os
import posixpath
import shutil
import stat
import zipfile
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

from fastapi import status

from app.core.exceptions import CyberShieldError

_CHUNK_SIZE = 64 * 1024
_RATIO_ENFORCE_MIN_BYTES = 64 * 1024
_WINDOWS_RESERVED_NAMES = frozenset(
    {
        "CON", "PRN", "AUX", "NUL",
        *(f"COM{i}" for i in range(1, 10)),
        *(f"LPT{i}" for i in range(1, 10)),
    }
)


class UnsafeArchiveError(CyberShieldError):
    """Raised when an uploaded archive fails structural or security checks."""

    def __init__(self, message: str, *, status_code: int = status.HTTP_400_BAD_REQUEST) -> None:
        super().__init__(message, status_code=status_code, error_code="unsafe_archive")


@dataclass(frozen=True)
class ExtractionLimits:
    max_upload_bytes: int = 52_428_800
    max_extracted_bytes: int = 262_144_000
    max_archive_files: int = 10_000
    max_compression_ratio: int = 50
    max_single_file_bytes: int = 10_485_760
    max_nesting_depth: int = 20
    max_path_length: int = 512


@dataclass(frozen=True)
class ExtractionResult:
    extracted_files: int
    total_extracted_bytes: int
    workspace_path: Path
    extracted_paths: tuple[str, ...]


def validate_member_path(raw_name: str, limits: ExtractionLimits) -> PurePosixPath:
    """Validate and normalize an archive entry path against traversal and OS hazards."""
    if not raw_name or "\x00" in raw_name:
        raise UnsafeArchiveError("Archive entry contains empty path or null byte.")
    if len(raw_name) > limits.max_path_length:
        raise UnsafeArchiveError(f"Archive path exceeds maximum length ({limits.max_path_length}).")
    if raw_name.startswith(("/", "\\")):
        raise UnsafeArchiveError(f"Absolute archive paths are forbidden: {raw_name!r}")
    if len(raw_name) >= 2 and raw_name[1] == ":" and raw_name[0].isalpha():
        raise UnsafeArchiveError(f"Drive-letter paths are forbidden: {raw_name!r}")

    normalized = raw_name.replace("\\", "/")
    raw_parts = [part for part in normalized.split("/") if part]
    if not raw_parts:
        raise UnsafeArchiveError(f"Invalid empty archive entry path: {raw_name!r}")

    for part in raw_parts:
        if part in (".", ".."):
            raise UnsafeArchiveError(f"Path traversal segment forbidden in archive: {raw_name!r}")
        stem = part.split(".", 1)[0].upper()
        if stem in _WINDOWS_RESERVED_NAMES:
            raise UnsafeArchiveError(f"Reserved OS filename forbidden in archive: {raw_name!r}")

    if len(raw_parts) > limits.max_nesting_depth:
        raise UnsafeArchiveError(
            f"Archive nesting depth ({len(raw_parts)}) exceeds limit ({limits.max_nesting_depth})."
        )

    clean = posixpath.normpath("/".join(raw_parts))
    if clean.startswith(("..", "/")):
        raise UnsafeArchiveError(f"Normalized archive path escaped root: {raw_name!r}")
    return PurePosixPath(clean)


def _check_entry_security(info: zipfile.ZipInfo, limits: ExtractionLimits) -> None:
    """Reject symlinks, special files, encrypted entries, and suspicious sizes."""
    if info.flag_bits & 0x1:
        raise UnsafeArchiveError(f"Encrypted ZIP entries are not supported: {info.filename!r}")

    unix_mode = (info.external_attr >> 16) & 0xFFFF
    if unix_mode:
        if stat.S_ISLNK(unix_mode):
            raise UnsafeArchiveError(f"Symlink entries are forbidden in archives: {info.filename!r}")
        if any(
            fn(unix_mode)
            for fn in (stat.S_ISFIFO, stat.S_ISCHR, stat.S_ISBLK, stat.S_ISSOCK)
        ):
            raise UnsafeArchiveError(
                f"Special device/pipe entries are forbidden in archives: {info.filename!r}"
            )

    if info.file_size > limits.max_single_file_bytes:
        raise UnsafeArchiveError(
            f"Archive file {info.filename!r} exceeds max single file size ({limits.max_single_file_bytes} bytes)."
        )


def safe_extract_zip(
    archive_path: Path,
    destination_dir: Path,
    limits: ExtractionLimits | None = None,
) -> ExtractionResult:
    """Safely extract a validated ZIP archive into destination_dir without executing anything."""
    cfg = limits or ExtractionLimits()

    if not archive_path.exists() or not zipfile.is_zipfile(archive_path):
        raise UnsafeArchiveError("Uploaded file is not a valid ZIP archive.")

    if destination_dir.exists():
        shutil.rmtree(destination_dir)
    destination_dir.mkdir(parents=True, exist_ok=True)
    resolved_root = destination_dir.resolve()

    seen_paths: set[str] = set()
    extracted_paths: list[str] = []
    total_bytes = 0
    file_count = 0

    try:
        with zipfile.ZipFile(archive_path, "r") as zf:
            infos = zf.infolist()
            if not infos:
                raise UnsafeArchiveError("Uploaded ZIP archive is empty.")
            if len(infos) > cfg.max_archive_files * 2:
                raise UnsafeArchiveError(
                    f"Archive entry count ({len(infos)}) exceeds structural limit."
                )

            for info in infos:
                if info.is_dir():
                    rel_dir = validate_member_path(info.filename, cfg)
                    target_dir = (resolved_root / rel_dir).resolve()
                    if target_dir != resolved_root and resolved_root not in target_dir.parents:
                        raise UnsafeArchiveError("Archive directory path escaped workspace root.")
                    target_dir.mkdir(parents=True, exist_ok=True)
                    continue

                file_count += 1
                if file_count > cfg.max_archive_files:
                    raise UnsafeArchiveError(
                        f"Archive file count exceeds limit ({cfg.max_archive_files})."
                    )

                _check_entry_security(info, cfg)
                rel_path = validate_member_path(info.filename, cfg)
                rel_str = rel_path.as_posix()
                if rel_str in seen_paths:
                    raise UnsafeArchiveError(f"Duplicate archive entry rejected: {rel_str!r}")
                seen_paths.add(rel_str)

                target_file = (resolved_root / rel_path).resolve()
                if resolved_root not in target_file.parents:
                    raise UnsafeArchiveError(f"Archive path traversal rejected: {info.filename!r}")

                target_file.parent.mkdir(parents=True, exist_ok=True)
                file_bytes = 0
                with zf.open(info, "r") as src, open(target_file, "wb") as dst:
                    while True:
                        chunk = src.read(_CHUNK_SIZE)
                        if not chunk:
                            break
                        file_bytes += len(chunk)
                        total_bytes += len(chunk)

                        if file_bytes > cfg.max_single_file_bytes:
                            raise UnsafeArchiveError(
                                f"File {rel_str!r} exceeded single file size limit during decompression."
                            )
                        if total_bytes > cfg.max_extracted_bytes:
                            raise UnsafeArchiveError(
                                f"Archive exceeded maximum extracted size ({cfg.max_extracted_bytes} bytes)."
                            )
                        if file_bytes >= _RATIO_ENFORCE_MIN_BYTES:
                            compressed_size = max(info.compress_size, 1)
                            if (file_bytes / compressed_size) > cfg.max_compression_ratio:
                                raise UnsafeArchiveError(
                                    f"Decompression bomb suspected in {rel_str!r}: ratio exceeded {cfg.max_compression_ratio}:1."
                                )
                        dst.write(chunk)

                extracted_paths.append(rel_str)
    except UnsafeArchiveError:
        shutil.rmtree(destination_dir, ignore_errors=True)
        raise
    except (zipfile.BadZipFile, OSError, EOFError, RuntimeError) as exc:
        shutil.rmtree(destination_dir, ignore_errors=True)
        raise UnsafeArchiveError(f"Corrupt or unreadable ZIP archive: {exc}") from exc

    if file_count == 0:
        shutil.rmtree(destination_dir, ignore_errors=True)
        raise UnsafeArchiveError("Archive contains directories only and zero extractable files.")

    return ExtractionResult(
        extracted_files=file_count,
        total_extracted_bytes=total_bytes,
        workspace_path=resolved_root,
        extracted_paths=tuple(extracted_paths),
    )


def compute_file_sha256(path: Path) -> str:
    """Compute SHA-256 hex digest for a file without loading it entirely into RAM."""
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        while True:
            chunk = handle.read(_CHUNK_SIZE)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def ensure_safe_workspace_delete(project_dir: Path, storage_root: Path) -> None:
    """Safely delete a project storage directory only if inside storage_root."""
    resolved_root = storage_root.resolve()
    resolved_target = project_dir.resolve()
    if resolved_target == resolved_root or resolved_root not in resolved_target.parents:
        raise ValueError("Refusing to delete directory outside configured storage root.")
    if resolved_target.exists():
        shutil.rmtree(resolved_target)

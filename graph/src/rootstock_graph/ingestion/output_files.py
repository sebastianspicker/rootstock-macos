"""output_files.py - Write command output without ever replacing an input file."""

from __future__ import annotations

import os
import tempfile
from collections.abc import Iterable
from pathlib import Path


def refuse_input_overwrite(output: Path, inputs: Iterable[Path | str | None]) -> None:
    """Raise when ``output`` is one of the inputs: another spelling, a link or a hard link."""
    for source in (Path(value) for value in inputs if value):
        same = output.resolve() == source.resolve()
        # samefile sees through case-insensitive spellings and hard links.
        if same or (output.exists() and source.exists() and os.path.samefile(output, source)):
            raise ValueError("Output must not overwrite a source file")


def check_destination(path: Path) -> None:
    """Raise OSError when ``path`` cannot take a file, before expensive work starts."""
    if path.is_dir():
        raise IsADirectoryError(f"Output is a folder: {path}")
    if not path.parent.is_dir():
        raise FileNotFoundError(f"Output folder does not exist: {path.parent}")
    _refuse_read_only(path)


def _refuse_read_only(path: Path) -> None:
    # Replacing a file would get around the write protection its owner set.
    if path.exists() and not os.access(path, os.W_OK):
        raise PermissionError(f"Output is not writable: {path}")


def write_atomic(path: Path, payload: str, *, private: bool = False) -> None:
    """Replace ``path`` in one step; never truncate a destination or follow its symlink.

    ``private`` output is owner-only; other output keeps the mode of the file it
    replaces, or the default for new files.
    """
    _refuse_read_only(path)
    # Terminals, pipes and /dev/stdout cannot be replaced, only written to.
    if path.exists() and (not path.is_file() or str(path).startswith("/dev/")):
        path.write_text(payload, encoding="utf-8")
        return
    mode = 0o600 if private else _default_mode(path)
    descriptor, temporary = tempfile.mkstemp(dir=path.parent, prefix=".rootstock-", suffix=".tmp")
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            os.fchmod(stream.fileno(), mode)
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        Path(temporary).unlink(missing_ok=True)


def _default_mode(path: Path) -> int:
    if path.exists():
        return path.stat().st_mode & 0o777
    mask = os.umask(0)
    os.umask(mask)
    return 0o666 & ~mask

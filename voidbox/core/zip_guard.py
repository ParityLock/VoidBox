"""Static, non-extracting zip-bomb pre-launch detector using stdlib zipfile.

Inspects only the ZIP central directory headers (zero decompression) to flag
classic high-ratio compression bombs, huge total unpacked sizes, excessive
file counts, and recursive nested-zip bombs (e.g., 42.zip) before execution.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Optional
import zipfile

_ZIP_EXTENSIONS = frozenset({".zip", ".jar", ".apk", ".zipx", ".cbz"})
_ZIP_MAGIC = b"PK\x03\x04"

MAX_SAFE_UNCOMPRESSED_BYTES = 2 * 1024 * 1024 * 1024  # 2 GB
MAX_SAFE_ENTRY_COUNT = 5000
MAX_SAFE_RATIO = 100.0
MIN_BYTES_FOR_RATIO_CHECK = 50 * 1024 * 1024  # 50 MB
MAX_SAFE_NESTED_ZIPS = 10


def inspect_zip_bomb(
    file_path: str | Path,
    *,
    max_uncompressed_bytes: int = MAX_SAFE_UNCOMPRESSED_BYTES,
    max_entries: int = MAX_SAFE_ENTRY_COUNT,
    max_ratio: float = MAX_SAFE_RATIO,
    min_ratio_bytes: int = MIN_BYTES_FOR_RATIO_CHECK,
    max_nested_zips: int = MAX_SAFE_NESTED_ZIPS,
) -> Optional[dict[str, Any]]:
    """Return a finding dict if `file_path` looks like a zip bomb, else None."""
    p = Path(file_path)
    if not p.is_file():
        return None

    ext = p.suffix.lower()
    is_zip_candidate = ext in _ZIP_EXTENSIONS
    if not is_zip_candidate:
        try:
            with p.open("rb") as fh:
                if fh.read(4) == _ZIP_MAGIC:
                    is_zip_candidate = True
        except Exception:
            return None
    if not is_zip_candidate:
        return None

    try:
        with zipfile.ZipFile(p, "r") as zf:
            infos = zf.infolist()
    except Exception:
        return None

    entry_count = len(infos)
    total_uncompressed = 0
    total_compressed = 0
    nested_zips = 0
    for info in infos:
        total_uncompressed += max(0, int(info.file_size))
        total_compressed += max(0, int(info.compress_size))
        if info.filename.lower().endswith(".zip"):
            nested_zips += 1

    try:
        archive_size = p.stat().st_size
    except Exception:
        archive_size = total_compressed
    denom = max(1, total_compressed, archive_size)
    ratio = float(total_uncompressed) / float(denom)

    reasons: list[str] = []
    if total_uncompressed > max_uncompressed_bytes:
        gb = total_uncompressed / (1024 ** 3)
        reasons.append(f"declared unpacked size is {gb:.2f} GB (> {max_uncompressed_bytes / (1024 ** 3):.1f} GB)")
    if total_uncompressed >= min_ratio_bytes and ratio >= max_ratio:
        reasons.append(f"extreme compression ratio {ratio:.0f}:1 ({total_uncompressed / (1024 ** 2):.1f} MB unpacked)")
    if entry_count > max_entries:
        reasons.append(f"excessive archive entries ({entry_count:,} files)")
    if nested_zips >= max_nested_zips:
        reasons.append(f"recursive nested archive pattern ({nested_zips} inner .zip files)")

    if not reasons:
        return None

    return {
        "path": str(p),
        "filename": p.name,
        "archive_size_bytes": archive_size,
        "uncompressed_bytes": total_uncompressed,
        "compression_ratio": round(ratio, 1),
        "entry_count": entry_count,
        "nested_zips": nested_zips,
        "reasons": reasons,
        "summary": "; ".join(reasons),
    }

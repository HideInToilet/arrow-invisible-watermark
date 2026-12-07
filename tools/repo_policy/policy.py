"""Typed single-source policy invariants for arrow-invisible-watermark."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class ArrowRepoPolicy:
    banned_owners: tuple[str, ...] = ("lylei5", "liylei666-hub")
    expected_format: str = "arrow-vector-v5"
    expected_release: str = "vector-v5-counts-20261108"
    expected_max_image_bytes: int = 20 * 1024 * 1024
    expected_max_pixels: int = 40_000_000
    master_svg_relpath: str = "samples/v5/ARROW_master.svg"
    sample_json_relpath: str = "samples/v5/ARROW_13800138000.json"
    max_agents_md_bytes: int = 1500
    forbidden_tracked_suffixes: tuple[str, ...] = (
        ".sqlite3",
        ".sqlite3-wal",
        ".sqlite3-shm",
        ".db",
        ".env",
        ".pem",
        ".key",
        ".secret",
    )


POLICY = ArrowRepoPolicy()

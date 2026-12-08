"""Base parser interface and cross-platform timestamp normalization utilities."""

from __future__ import annotations

import re
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Optional, Tuple

from trace.models import NormalizedEvent

_SYSLOG_RE = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})"
)


def normalize_timestamp(
    raw_ts: Optional[str | int | float],
    default_year: Optional[int] = None,
) -> Tuple[str, str, str]:
    """Return (timestamp_original, timestamp_utc, precision).

    Never fabricates a timestamp when unknown; falls back to 'unknown' if unparseable.
    """
    if raw_ts is None or raw_ts == "":
        return ("unknown", "unknown", "unknown")

    raw_str = str(raw_ts).strip()

    # Epoch seconds or microseconds (e.g. journald __REALTIME_TIMESTAMP)
    if raw_str.isdigit():
        val = int(raw_str)
        try:
            if val > 10**14:  # microseconds
                dt = datetime.fromtimestamp(val / 1_000_000.0, tz=timezone.utc)
                return (raw_str, dt.strftime("%Y-%m-%dT%H:%M:%SZ"), "millisecond")
            if val > 10**11:  # milliseconds
                dt = datetime.fromtimestamp(val / 1_000.0, tz=timezone.utc)
                return (raw_str, dt.strftime("%Y-%m-%dT%H:%M:%SZ"), "millisecond")
            if val > 10**8:  # seconds
                dt = datetime.fromtimestamp(val, tz=timezone.utc)
                return (raw_str, dt.strftime("%Y-%m-%dT%H:%M:%SZ"), "second")
        except (OSError, OverflowError, ValueError):
            pass

    # ISO-8601 variants
    iso_candidate = raw_str.replace("Z", "+00:00")
    # Handle space separator and macOS unified log format like "2026-12-08 10:03:00.123456+0530"
    if re.match(r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}", iso_candidate):
        iso_candidate = iso_candidate.replace(" ", "T", 1)
    if re.search(r"[+-]\d{4}$", iso_candidate):
        iso_candidate = iso_candidate[:-2] + ":" + iso_candidate[-2:]

    try:
        dt = datetime.fromisoformat(iso_candidate)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
            precision = "second"
        else:
            dt = dt.astimezone(timezone.utc)
            precision = "second"
        return (raw_str, dt.strftime("%Y-%m-%dT%H:%M:%SZ"), precision)
    except ValueError:
        pass

    # Common date formats
    for fmt in (
        "%Y-%m-%d %H:%M:%S",
        "%Y/%m/%d %H:%M:%S",
        "%m/%d/%Y %H:%M:%S",
        "%d/%b/%Y:%H:%M:%S %z",
    ):
        try:
            dt = datetime.strptime(raw_str, fmt)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            else:
                dt = dt.astimezone(timezone.utc)
            return (raw_str, dt.strftime("%Y-%m-%dT%H:%M:%SZ"), "second")
        except ValueError:
            continue

    # Syslog "Dec  8 10:03:00"
    m = _SYSLOG_RE.match(raw_str)
    if m:
        year = default_year or datetime.now(timezone.utc).year
        try:
            dt = datetime.strptime(
                f"{year} {m.group('month')} {m.group('day')} {m.group('time')}",
                "%Y %b %d %H:%M:%S",
            ).replace(tzinfo=timezone.utc)
            return (raw_str, dt.strftime("%Y-%m-%dT%H:%M:%SZ"), "second")
        except ValueError:
            pass

    return (raw_str, "unknown", "unknown")


@dataclass
class ParseResult:
    events: List[NormalizedEvent] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)


class BaseParser(ABC):
    name: str = "base_parser"
    version: str = "2.0.0"

    @abstractmethod
    def can_parse(self, file_path: Path, sample_bytes: bytes) -> bool:
        """Return True if this parser handles the given file."""

    @abstractmethod
    def parse(
        self,
        file_path: Path,
        evidence_id: str,
        host_id: str = "unknown-host",
        start_event_seq: int = 1,
    ) -> ParseResult:
        """Parse file into NormalizedEvents without mutating source files."""

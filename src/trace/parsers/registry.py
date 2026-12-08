"""Format detector and modular parser registry."""

from __future__ import annotations

from pathlib import Path
from typing import List, Optional

from trace.parsers.base import BaseParser
from trace.parsers.crash_parser import GenericCrashParser
from trace.parsers.linux_parser import LinuxJournalParser, LinuxSyslogParser
from trace.parsers.macos_parser import MacOSDiagnosticParser, MacOSUnifiedLogParser
from trace.parsers.network_parser import NetworkLogParser
from trace.parsers.windows_parser import WindowsEventParser


class ParserRegistry:
    def __init__(self) -> None:
        self._parsers: List[BaseParser] = [
            WindowsEventParser(),
            MacOSDiagnosticParser(),
            MacOSUnifiedLogParser(),
            LinuxJournalParser(),
            NetworkLogParser(),
            GenericCrashParser(),
            LinuxSyslogParser(),
        ]

    def register(self, parser: BaseParser) -> None:
        self._parsers.insert(0, parser)

    def detect(self, file_path: Path) -> Optional[BaseParser]:
        try:
            with file_path.open("rb") as fh:
                sample = fh.read(4096)
        except OSError:
            return None

        for parser in self._parsers:
            if parser.can_parse(file_path, sample):
                return parser
        return None

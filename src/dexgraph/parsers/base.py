"""Base parser interface for log formats."""

from abc import ABC, abstractmethod
from typing import Dict, Any, Iterator, Optional
from dataclasses import dataclass
from datetime import datetime


@dataclass
class LogEvent:
    """Normalized log event structure."""
    timestamp: datetime
    source: str
    level: str
    message: str
    raw_data: Dict[str, Any]
    event_type: Optional[str] = None
    user: Optional[str] = None
    host: Optional[str] = None
    process: Optional[str] = None
    pid: Optional[int] = None


class BaseParser(ABC):
    """Abstract base class for log parsers."""
    
    def __init__(self, config: Optional[Dict[str, Any]] = None):
        """Initialize parser with optional configuration."""
        self.config = config or {}
    
    @abstractmethod
    def parse_line(self, line: str) -> Optional[LogEvent]:
        """Parse a single log line into a LogEvent."""
        pass
    
    @abstractmethod
    def detect_format(self, sample_lines: list[str]) -> bool:
        """Detect if this parser can handle the given sample lines."""
        pass
    
    def parse_file(self, file_path: str) -> Iterator[LogEvent]:
        """Parse an entire log file."""
        with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
            for line_num, line in enumerate(f, 1):
                line = line.strip()
                if not line:
                    continue
                
                try:
                    event = self.parse_line(line)
                    if event:
                        yield event
                except Exception as e:
                    # Log parsing error but continue
                    print(f"Error parsing line {line_num}: {e}")
                    continue
    
    @property
    @abstractmethod
    def format_name(self) -> str:
        """Return the name of this log format."""
        pass
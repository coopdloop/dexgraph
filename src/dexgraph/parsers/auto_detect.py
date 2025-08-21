"""Auto-detection of log formats."""

from typing import List, Type, Optional
from .base import BaseParser
from .json_parser import JSONParser
from .syslog import SyslogParser


class AutoDetector:
    """Automatically detect log format from sample data."""
    
    PARSERS: List[Type[BaseParser]] = [
        JSONParser,
        SyslogParser,
    ]
    
    def __init__(self):
        """Initialize auto-detector with available parsers."""
        self.parser_instances = [parser_class() for parser_class in self.PARSERS]
    
    def detect_format(self, file_path: str, sample_size: int = 10) -> Optional[BaseParser]:
        """
        Detect log format from file.
        
        Args:
            file_path: Path to log file
            sample_size: Number of lines to sample for detection
            
        Returns:
            Parser instance that can handle the format, or None
        """
        # Read sample lines
        sample_lines = []
        try:
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                for i, line in enumerate(f):
                    if i >= sample_size:
                        break
                    line = line.strip()
                    if line:  # Skip empty lines
                        sample_lines.append(line)
        except Exception as e:
            print(f"Error reading file {file_path}: {e}")
            return None
        
        if not sample_lines:
            return None
        
        # Test each parser
        for parser in self.parser_instances:
            if parser.detect_format(sample_lines):
                return parser
        
        return None
    
    def get_parser_by_name(self, format_name: str) -> Optional[BaseParser]:
        """Get parser instance by format name."""
        for parser in self.parser_instances:
            if parser.format_name == format_name:
                return parser
        return None
    
    def list_supported_formats(self) -> List[str]:
        """List all supported log formats."""
        return [parser.format_name for parser in self.parser_instances]


# Global auto-detector instance
auto_detector = AutoDetector()
"""Syslog format parser."""

import re
from datetime import datetime
from typing import Optional, Match

from .base import BaseParser, LogEvent


class SyslogParser(BaseParser):
    """Parser for syslog formatted logs."""
    
    # RFC3164 syslog pattern
    SYSLOG_PATTERN = re.compile(
        r'^(?P<priority>\<\d+\>)?'
        r'(?P<timestamp>\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+'
        r'(?P<hostname>\S+)\s+'
        r'(?P<process>\S+?)(?:\[(?P<pid>\d+)\])?\s*:\s*'
        r'(?P<message>.*)'
    )
    
    # RFC5424 syslog pattern
    RFC5424_PATTERN = re.compile(
        r'^(?P<priority>\<\d+\>)'
        r'(?P<version>\d+)\s+'
        r'(?P<timestamp>\S+)\s+'
        r'(?P<hostname>\S+)\s+'
        r'(?P<appname>\S+)\s+'
        r'(?P<procid>\S+)\s+'
        r'(?P<msgid>\S+)\s+'
        r'(?P<structured_data>\S+)\s+'
        r'(?P<message>.*)'
    )
    
    @property
    def format_name(self) -> str:
        return "syslog"
    
    def detect_format(self, sample_lines: list[str]) -> bool:
        """Detect if this is syslog format."""
        syslog_count = 0
        for line in sample_lines[:5]:
            if self.SYSLOG_PATTERN.match(line) or self.RFC5424_PATTERN.match(line):
                syslog_count += 1
        
        return syslog_count / len(sample_lines) >= 0.6
    
    def parse_line(self, line: str) -> Optional[LogEvent]:
        """Parse a syslog line."""
        # Try RFC3164 first
        match = self.SYSLOG_PATTERN.match(line.strip())
        if match:
            return self._parse_rfc3164(match, line)
        
        # Try RFC5424
        match = self.RFC5424_PATTERN.match(line.strip())
        if match:
            return self._parse_rfc5424(match, line)
        
        return None
    
    def _parse_rfc3164(self, match: Match, raw_line: str) -> LogEvent:
        """Parse RFC3164 syslog format."""
        groups = match.groupdict()
        
        # Parse timestamp
        timestamp_str = groups.get('timestamp', '')
        try:
            # Add current year since RFC3164 doesn't include it
            current_year = datetime.now().year
            timestamp = datetime.strptime(f"{current_year} {timestamp_str}", "%Y %b %d %H:%M:%S")
        except ValueError:
            timestamp = datetime.now()
        
        # Parse priority
        priority_str = groups.get('priority', '<30>')  # Default to info
        priority = int(priority_str.strip('<>')) if priority_str else 30
        
        # Extract facility and severity
        facility = priority >> 3
        severity = priority & 0x07
        
        # Map severity to level
        severity_map = {
            0: 'EMERGENCY',
            1: 'ALERT', 
            2: 'CRITICAL',
            3: 'ERROR',
            4: 'WARNING',
            5: 'NOTICE',
            6: 'INFO',
            7: 'DEBUG'
        }
        level = severity_map.get(severity, 'INFO')
        
        # Extract other fields
        host = groups.get('hostname', 'unknown')
        process = groups.get('process', 'unknown')
        pid_str = groups.get('pid')
        pid = int(pid_str) if pid_str and pid_str.isdigit() else None
        message = groups.get('message', '')
        
        return LogEvent(
            timestamp=timestamp,
            source='syslog',
            level=level,
            message=message,
            raw_data={
                'facility': facility,
                'severity': severity,
                'priority': priority,
                'raw_line': raw_line
            },
            host=host,
            process=process,
            pid=pid
        )
    
    def _parse_rfc5424(self, match: Match, raw_line: str) -> LogEvent:
        """Parse RFC5424 syslog format."""
        groups = match.groupdict()
        
        # Parse timestamp
        timestamp_str = groups.get('timestamp', '')
        try:
            timestamp = datetime.fromisoformat(timestamp_str.replace('Z', '+00:00'))
        except ValueError:
            timestamp = datetime.now()
        
        # Parse priority
        priority_str = groups.get('priority', '<30>')
        priority = int(priority_str.strip('<>'))
        
        # Extract facility and severity
        facility = priority >> 3
        severity = priority & 0x07
        
        # Map severity to level
        severity_map = {
            0: 'EMERGENCY',
            1: 'ALERT',
            2: 'CRITICAL', 
            3: 'ERROR',
            4: 'WARNING',
            5: 'NOTICE',
            6: 'INFO',
            7: 'DEBUG'
        }
        level = severity_map.get(severity, 'INFO')
        
        # Extract other fields
        host = groups.get('hostname', 'unknown')
        process = groups.get('appname', 'unknown')
        procid = groups.get('procid', '-')
        pid = int(procid) if procid.isdigit() else None
        message = groups.get('message', '')
        
        return LogEvent(
            timestamp=timestamp,
            source='syslog',
            level=level,
            message=message,
            raw_data={
                'facility': facility,
                'severity': severity,
                'priority': priority,
                'version': groups.get('version'),
                'msgid': groups.get('msgid'),
                'structured_data': groups.get('structured_data'),
                'raw_line': raw_line
            },
            host=host,
            process=process,
            pid=pid
        )
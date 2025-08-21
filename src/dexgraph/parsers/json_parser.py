"""JSON log format parser."""

import json
from datetime import datetime
from typing import Optional, Dict, Any
from dateutil import parser as date_parser

from .base import BaseParser, LogEvent


class JSONParser(BaseParser):
    """Parser for JSON formatted logs."""
    
    @property
    def format_name(self) -> str:
        return "json"
    
    def detect_format(self, sample_lines: list[str]) -> bool:
        """Detect if this is JSON format."""
        json_count = 0
        for line in sample_lines[:5]:  # Check first 5 lines
            try:
                json.loads(line.strip())
                json_count += 1
            except (json.JSONDecodeError, ValueError):
                continue
        
        # If at least 60% of sample lines are valid JSON
        return json_count / len(sample_lines) >= 0.6
    
    def parse_file(self, file_path: str):
        """Parse JSON file that could be array or line-delimited JSON."""
        with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
            content = f.read().strip()
            
            # Try to parse as JSON array first
            try:
                data = json.loads(content)
                if isinstance(data, list):
                    for item in data:
                        if isinstance(item, dict):
                            event = self._parse_json_object(item)
                            if event:
                                yield event
                    return
                elif isinstance(data, dict):
                    # Single JSON object
                    event = self._parse_json_object(data)
                    if event:
                        yield event
                    return
            except (json.JSONDecodeError, ValueError):
                pass
            
            # Fall back to line-by-line parsing
            for line_num, line in enumerate(content.split('\n'), 1):
                line = line.strip()
                if not line:
                    continue
                
                try:
                    event = self.parse_line(line)
                    if event:
                        yield event
                except Exception as e:
                    print(f"Error parsing line {line_num}: {e}")
                    continue
    
    def parse_line(self, line: str) -> Optional[LogEvent]:
        """Parse a JSON log line."""
        try:
            data = json.loads(line.strip())
            return self._parse_json_object(data)
        except (json.JSONDecodeError, ValueError, KeyError) as e:
            return None
    
    def _parse_json_object(self, data: Dict[str, Any]) -> Optional[LogEvent]:
        """Parse a JSON object into a LogEvent."""
        try:
            # Extract timestamp
            timestamp = self._extract_timestamp(data)
            
            # Extract common fields
            source = data.get('source', data.get('logger', 'unknown'))
            level = data.get('level', data.get('severity', 'info')).upper()
            message = data.get('message', data.get('msg', str(data)))
            
            # Extract optional fields
            event_type = data.get('event_type', data.get('type'))
            user = data.get('user', data.get('username', data.get('user_name')))
            host = data.get('host', data.get('hostname', data.get('server')))
            process = data.get('process', data.get('service', data.get('app')))
            pid = data.get('pid', data.get('process_id'))
            
            if isinstance(pid, str) and pid.isdigit():
                pid = int(pid)
            elif not isinstance(pid, int):
                pid = None
            
            return LogEvent(
                timestamp=timestamp,
                source=source,
                level=level,
                message=message,
                raw_data=data,
                event_type=event_type,
                user=user,
                host=host,
                process=process,
                pid=pid
            )
            
        except Exception as e:
            return None
    
    def _extract_timestamp(self, data: Dict[str, Any]) -> datetime:
        """Extract timestamp from JSON data."""
        timestamp_fields = [
            'timestamp', 'time', '@timestamp', 'datetime', 
            'created_at', 'event_time', 'log_time'
        ]
        
        for field in timestamp_fields:
            if field in data:
                timestamp_value = data[field]
                break
        else:
            # No timestamp found, use current time
            return datetime.now()
        
        # Parse timestamp
        if isinstance(timestamp_value, (int, float)):
            # Unix timestamp
            return datetime.fromtimestamp(timestamp_value)
        elif isinstance(timestamp_value, str):
            try:
                # Try to parse as ISO format or other common formats
                return date_parser.parse(timestamp_value)
            except (ValueError, TypeError):
                return datetime.now()
        else:
            return datetime.now()
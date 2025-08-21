"""Input validation utilities for DexGraph."""

import re
import os
from pathlib import Path
from typing import Any, List, Dict, Optional, Union

from .exceptions import ValidationError


class Validator:
    """Base validator class."""
    
    @staticmethod
    def validate_required(value: Any, field_name: str) -> Any:
        """Validate that a value is provided (not None or empty)."""
        if value is None or (isinstance(value, str) and not value.strip()):
            raise ValidationError(
                f"Field '{field_name}' is required",
                field=field_name,
                value=str(value) if value is not None else "None",
                user_message=f"{field_name} is required and cannot be empty"
            )
        return value
    
    @staticmethod
    def validate_string(value: Any, field_name: str, min_length: int = 1, max_length: int = 1000) -> str:
        """Validate string input with length constraints."""
        if not isinstance(value, str):
            raise ValidationError(
                f"Field '{field_name}' must be a string",
                field=field_name,
                value=str(value),
                user_message=f"{field_name} must be text"
            )
        
        if len(value) < min_length:
            raise ValidationError(
                f"Field '{field_name}' must be at least {min_length} characters",
                field=field_name,
                value=value,
                user_message=f"{field_name} must be at least {min_length} characters long"
            )
        
        if len(value) > max_length:
            raise ValidationError(
                f"Field '{field_name}' cannot exceed {max_length} characters",
                field=field_name,
                value=value[:50] + "..." if len(value) > 50 else value,
                user_message=f"{field_name} cannot be longer than {max_length} characters"
            )
        
        return value
    
    @staticmethod
    def validate_integer(
        value: Any, 
        field_name: str, 
        min_value: Optional[int] = None, 
        max_value: Optional[int] = None
    ) -> int:
        """Validate integer input with range constraints."""
        try:
            int_value = int(value)
        except (ValueError, TypeError):
            raise ValidationError(
                f"Field '{field_name}' must be an integer",
                field=field_name,
                value=str(value),
                user_message=f"{field_name} must be a whole number"
            )
        
        if min_value is not None and int_value < min_value:
            raise ValidationError(
                f"Field '{field_name}' must be at least {min_value}",
                field=field_name,
                value=str(int_value),
                user_message=f"{field_name} must be at least {min_value}"
            )
        
        if max_value is not None and int_value > max_value:
            raise ValidationError(
                f"Field '{field_name}' cannot exceed {max_value}",
                field=field_name,
                value=str(int_value),
                user_message=f"{field_name} cannot be greater than {max_value}"
            )
        
        return int_value
    
    @staticmethod
    def validate_float(
        value: Any,
        field_name: str,
        min_value: Optional[float] = None,
        max_value: Optional[float] = None
    ) -> float:
        """Validate float input with range constraints."""
        try:
            float_value = float(value)
        except (ValueError, TypeError):
            raise ValidationError(
                f"Field '{field_name}' must be a number",
                field=field_name,
                value=str(value),
                user_message=f"{field_name} must be a decimal number"
            )
        
        if min_value is not None and float_value < min_value:
            raise ValidationError(
                f"Field '{field_name}' must be at least {min_value}",
                field=field_name,
                value=str(float_value),
                user_message=f"{field_name} must be at least {min_value}"
            )
        
        if max_value is not None and float_value > max_value:
            raise ValidationError(
                f"Field '{field_name}' cannot exceed {max_value}",
                field=field_name,
                value=str(float_value),
                user_message=f"{field_name} cannot be greater than {max_value}"
            )
        
        return float_value
    
    @staticmethod
    def validate_choice(value: Any, field_name: str, choices: List[Any]) -> Any:
        """Validate that value is one of the allowed choices."""
        if value not in choices:
            raise ValidationError(
                f"Field '{field_name}' must be one of: {choices}",
                field=field_name,
                value=str(value),
                user_message=f"{field_name} must be one of: {', '.join(map(str, choices))}"
            )
        return value
    
    @staticmethod
    def validate_email(value: str, field_name: str) -> str:
        """Validate email address format."""
        email_pattern = r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$'
        if not re.match(email_pattern, value):
            raise ValidationError(
                f"Field '{field_name}' is not a valid email address",
                field=field_name,
                value=value,
                user_message=f"{field_name} must be a valid email address"
            )
        return value
    
    @staticmethod
    def validate_file_path(value: str, field_name: str, must_exist: bool = True) -> Path:
        """Validate file path."""
        try:
            path = Path(value)
        except Exception as e:
            raise ValidationError(
                f"Field '{field_name}' is not a valid path: {e}",
                field=field_name,
                value=value,
                user_message=f"{field_name} is not a valid file path"
            )
        
        if must_exist and not path.exists():
            raise ValidationError(
                f"File does not exist: {value}",
                field=field_name,
                value=value,
                user_message=f"File '{value}' does not exist"
            )
        
        if must_exist and not path.is_file():
            raise ValidationError(
                f"Path is not a file: {value}",
                field=field_name,
                value=value,
                user_message=f"'{value}' is not a file"
            )
        
        return path
    
    @staticmethod
    def validate_directory_path(value: str, field_name: str, must_exist: bool = True) -> Path:
        """Validate directory path."""
        try:
            path = Path(value)
        except Exception as e:
            raise ValidationError(
                f"Field '{field_name}' is not a valid path: {e}",
                field=field_name,
                value=value,
                user_message=f"{field_name} is not a valid directory path"
            )
        
        if must_exist and not path.exists():
            raise ValidationError(
                f"Directory does not exist: {value}",
                field=field_name,
                value=value,
                user_message=f"Directory '{value}' does not exist"
            )
        
        if must_exist and not path.is_dir():
            raise ValidationError(
                f"Path is not a directory: {value}",
                field=field_name,
                value=value,
                user_message=f"'{value}' is not a directory"
            )
        
        return path
    
    @staticmethod
    def validate_url(value: str, field_name: str, schemes: List[str] = None) -> str:
        """Validate URL format."""
        if schemes is None:
            schemes = ['http', 'https']
        
        url_pattern = re.compile(
            r'^(?:(?:' + '|'.join(schemes) + r')://)' 
            r'(?:(?:[A-Z0-9](?:[A-Z0-9-]{0,61}[A-Z0-9])?\.)+[A-Z]{2,6}\.?|'
            r'localhost|'
            r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})'
            r'(?::\d+)?'
            r'(?:/?|[/?]\S+)$', re.IGNORECASE
        )
        
        if not url_pattern.match(value):
            raise ValidationError(
                f"Field '{field_name}' is not a valid URL",
                field=field_name,
                value=value,
                user_message=f"{field_name} must be a valid URL (e.g., https://example.com)"
            )
        
        return value
    
    @staticmethod
    def validate_regex(value: str, field_name: str, pattern: str, message: str = None) -> str:
        """Validate string against a regex pattern."""
        if not re.match(pattern, value):
            user_msg = message or f"{field_name} format is invalid"
            raise ValidationError(
                f"Field '{field_name}' does not match required pattern: {pattern}",
                field=field_name,
                value=value,
                user_message=user_msg
            )
        
        return value


class ProjectValidator:
    """Validator for project-related inputs."""
    
    @staticmethod
    def validate_project_name(name: str) -> str:
        """Validate project name."""
        Validator.validate_required(name, "project_name")
        Validator.validate_string(name, "project_name", min_length=2, max_length=100)
        
        # Check for invalid characters
        if not re.match(r'^[a-zA-Z0-9\s\-_\.]+$', name):
            raise ValidationError(
                f"Project name contains invalid characters: {name}",
                field="project_name",
                value=name,
                user_message="Project name can only contain letters, numbers, spaces, hyphens, underscores, and periods"
            )
        
        return name.strip()
    
    @staticmethod
    def validate_project_description(description: str) -> str:
        """Validate project description."""
        if description:
            Validator.validate_string(description, "project_description", min_length=0, max_length=500)
        return description.strip() if description else ""


class AnalysisValidator:
    """Validator for analysis-related inputs."""
    
    @staticmethod
    def validate_analysis_modules(modules: str) -> List[str]:
        """Validate analysis modules list."""
        Validator.validate_required(modules, "modules")
        
        valid_modules = ['detection', 'traffic', 'anomaly', 'gap', 'mitre']
        module_list = [m.strip() for m in modules.split(',')]
        
        for module in module_list:
            Validator.validate_choice(module, "module", valid_modules)
        
        return module_list
    
    @staticmethod
    def validate_confidence_threshold(threshold: Union[str, float]) -> float:
        """Validate confidence threshold."""
        threshold_value = Validator.validate_float(
            threshold, 
            "confidence_threshold", 
            min_value=0.0, 
            max_value=1.0
        )
        return threshold_value
    
    @staticmethod
    def validate_log_format(format_name: str) -> str:
        """Validate log format."""
        valid_formats = ['auto', 'json', 'syslog', 'cim', 'cef']
        return Validator.validate_choice(format_name, "log_format", valid_formats)


class ConnectorValidator:
    """Validator for connector-related inputs."""
    
    @staticmethod
    def validate_hostname(hostname: str) -> str:
        """Validate hostname or IP address."""
        Validator.validate_required(hostname, "hostname")
        Validator.validate_string(hostname, "hostname", min_length=1, max_length=255)
        
        # Basic hostname/IP validation
        hostname_pattern = r'^(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)*[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?$'
        ip_pattern = r'^(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$'
        
        if not (re.match(hostname_pattern, hostname) or re.match(ip_pattern, hostname)):
            raise ValidationError(
                f"Invalid hostname or IP address: {hostname}",
                field="hostname",
                value=hostname,
                user_message="Hostname must be a valid domain name or IP address"
            )
        
        return hostname
    
    @staticmethod
    def validate_port(port: Union[str, int]) -> int:
        """Validate port number."""
        port_value = Validator.validate_integer(port, "port", min_value=1, max_value=65535)
        return port_value
    
    @staticmethod
    def validate_credentials(username: str, password: str) -> tuple:
        """Validate username and password."""
        Validator.validate_required(username, "username")
        Validator.validate_string(username, "username", min_length=1, max_length=100)
        
        Validator.validate_required(password, "password")
        Validator.validate_string(password, "password", min_length=1, max_length=500)
        
        return username.strip(), password


class FileValidator:
    """Validator for file-related inputs."""
    
    @staticmethod
    def validate_log_file(file_path: str) -> Path:
        """Validate log file path and accessibility."""
        path = Validator.validate_file_path(file_path, "log_file", must_exist=True)
        
        # Check file size (limit to 1GB for safety)
        max_size = 1024 * 1024 * 1024  # 1GB
        try:
            file_size = path.stat().st_size
            if file_size > max_size:
                raise ValidationError(
                    f"File too large: {file_size} bytes (max: {max_size})",
                    field="log_file",
                    value=str(path),
                    user_message=f"Log file is too large. Maximum size is 1GB, but file is {file_size / (1024*1024*1024):.2f}GB"
                )
        except OSError as e:
            raise ValidationError(
                f"Cannot access file: {e}",
                field="log_file",
                value=str(path),
                user_message=f"Cannot access file '{path}'. Check file permissions."
            )
        
        # Check if file appears to be readable
        try:
            with open(path, 'r', encoding='utf-8') as f:
                f.read(1024)  # Try to read first 1KB
        except UnicodeDecodeError:
            # Try binary mode for non-UTF-8 files
            try:
                with open(path, 'rb') as f:
                    f.read(1024)
            except Exception as e:
                raise ValidationError(
                    f"Cannot read file: {e}",
                    field="log_file",
                    value=str(path),
                    user_message=f"Cannot read file '{path}'. File may be corrupted or in an unsupported format."
                )
        except Exception as e:
            raise ValidationError(
                f"Cannot read file: {e}",
                field="log_file",
                value=str(path),
                user_message=f"Cannot read file '{path}'. Check file permissions and format."
            )
        
        return path


# Convenience functions for common validations
def validate_project_id(project_id: Union[str, int]) -> int:
    """Validate project ID."""
    return Validator.validate_integer(project_id, "project_id", min_value=1)


def validate_analysis_name(name: str) -> str:
    """Validate analysis run name."""
    Validator.validate_required(name, "analysis_name")
    return Validator.validate_string(name, "analysis_name", min_length=1, max_length=200)


def validate_export_format(format_name: str) -> str:
    """Validate export format."""
    valid_formats = ['json', 'csv', 'html', 'yaml']
    return Validator.validate_choice(format_name, "export_format", valid_formats)
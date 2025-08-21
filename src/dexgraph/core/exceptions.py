"""Custom exceptions for DexGraph with standardized error handling."""

import logging
from typing import Optional, Dict, Any
from enum import Enum


class ErrorSeverity(Enum):
    """Error severity levels."""
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class ErrorCategory(Enum):
    """Error categories for classification."""
    CONFIGURATION = "configuration"
    DATABASE = "database"
    NETWORK = "network"
    AUTHENTICATION = "authentication"
    VALIDATION = "validation"
    PARSING = "parsing"
    ANALYSIS = "analysis"
    PLATFORM = "platform"
    LLM = "llm"
    SYSTEM = "system"


class DexGraphError(Exception):
    """Base exception for DexGraph with enhanced error handling."""
    
    def __init__(
        self,
        message: str,
        error_code: Optional[str] = None,
        severity: ErrorSeverity = ErrorSeverity.MEDIUM,
        category: ErrorCategory = ErrorCategory.SYSTEM,
        details: Optional[Dict[str, Any]] = None,
        user_message: Optional[str] = None,
        recovery_suggestions: Optional[list] = None
    ):
        """
        Initialize DexGraph error with comprehensive details.
        
        Args:
            message: Technical error message for logs
            error_code: Unique error code for tracking
            severity: Error severity level
            category: Error category
            details: Additional error context
            user_message: User-friendly error message
            recovery_suggestions: List of suggested recovery actions
        """
        super().__init__(message)
        self.message = message
        self.error_code = error_code or f"{category.value.upper()}_ERROR"
        self.severity = severity
        self.category = category
        self.details = details or {}
        self.user_message = user_message or message
        self.recovery_suggestions = recovery_suggestions or []
        
        # Log the error automatically
        self._log_error()
    
    def _log_error(self):
        """Log the error with appropriate level."""
        logger = logging.getLogger(f"dexgraph.errors.{self.category.value}")
        
        log_data = {
            'error_code': self.error_code,
            'category': self.category.value,
            'severity': self.severity.value,
            'details': self.details
        }
        
        if self.severity in (ErrorSeverity.CRITICAL, ErrorSeverity.HIGH):
            logger.error(f"{self.error_code}: {self.message}", extra=log_data)
        elif self.severity == ErrorSeverity.MEDIUM:
            logger.warning(f"{self.error_code}: {self.message}", extra=log_data)
        else:
            logger.info(f"{self.error_code}: {self.message}", extra=log_data)
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert error to dictionary for API responses."""
        return {
            'error_code': self.error_code,
            'message': self.user_message,
            'severity': self.severity.value,
            'category': self.category.value,
            'details': self.details,
            'recovery_suggestions': self.recovery_suggestions
        }
    
    def __str__(self) -> str:
        """String representation showing user-friendly message."""
        return self.user_message


class ConfigError(DexGraphError):
    """Configuration related errors."""
    
    def __init__(self, message: str, config_key: Optional[str] = None, **kwargs):
        super().__init__(
            message,
            error_code="CONFIG_ERROR",
            severity=ErrorSeverity.HIGH,
            category=ErrorCategory.CONFIGURATION,
            details={'config_key': config_key} if config_key else {},
            recovery_suggestions=[
                "Check your configuration file (~/.dexgraph/config.yaml)",
                "Verify environment variables are set correctly",
                "Run 'dexgraph config show' to see current configuration"
            ],
            **kwargs
        )


class DatabaseError(DexGraphError):
    """Database related errors."""
    
    def __init__(self, message: str, operation: Optional[str] = None, **kwargs):
        super().__init__(
            message,
            error_code="DATABASE_ERROR",
            severity=ErrorSeverity.HIGH,
            category=ErrorCategory.DATABASE,
            details={'operation': operation} if operation else {},
            recovery_suggestions=[
                "Check database connection settings",
                "Ensure database is accessible",
                "Try running 'dexgraph init' to reinitialize database"
            ],
            **kwargs
        )


class ValidationError(DexGraphError):
    """Input validation errors."""
    
    def __init__(self, message: str, field: Optional[str] = None, value: Optional[str] = None, **kwargs):
        super().__init__(
            message,
            error_code="VALIDATION_ERROR",
            severity=ErrorSeverity.MEDIUM,
            category=ErrorCategory.VALIDATION,
            details={'field': field, 'value': value} if field else {},
            recovery_suggestions=[
                "Check input parameters and try again",
                "Refer to documentation for valid input formats"
            ],
            **kwargs
        )


class ParserError(DexGraphError):
    """Log parsing related errors."""
    
    def __init__(self, message: str, log_format: Optional[str] = None, line_number: Optional[int] = None, **kwargs):
        super().__init__(
            message,
            error_code="PARSER_ERROR",
            severity=ErrorSeverity.MEDIUM,
            category=ErrorCategory.PARSING,
            details={'log_format': log_format, 'line_number': line_number},
            recovery_suggestions=[
                "Verify log file format is supported",
                "Try different format detection options",
                "Check for file corruption or encoding issues"
            ],
            **kwargs
        )


class ConnectorError(DexGraphError):
    """Platform connector related errors."""
    
    def __init__(self, message: str, platform: Optional[str] = None, **kwargs):
        super().__init__(
            message,
            error_code="CONNECTOR_ERROR",
            severity=ErrorSeverity.HIGH,
            category=ErrorCategory.PLATFORM,
            details={'platform': platform} if platform else {},
            recovery_suggestions=[
                "Check platform connection settings",
                "Verify authentication credentials",
                "Test network connectivity to platform"
            ],
            **kwargs
        )


class AuthenticationError(DexGraphError):
    """Authentication and authorization errors."""
    
    def __init__(self, message: str, platform: Optional[str] = None, **kwargs):
        super().__init__(
            message,
            error_code="AUTH_ERROR",
            severity=ErrorSeverity.HIGH,
            category=ErrorCategory.AUTHENTICATION,
            details={'platform': platform} if platform else {},
            recovery_suggestions=[
                "Verify username and password are correct",
                "Check if account has necessary permissions",
                "Confirm API tokens are valid and not expired"
            ],
            **kwargs
        )


class AnalysisError(DexGraphError):
    """Analysis workflow related errors."""
    
    def __init__(self, message: str, analysis_type: Optional[str] = None, **kwargs):
        super().__init__(
            message,
            error_code="ANALYSIS_ERROR",
            severity=ErrorSeverity.MEDIUM,
            category=ErrorCategory.ANALYSIS,
            details={'analysis_type': analysis_type} if analysis_type else {},
            recovery_suggestions=[
                "Check LLM provider configuration",
                "Verify sufficient data for analysis",
                "Try reducing the dataset size"
            ],
            **kwargs
        )


class LLMError(DexGraphError):
    """LLM/AI related errors."""
    
    def __init__(self, message: str, provider: Optional[str] = None, model: Optional[str] = None, **kwargs):
        super().__init__(
            message,
            error_code="LLM_ERROR",
            severity=ErrorSeverity.HIGH,
            category=ErrorCategory.LLM,
            details={'provider': provider, 'model': model},
            recovery_suggestions=[
                "Check API key configuration",
                "Verify LLM provider service status",
                "Try switching to a different model or provider"
            ],
            **kwargs
        )


class RuleGenerationError(DexGraphError):
    """SIGMA rule generation related errors."""
    
    def __init__(self, message: str, rule_type: Optional[str] = None, **kwargs):
        super().__init__(
            message,
            error_code="RULE_GEN_ERROR",
            severity=ErrorSeverity.MEDIUM,
            category=ErrorCategory.ANALYSIS,
            details={'rule_type': rule_type} if rule_type else {},
            recovery_suggestions=[
                "Check detection template availability",
                "Verify sufficient threat indicators",
                "Try simplifying the detection logic"
            ],
            **kwargs
        )


# Utility functions for error handling
def handle_cli_error(error: Exception, console=None) -> int:
    """
    Handle CLI errors with consistent formatting.
    
    Args:
        error: Exception to handle
        console: Rich console for output
        
    Returns:
        Exit code (1 for errors, 0 for success)
    """
    if console is None:
        from rich.console import Console
        console = Console()
    
    if isinstance(error, DexGraphError):
        console.print(f"[red]Error ({error.error_code}):[/red] {error.user_message}")
        
        if error.details:
            console.print(f"[dim]Details: {error.details}[/dim]")
        
        if error.recovery_suggestions:
            console.print("\n[yellow]Suggestions:[/yellow]")
            for suggestion in error.recovery_suggestions:
                console.print(f"  • {suggestion}")
        
        # Return different exit codes based on severity
        if error.severity == ErrorSeverity.CRITICAL:
            return 2
        else:
            return 1
    else:
        # Handle unexpected errors
        console.print(f"[red]Unexpected Error:[/red] {str(error)}")
        console.print("[dim]Please report this issue if it persists[/dim]")
        return 1


def handle_api_error(error: Exception) -> Dict[str, Any]:
    """
    Handle API errors with consistent JSON response format.
    
    Args:
        error: Exception to handle
        
    Returns:
        Error response dictionary
    """
    if isinstance(error, DexGraphError):
        return {
            'success': False,
            'error': error.to_dict()
        }
    else:
        # Handle unexpected errors
        return {
            'success': False,
            'error': {
                'error_code': 'UNEXPECTED_ERROR',
                'message': 'An unexpected error occurred',
                'severity': 'high',
                'category': 'system',
                'details': {'original_error': str(error)},
                'recovery_suggestions': ['Please try again or contact support']
            }
        }
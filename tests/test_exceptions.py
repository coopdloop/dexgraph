"""Tests for exception handling."""

import pytest
from unittest.mock import Mock

from dexgraph.core.exceptions import (
    DexGraphError, ValidationError, ConfigError, DatabaseError,
    ParserError, ConnectorError, AnalysisError, LLMError,
    ErrorSeverity, ErrorCategory, handle_cli_error, handle_api_error
)


class TestDexGraphError:
    """Test base DexGraphError class."""
    
    def test_basic_error_creation(self):
        """Test basic error creation."""
        error = DexGraphError("Test error message")
        assert str(error) == "Test error message"
        assert error.error_code == "SYSTEM_ERROR"
        assert error.severity == ErrorSeverity.MEDIUM
        assert error.category == ErrorCategory.SYSTEM
    
    def test_error_with_all_parameters(self):
        """Test error creation with all parameters."""
        error = DexGraphError(
            "Technical message",
            error_code="TEST_001",
            severity=ErrorSeverity.HIGH,
            category=ErrorCategory.VALIDATION,
            details={'field': 'test'},
            user_message="User-friendly message",
            recovery_suggestions=["Try again", "Check input"]
        )
        
        assert error.message == "Technical message"
        assert error.error_code == "TEST_001"
        assert error.severity == ErrorSeverity.HIGH
        assert error.category == ErrorCategory.VALIDATION
        assert error.details == {'field': 'test'}
        assert error.user_message == "User-friendly message"
        assert error.recovery_suggestions == ["Try again", "Check input"]
        assert str(error) == "User-friendly message"
    
    def test_error_to_dict(self):
        """Test error serialization to dictionary."""
        error = DexGraphError(
            "Test message",
            error_code="TEST_001",
            severity=ErrorSeverity.HIGH,
            details={'key': 'value'},
            recovery_suggestions=["Suggestion 1"]
        )
        
        result = error.to_dict()
        expected = {
            'error_code': 'TEST_001',
            'message': 'Test message',
            'severity': 'high',
            'category': 'system',
            'details': {'key': 'value'},
            'recovery_suggestions': ['Suggestion 1']
        }
        
        assert result == expected


class TestSpecificErrors:
    """Test specific error types."""
    
    def test_validation_error(self):
        """Test ValidationError creation."""
        error = ValidationError(
            "Invalid input",
            field="username",
            value="test"
        )
        
        assert error.error_code == "VALIDATION_ERROR"
        assert error.severity == ErrorSeverity.MEDIUM
        assert error.category == ErrorCategory.VALIDATION
        assert error.details['field'] == 'username'
        assert error.details['value'] == 'test'
        assert len(error.recovery_suggestions) > 0
    
    def test_config_error(self):
        """Test ConfigError creation."""
        error = ConfigError(
            "Invalid config",
            config_key="api_key"
        )
        
        assert error.error_code == "CONFIG_ERROR"
        assert error.severity == ErrorSeverity.HIGH
        assert error.category == ErrorCategory.CONFIGURATION
        assert error.details['config_key'] == 'api_key'
        assert "configuration" in str(error.recovery_suggestions[0]).lower()
    
    def test_database_error(self):
        """Test DatabaseError creation."""
        error = DatabaseError(
            "Connection failed",
            operation="connect"
        )
        
        assert error.error_code == "DATABASE_ERROR"
        assert error.severity == ErrorSeverity.HIGH
        assert error.category == ErrorCategory.DATABASE
        assert error.details['operation'] == 'connect'
    
    def test_parser_error(self):
        """Test ParserError creation."""
        error = ParserError(
            "Parse failed",
            log_format="json",
            line_number=42
        )
        
        assert error.error_code == "PARSER_ERROR"
        assert error.severity == ErrorSeverity.MEDIUM
        assert error.category == ErrorCategory.PARSING
        assert error.details['log_format'] == 'json'
        assert error.details['line_number'] == 42
    
    def test_connector_error(self):
        """Test ConnectorError creation."""
        error = ConnectorError(
            "Connection failed",
            platform="splunk"
        )
        
        assert error.error_code == "CONNECTOR_ERROR"
        assert error.severity == ErrorSeverity.HIGH
        assert error.category == ErrorCategory.PLATFORM
        assert error.details['platform'] == 'splunk'
    
    def test_analysis_error(self):
        """Test AnalysisError creation."""
        error = AnalysisError(
            "Analysis failed",
            analysis_type="threat_detection"
        )
        
        assert error.error_code == "ANALYSIS_ERROR"
        assert error.severity == ErrorSeverity.MEDIUM
        assert error.category == ErrorCategory.ANALYSIS
        assert error.details['analysis_type'] == 'threat_detection'
    
    def test_llm_error(self):
        """Test LLMError creation."""
        error = LLMError(
            "LLM request failed",
            provider="openai",
            model="gpt-4"
        )
        
        assert error.error_code == "LLM_ERROR"
        assert error.severity == ErrorSeverity.HIGH
        assert error.category == ErrorCategory.LLM
        assert error.details['provider'] == 'openai'
        assert error.details['model'] == 'gpt-4'


class TestErrorHandlers:
    """Test error handling utility functions."""
    
    def test_handle_cli_error_dexgraph_error(self):
        """Test CLI error handling for DexGraphError."""
        mock_console = Mock()
        
        error = ValidationError(
            "Test validation error",
            field="test_field",
            user_message="User friendly message",
            recovery_suggestions=["Try again", "Check input"]
        )
        
        exit_code = handle_cli_error(error, mock_console)
        
        assert exit_code == 1
        # Verify console.print was called with error message
        mock_console.print.assert_called()
        call_args = [call[0][0] for call in mock_console.print.call_args_list]
        assert any("VALIDATION_ERROR" in arg for arg in call_args)
        assert any("User friendly message" in arg for arg in call_args)
    
    def test_handle_cli_error_critical_severity(self):
        """Test CLI error handling for critical severity."""
        mock_console = Mock()
        
        error = DexGraphError(
            "Critical error",
            severity=ErrorSeverity.CRITICAL
        )
        
        exit_code = handle_cli_error(error, mock_console)
        
        assert exit_code == 2  # Critical errors return exit code 2
    
    def test_handle_cli_error_unexpected_error(self):
        """Test CLI error handling for unexpected error."""
        mock_console = Mock()
        
        error = Exception("Unexpected error")
        
        exit_code = handle_cli_error(error, mock_console)
        
        assert exit_code == 1
        mock_console.print.assert_called()
        call_args = [call[0][0] for call in mock_console.print.call_args_list]
        assert any("Unexpected Error" in arg for arg in call_args)
    
    def test_handle_api_error_dexgraph_error(self):
        """Test API error handling for DexGraphError."""
        error = ValidationError(
            "Validation failed",
            field="username",
            user_message="Invalid username"
        )
        
        result = handle_api_error(error)
        
        assert result['success'] is False
        assert 'error' in result
        assert result['error']['error_code'] == 'VALIDATION_ERROR'
        assert result['error']['message'] == 'Invalid username'
        assert result['error']['severity'] == 'medium'
        assert result['error']['category'] == 'validation'
    
    def test_handle_api_error_unexpected_error(self):
        """Test API error handling for unexpected error."""
        error = Exception("Unexpected error")
        
        result = handle_api_error(error)
        
        assert result['success'] is False
        assert 'error' in result
        assert result['error']['error_code'] == 'UNEXPECTED_ERROR'
        assert result['error']['message'] == 'An unexpected error occurred'
        assert result['error']['details']['original_error'] == 'Unexpected error'


class TestErrorSeverityAndCategory:
    """Test error severity and category enums."""
    
    def test_error_severity_values(self):
        """Test ErrorSeverity enum values."""
        assert ErrorSeverity.LOW.value == "low"
        assert ErrorSeverity.MEDIUM.value == "medium" 
        assert ErrorSeverity.HIGH.value == "high"
        assert ErrorSeverity.CRITICAL.value == "critical"
    
    def test_error_category_values(self):
        """Test ErrorCategory enum values."""
        assert ErrorCategory.CONFIGURATION.value == "configuration"
        assert ErrorCategory.DATABASE.value == "database"
        assert ErrorCategory.VALIDATION.value == "validation"
        assert ErrorCategory.PARSING.value == "parsing"
        assert ErrorCategory.ANALYSIS.value == "analysis"
        assert ErrorCategory.PLATFORM.value == "platform"
        assert ErrorCategory.LLM.value == "llm"
        assert ErrorCategory.SYSTEM.value == "system"
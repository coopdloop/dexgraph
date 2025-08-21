"""Tests for validation module."""

import pytest
from pathlib import Path

from dexgraph.core.validation import (
    Validator, ProjectValidator, AnalysisValidator, 
    ConnectorValidator, FileValidator,
    validate_project_id, validate_analysis_name, validate_export_format
)
from dexgraph.core.exceptions import ValidationError


class TestValidator:
    """Test base Validator class."""
    
    def test_validate_required_success(self):
        """Test successful required validation."""
        result = Validator.validate_required("test", "field")
        assert result == "test"
    
    def test_validate_required_failure_none(self):
        """Test required validation failure with None."""
        with pytest.raises(ValidationError) as exc_info:
            Validator.validate_required(None, "field")
        assert "required" in str(exc_info.value)
    
    def test_validate_required_failure_empty(self):
        """Test required validation failure with empty string."""
        with pytest.raises(ValidationError) as exc_info:
            Validator.validate_required("", "field")
        assert "required" in str(exc_info.value)
    
    def test_validate_string_success(self):
        """Test successful string validation."""
        result = Validator.validate_string("test", "field", min_length=1, max_length=10)
        assert result == "test"
    
    def test_validate_string_too_short(self):
        """Test string validation failure - too short."""
        with pytest.raises(ValidationError) as exc_info:
            Validator.validate_string("a", "field", min_length=5)
        assert "at least 5 characters" in str(exc_info.value)
    
    def test_validate_string_too_long(self):
        """Test string validation failure - too long."""
        with pytest.raises(ValidationError) as exc_info:
            Validator.validate_string("a" * 100, "field", max_length=10)
        assert "cannot be longer than 10 characters" in str(exc_info.value)
    
    def test_validate_integer_success(self):
        """Test successful integer validation."""
        result = Validator.validate_integer("42", "field")
        assert result == 42
    
    def test_validate_integer_invalid(self):
        """Test integer validation failure."""
        with pytest.raises(ValidationError) as exc_info:
            Validator.validate_integer("not_a_number", "field")
        assert "must be a whole number" in str(exc_info.value)
    
    def test_validate_integer_out_of_range(self):
        """Test integer validation range failure."""
        with pytest.raises(ValidationError) as exc_info:
            Validator.validate_integer("5", "field", min_value=10)
        assert "must be at least 10" in str(exc_info.value)
    
    def test_validate_float_success(self):
        """Test successful float validation."""
        result = Validator.validate_float("3.14", "field")
        assert result == 3.14
    
    def test_validate_float_invalid(self):
        """Test float validation failure."""
        with pytest.raises(ValidationError) as exc_info:
            Validator.validate_float("not_a_number", "field")
        assert "must be a decimal number" in str(exc_info.value)
    
    def test_validate_choice_success(self):
        """Test successful choice validation."""
        result = Validator.validate_choice("option1", "field", ["option1", "option2"])
        assert result == "option1"
    
    def test_validate_choice_invalid(self):
        """Test choice validation failure."""
        with pytest.raises(ValidationError) as exc_info:
            Validator.validate_choice("invalid", "field", ["option1", "option2"])
        assert "must be one of" in str(exc_info.value)
    
    def test_validate_email_success(self):
        """Test successful email validation."""
        result = Validator.validate_email("test@example.com", "email")
        assert result == "test@example.com"
    
    def test_validate_email_invalid(self):
        """Test email validation failure."""
        with pytest.raises(ValidationError) as exc_info:
            Validator.validate_email("not_an_email", "email")
        assert "valid email address" in str(exc_info.value)
    
    def test_validate_url_success(self):
        """Test successful URL validation."""
        result = Validator.validate_url("https://example.com", "url")
        assert result == "https://example.com"
    
    def test_validate_url_invalid(self):
        """Test URL validation failure."""
        with pytest.raises(ValidationError) as exc_info:
            Validator.validate_url("not_a_url", "url")
        assert "valid URL" in str(exc_info.value)


class TestProjectValidator:
    """Test ProjectValidator class."""
    
    def test_validate_project_name_success(self):
        """Test successful project name validation."""
        result = ProjectValidator.validate_project_name("Test Project")
        assert result == "Test Project"
    
    def test_validate_project_name_invalid_chars(self):
        """Test project name validation with invalid characters."""
        with pytest.raises(ValidationError) as exc_info:
            ProjectValidator.validate_project_name("Test@Project!")
        assert "invalid characters" in str(exc_info.value)
    
    def test_validate_project_description_success(self):
        """Test successful project description validation."""
        result = ProjectValidator.validate_project_description("Test description")
        assert result == "Test description"
    
    def test_validate_project_description_empty(self):
        """Test project description validation with empty string."""
        result = ProjectValidator.validate_project_description("")
        assert result == ""


class TestAnalysisValidator:
    """Test AnalysisValidator class."""
    
    def test_validate_analysis_modules_success(self):
        """Test successful analysis modules validation."""
        result = AnalysisValidator.validate_analysis_modules("detection,gap,mitre")
        assert result == ["detection", "gap", "mitre"]
    
    def test_validate_analysis_modules_invalid(self):
        """Test analysis modules validation with invalid module."""
        with pytest.raises(ValidationError) as exc_info:
            AnalysisValidator.validate_analysis_modules("detection,invalid,gap")
        assert "must be one of" in str(exc_info.value)
    
    def test_validate_confidence_threshold_success(self):
        """Test successful confidence threshold validation."""
        result = AnalysisValidator.validate_confidence_threshold("0.75")
        assert result == 0.75
    
    def test_validate_confidence_threshold_out_of_range(self):
        """Test confidence threshold validation out of range."""
        with pytest.raises(ValidationError) as exc_info:
            AnalysisValidator.validate_confidence_threshold("1.5")
        assert "cannot be greater than 1" in str(exc_info.value)
    
    def test_validate_log_format_success(self):
        """Test successful log format validation."""
        result = AnalysisValidator.validate_log_format("json")
        assert result == "json"
    
    def test_validate_log_format_invalid(self):
        """Test log format validation failure."""
        with pytest.raises(ValidationError) as exc_info:
            AnalysisValidator.validate_log_format("invalid")
        assert "must be one of" in str(exc_info.value)


class TestConnectorValidator:
    """Test ConnectorValidator class."""
    
    def test_validate_hostname_success(self):
        """Test successful hostname validation."""
        result = ConnectorValidator.validate_hostname("example.com")
        assert result == "example.com"
    
    def test_validate_hostname_ip_success(self):
        """Test successful IP address validation."""
        result = ConnectorValidator.validate_hostname("192.168.1.1")
        assert result == "192.168.1.1"
    
    def test_validate_hostname_invalid(self):
        """Test hostname validation failure."""
        with pytest.raises(ValidationError) as exc_info:
            ConnectorValidator.validate_hostname("invalid..hostname")
        assert "valid domain name or IP address" in str(exc_info.value)
    
    def test_validate_port_success(self):
        """Test successful port validation."""
        result = ConnectorValidator.validate_port("8080")
        assert result == 8080
    
    def test_validate_port_out_of_range(self):
        """Test port validation out of range."""
        with pytest.raises(ValidationError) as exc_info:
            ConnectorValidator.validate_port("70000")
        assert "cannot be greater than 65535" in str(exc_info.value)
    
    def test_validate_credentials_success(self):
        """Test successful credentials validation."""
        username, password = ConnectorValidator.validate_credentials("user", "pass")
        assert username == "user"
        assert password == "pass"
    
    def test_validate_credentials_empty_username(self):
        """Test credentials validation with empty username."""
        with pytest.raises(ValidationError) as exc_info:
            ConnectorValidator.validate_credentials("", "pass")
        assert "required" in str(exc_info.value)


class TestFileValidator:
    """Test FileValidator class."""
    
    def test_validate_log_file_success(self, sample_log_file):
        """Test successful log file validation."""
        result = FileValidator.validate_log_file(str(sample_log_file))
        assert result == sample_log_file
    
    def test_validate_log_file_not_exists(self):
        """Test log file validation with non-existent file."""
        with pytest.raises(ValidationError) as exc_info:
            FileValidator.validate_log_file("/path/that/does/not/exist")
        assert "does not exist" in str(exc_info.value)


class TestConvenienceFunctions:
    """Test convenience validation functions."""
    
    def test_validate_project_id_success(self):
        """Test successful project ID validation."""
        result = validate_project_id("42")
        assert result == 42
    
    def test_validate_project_id_invalid(self):
        """Test project ID validation failure."""
        with pytest.raises(ValidationError) as exc_info:
            validate_project_id("not_a_number")
        assert "must be a whole number" in str(exc_info.value)
    
    def test_validate_analysis_name_success(self):
        """Test successful analysis name validation."""
        result = validate_analysis_name("Test Analysis")
        assert result == "Test Analysis"
    
    def test_validate_analysis_name_empty(self):
        """Test analysis name validation failure."""
        with pytest.raises(ValidationError) as exc_info:
            validate_analysis_name("")
        assert "required" in str(exc_info.value)
    
    def test_validate_export_format_success(self):
        """Test successful export format validation."""
        result = validate_export_format("json")
        assert result == "json"
    
    def test_validate_export_format_invalid(self):
        """Test export format validation failure."""
        with pytest.raises(ValidationError) as exc_info:
            validate_export_format("invalid")
        assert "must be one of" in str(exc_info.value)
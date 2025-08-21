"""Pytest configuration and fixtures for DexGraph tests."""

import pytest
import tempfile
import shutil
from pathlib import Path
from unittest.mock import Mock, patch

from dexgraph.core.database import db
from dexgraph.core.config import config


@pytest.fixture
def temp_dir():
    """Create a temporary directory for test files."""
    temp_path = Path(tempfile.mkdtemp())
    yield temp_path
    shutil.rmtree(temp_path)


@pytest.fixture
def sample_log_file(temp_dir):
    """Create a sample log file for testing."""
    log_file = temp_dir / "sample.json"
    log_content = '''{"timestamp": "2024-01-01T10:00:00Z", "level": "INFO", "message": "Test log entry 1"}
{"timestamp": "2024-01-01T10:01:00Z", "level": "WARN", "message": "Test log entry 2"}
{"timestamp": "2024-01-01T10:02:00Z", "level": "ERROR", "message": "Test log entry 3"}'''
    
    log_file.write_text(log_content)
    return log_file


@pytest.fixture
def sample_syslog_file(temp_dir):
    """Create a sample syslog file for testing."""
    log_file = temp_dir / "sample.log"
    log_content = '''Jan  1 10:00:00 server1 test: Test syslog entry 1
Jan  1 10:01:00 server1 test: Test syslog entry 2
Jan  1 10:02:00 server1 test: Test syslog entry 3'''
    
    log_file.write_text(log_content)
    return log_file


@pytest.fixture
def mock_database():
    """Mock database for testing."""
    with patch('dexgraph.core.database.db') as mock_db:
        # Mock project
        mock_project = Mock()
        mock_project.id = 1
        mock_project.name = "Test Project"
        mock_project.description = "Test project description"
        mock_project.created_at = "2024-01-01T00:00:00Z"
        
        # Mock analysis run
        mock_analysis_run = Mock()
        mock_analysis_run.id = 1
        mock_analysis_run.name = "Test Analysis"
        mock_analysis_run.status = "pending"
        mock_analysis_run.project_id = 1
        
        # Setup mock methods
        mock_db.get_project.return_value = mock_project
        mock_db.create_analysis_run.return_value = mock_analysis_run
        mock_db.update_analysis_run.return_value = None
        mock_db.create_tables.return_value = None
        
        yield mock_db


@pytest.fixture
def mock_llm_client():
    """Mock LLM client for testing."""
    with patch('dexgraph.ml.llm_client.traced_llm_client') as mock_client:
        mock_client.analyze_events.return_value = "Mock analysis result"
        yield mock_client


@pytest.fixture
def mock_splunk_connector():
    """Mock Splunk connector for testing."""
    with patch('dexgraph.connectors.splunk_connector.SplunkConnector') as mock_connector:
        mock_instance = Mock()
        mock_instance.connect.return_value = True
        mock_instance.get_search_capabilities.return_value = {'search_available': True}
        mock_instance.close.return_value = None
        
        mock_connector.return_value = mock_instance
        yield mock_instance


@pytest.fixture
def mock_opensearch_connector():
    """Mock OpenSearch connector for testing."""
    with patch('dexgraph.connectors.opensearch_connector.OpenSearchConnector') as mock_connector:
        mock_instance = Mock()
        mock_instance.connect.return_value = True
        mock_instance.get_search_capabilities.return_value = {'search_available': True}
        mock_instance.close.return_value = None
        mock_instance._discover_indices.return_value = []
        
        mock_connector.return_value = mock_instance
        yield mock_instance


@pytest.fixture
def mock_threat_workflow():
    """Mock threat analysis workflow for testing."""
    with patch('dexgraph.ml.threat_analysis_workflow.threat_analysis_workflow') as mock_workflow:
        mock_result = {
            'analysis_id': 'test-123',
            'processing_time': 1.5,
            'confidence_score': 0.75,
            'detections': [
                {
                    'id': 'det-1',
                    'title': 'Test Detection',
                    'description': 'Test detection description',
                    'severity': 'MEDIUM',
                    'confidence': 0.8
                }
            ],
            'sigma_rules': ['rule: test\ndetection:\n  condition: test'],
            'mitre_techniques': ['T1001'],
            'recommendations': ['Test recommendation'],
            'initial_analysis': 'This is a test analysis'
        }
        mock_workflow.analyze.return_value = mock_result
        yield mock_workflow


@pytest.fixture
def mock_config():
    """Mock configuration for testing."""
    with patch('dexgraph.core.config.config') as mock_cfg:
        mock_cfg.llm.provider = 'openai'
        mock_cfg.llm.model = 'gpt-4'
        mock_cfg.database.url = 'sqlite:///:memory:'
        mock_cfg.splunk.host = 'test.splunk.com'
        mock_cfg.opensearch.host = 'test.opensearch.com'
        yield mock_cfg


class TestData:
    """Test data constants."""
    
    SAMPLE_LOG_EVENTS = [
        {
            'timestamp': '2024-01-01T10:00:00Z',
            'level': 'INFO',
            'message': 'User login successful',
            'user': 'testuser',
            'host': 'server1'
        },
        {
            'timestamp': '2024-01-01T10:01:00Z', 
            'level': 'WARN',
            'message': 'Failed login attempt',
            'user': 'admin',
            'host': 'server1'
        },
        {
            'timestamp': '2024-01-01T10:02:00Z',
            'level': 'ERROR', 
            'message': 'Unauthorized access attempt',
            'user': 'unknown',
            'host': 'server2'
        }
    ]
    
    SAMPLE_DETECTION = {
        'id': 'test-detection-1',
        'title': 'Suspicious Login Activity',
        'description': 'Multiple failed login attempts detected',
        'severity': 'HIGH',
        'confidence': 0.85,
        'mitre_techniques': ['T1110'],
        'affected_assets': ['server1'],
        'recommended_actions': ['Monitor user activity', 'Reset password']
    }


@pytest.fixture
def test_data():
    """Provide test data."""
    return TestData
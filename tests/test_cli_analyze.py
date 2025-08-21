"""Tests for CLI analyze commands."""

import pytest
from unittest.mock import patch, Mock
from click.testing import CliRunner

from dexgraph.cli.commands.analyze import analyze
from dexgraph.core.exceptions import ValidationError, ParserError


class TestAnalyzeFileCommand:
    """Test analyze file command."""
    
    def test_analyze_file_success(self, sample_log_file, mock_database, mock_threat_workflow):
        """Test successful file analysis."""
        runner = CliRunner()
        
        with patch('dexgraph.parsers.auto_detect.auto_detector') as mock_detector:
            # Mock parser
            mock_parser = Mock()
            mock_parser.format_name = "json"
            mock_parser.parse_file.return_value = [
                Mock(timestamp="2024-01-01T10:00:00Z", source="test", level="INFO", 
                     message="test", event_type=None, user=None, host=None, 
                     process=None, pid=None, raw_data={})
            ]
            mock_detector.detect_format.return_value = mock_parser
            
            result = runner.invoke(analyze, [
                'file', 
                '--project', '1',
                '--file', str(sample_log_file),
                '--format', 'auto'
            ])
            
            assert result.exit_code == 0
            assert "Analysis completed" in result.output
    
    def test_analyze_file_invalid_project(self, sample_log_file):
        """Test file analysis with invalid project ID."""
        runner = CliRunner()
        
        result = runner.invoke(analyze, [
            'file',
            '--project', 'invalid',
            '--file', str(sample_log_file)
        ])
        
        assert result.exit_code != 0
        # Should show validation error about project ID
    
    def test_analyze_file_nonexistent_file(self, mock_database):
        """Test file analysis with non-existent file."""
        runner = CliRunner()
        
        result = runner.invoke(analyze, [
            'file',
            '--project', '1', 
            '--file', '/path/that/does/not/exist'
        ])
        
        assert result.exit_code != 0
        # Should show validation error about file not existing
    
    def test_analyze_file_unsupported_format(self, sample_log_file, mock_database):
        """Test file analysis with unsupported format."""
        runner = CliRunner()
        
        with patch('dexgraph.parsers.auto_detect.auto_detector') as mock_detector:
            mock_detector.detect_format.return_value = None
            
            result = runner.invoke(analyze, [
                'file',
                '--project', '1',
                '--file', str(sample_log_file),
                '--format', 'auto'
            ])
            
            assert result.exit_code != 0
            assert "detect the log format" in result.output
    
    def test_analyze_file_parser_error(self, sample_log_file, mock_database):
        """Test file analysis with parser error."""
        runner = CliRunner()
        
        with patch('dexgraph.parsers.auto_detect.auto_detector') as mock_detector:
            mock_parser = Mock()
            mock_parser.format_name = "json"
            mock_parser.parse_file.side_effect = Exception("Parse error")
            mock_detector.detect_format.return_value = mock_parser
            
            result = runner.invoke(analyze, [
                'file',
                '--project', '1', 
                '--file', str(sample_log_file),
                '--format', 'auto'
            ])
            
            assert result.exit_code != 0
    
    def test_analyze_file_custom_name(self, sample_log_file, mock_database, mock_threat_workflow):
        """Test file analysis with custom analysis name."""
        runner = CliRunner()
        
        with patch('dexgraph.parsers.auto_detect.auto_detector') as mock_detector:
            mock_parser = Mock()
            mock_parser.format_name = "json"
            mock_parser.parse_file.return_value = [
                Mock(timestamp="2024-01-01T10:00:00Z", source="test", level="INFO",
                     message="test", event_type=None, user=None, host=None,
                     process=None, pid=None, raw_data={})
            ]
            mock_detector.detect_format.return_value = mock_parser
            
            result = runner.invoke(analyze, [
                'file',
                '--project', '1',
                '--name', 'Custom Analysis Name',
                '--file', str(sample_log_file),
                '--format', 'json'
            ])
            
            assert result.exit_code == 0
            # Verify the custom name was used
            mock_database.create_analysis_run.assert_called_once()
            call_args = mock_database.create_analysis_run.call_args
            assert call_args[1]['name'] == 'Custom Analysis Name'


class TestAnalyzeSplunkCommand:
    """Test analyze splunk command."""
    
    def test_analyze_splunk_success(self, mock_database, mock_splunk_connector, mock_threat_workflow):
        """Test successful Splunk analysis."""
        runner = CliRunner()
        
        # Mock Splunk results
        mock_splunk_connector.service.jobs.oneshot.return_value = iter([
            {'_time': '2024-01-01T10:00:00Z', '_raw': 'test log', 'index': 'main', 'sourcetype': 'test'}
        ])
        
        with patch('splunklib.results.ResultsReader') as mock_results:
            mock_results.return_value = iter([
                {'_time': '2024-01-01T10:00:00Z', '_raw': 'test log', 'index': 'main', 'sourcetype': 'test'}
            ])
            
            result = runner.invoke(analyze, [
                'splunk',
                '--project', '1',
                '--name', 'Splunk Analysis'
            ])
            
            assert result.exit_code == 0
            assert "Splunk analysis completed" in result.output
    
    def test_analyze_splunk_connection_error(self, mock_database):
        """Test Splunk analysis with connection error."""
        runner = CliRunner()
        
        with patch('dexgraph.connectors.splunk_connector.SplunkConnector') as mock_connector:
            mock_instance = Mock()
            mock_instance.connect.side_effect = Exception("Connection failed")
            mock_connector.return_value = mock_instance
            
            result = runner.invoke(analyze, [
                'splunk',
                '--project', '1'
            ])
            
            assert result.exit_code != 0
            assert "failed" in result.output.lower()


class TestAnalyzeOpenSearchCommand:
    """Test analyze opensearch command."""
    
    def test_analyze_opensearch_success(self, mock_database, mock_opensearch_connector, mock_threat_workflow):
        """Test successful OpenSearch analysis."""
        runner = CliRunner()
        
        # Mock index discovery
        mock_index = Mock()
        mock_index.name = "test-index"
        mock_opensearch_connector._discover_indices.return_value = [mock_index]
        
        # Mock search results
        mock_opensearch_connector.search_index.return_value = [
            {'@timestamp': '2024-01-01T10:00:00Z', 'message': 'test log', 'host': 'server1'}
        ]
        
        result = runner.invoke(analyze, [
            'opensearch',
            '--project', '1',
            '--name', 'OpenSearch Analysis'
        ])
        
        assert result.exit_code == 0
        assert "OpenSearch analysis completed" in result.output
    
    def test_analyze_opensearch_no_indices(self, mock_database, mock_opensearch_connector):
        """Test OpenSearch analysis with no accessible indices."""
        runner = CliRunner()
        
        # Mock empty index discovery
        mock_opensearch_connector._discover_indices.return_value = []
        
        result = runner.invoke(analyze, [
            'opensearch',
            '--project', '1'
        ])
        
        assert result.exit_code == 0
        assert "No accessible indices" in result.output


class TestAnalyzeBulkCommand:
    """Test analyze bulk command."""
    
    def test_analyze_bulk_success(self, sample_log_file, mock_database):
        """Test successful bulk analysis."""
        runner = CliRunner()
        
        with patch('dexgraph.parsers.auto_detect.auto_detector') as mock_detector, \
             patch('dexgraph.ml.bulk_analyzer.bulk_analyzer') as mock_bulk_analyzer:
            
            # Mock parser
            mock_parser = Mock()
            mock_parser.format_name = "json"
            mock_parser.parse_file.return_value = [
                Mock(timestamp="2024-01-01T10:00:00Z", source="test", level="INFO",
                     message="test", event_type=None, user=None, host=None,
                     process=None, pid=None, raw_data={})
            ]
            mock_detector.detect_format.return_value = mock_parser
            
            # Mock bulk analyzer
            mock_result = Mock()
            mock_result.metadata = {'log_entry_count': 1, 'processing_time_seconds': 1.5, 'modules_executed': ['detection']}
            mock_result.summary = {'total_detections': 1, 'high_confidence_count': 0, 'anomalies_found': 0, 'coverage_gaps': 0, 'mitre_techniques_missing': 0}
            mock_result.detections = []
            mock_bulk_analyzer.analyze_bulk.return_value = mock_result
            
            result = runner.invoke(analyze, [
                'bulk',
                '--project', '1',
                '--modules', 'detection,gap',
                '--file', str(sample_log_file)
            ])
            
            assert result.exit_code == 0
            assert "Bulk analysis completed" in result.output
    
    def test_analyze_bulk_invalid_modules(self, sample_log_file, mock_database):
        """Test bulk analysis with invalid modules."""
        runner = CliRunner()
        
        result = runner.invoke(analyze, [
            'bulk',
            '--project', '1',
            '--modules', 'detection,invalid_module',
            '--file', str(sample_log_file)
        ])
        
        assert result.exit_code != 0
        assert "Invalid modules" in result.output
    
    def test_analyze_bulk_no_file_no_database(self, mock_database):
        """Test bulk analysis without file and no database events."""
        runner = CliRunner()
        
        result = runner.invoke(analyze, [
            'bulk',
            '--project', '1',
            '--modules', 'detection'
        ])
        
        assert result.exit_code != 0
        assert "not yet implemented" in result.output
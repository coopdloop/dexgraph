"""Tests for platform connectors."""

import pytest
from unittest.mock import Mock, patch, AsyncMock

from dexgraph.connectors.opensearch_connector import OpenSearchConnector
from dexgraph.core.exceptions import AnalysisError


class TestOpenSearchConnector:
    """Test OpenSearch connector."""
    
    @pytest.fixture
    def mock_config(self):
        """Mock OpenSearch configuration."""
        config = Mock()
        config.host = "localhost"
        config.port = 9200
        config.username = "admin"
        config.password = "password"
        config.use_ssl = True
        config.verify_certs = False
        return config
    
    def test_init_with_valid_config(self, mock_config):
        """Test connector initialization with valid config."""
        connector = OpenSearchConnector(mock_config)
        assert connector.config == mock_config
        assert connector.client is None
        assert connector.async_client is None
    
    def test_init_with_missing_host(self):
        """Test connector initialization with missing host."""
        config = Mock()
        config.host = None
        config.username = "admin"
        config.password = "password"
        
        with pytest.raises(AnalysisError) as exc_info:
            OpenSearchConnector(config)
        assert "host not configured" in str(exc_info.value)
    
    def test_init_with_missing_auth(self):
        """Test connector initialization with missing authentication."""
        config = Mock()
        config.host = "localhost"
        config.username = None
        config.password = None
        
        with pytest.raises(AnalysisError) as exc_info:
            OpenSearchConnector(config)
        assert "authentication not configured" in str(exc_info.value)
    
    @pytest.mark.asyncio
    async def test_connect_success(self, mock_config):
        """Test successful connection."""
        connector = OpenSearchConnector(mock_config)
        
        with patch('dexgraph.connectors.opensearch_connector.OpenSearch') as mock_sync_client, \
             patch('dexgraph.connectors.opensearch_connector.AsyncOpenSearch') as mock_async_client:
            
            # Mock cluster info response
            mock_async_instance = AsyncMock()
            mock_async_instance.info.return_value = {
                'cluster_name': 'test-cluster',
                'version': {'number': '2.0.0'}
            }
            mock_async_client.return_value = mock_async_instance
            
            result = await connector.connect()
            
            assert result is True
            assert connector.client is not None
            assert connector.async_client is not None
            mock_async_instance.info.assert_called_once()
    
    @pytest.mark.asyncio
    async def test_connect_failure(self, mock_config):
        """Test connection failure."""
        connector = OpenSearchConnector(mock_config)
        
        with patch('dexgraph.connectors.opensearch_connector.AsyncOpenSearch') as mock_async_client:
            mock_async_instance = AsyncMock()
            mock_async_instance.info.side_effect = Exception("Connection failed")
            mock_async_client.return_value = mock_async_instance
            
            with pytest.raises(AnalysisError) as exc_info:
                await connector.connect()
            assert "connection failed" in str(exc_info.value).lower()
    
    @pytest.mark.asyncio
    async def test_get_cluster_info(self, mock_config):
        """Test getting cluster information."""
        connector = OpenSearchConnector(mock_config)
        
        mock_async_client = AsyncMock()
        mock_async_client.info.return_value = {
            'cluster_name': 'test-cluster',
            'version': {'number': '2.0.0'}
        }
        connector.async_client = mock_async_client
        
        result = await connector.get_cluster_info()
        
        assert result['cluster_name'] == 'test-cluster'
        assert result['version']['number'] == '2.0.0'
    
    @pytest.mark.asyncio
    async def test_get_cluster_health(self, mock_config):
        """Test getting cluster health."""
        connector = OpenSearchConnector(mock_config)
        
        mock_async_client = AsyncMock()
        mock_async_client.cluster.health.return_value = {
            'status': 'green',
            'number_of_nodes': 3
        }
        connector.async_client = mock_async_client
        
        result = await connector.get_cluster_health()
        
        assert result['status'] == 'green'
        assert result['number_of_nodes'] == 3
    
    @pytest.mark.asyncio
    async def test_discover_indices(self, mock_config):
        """Test index discovery."""
        connector = OpenSearchConnector(mock_config)
        
        mock_async_client = AsyncMock()
        
        # Mock cat.indices response
        mock_async_client.cat.indices.return_value = [
            {
                'index': 'test-index-1',
                'health': 'green',
                'status': 'open',
                'docs.count': '1000',
                'docs.deleted': '0',
                'store.size': '1048576',
                'pri.store.size': '524288'
            }
        ]
        
        # Mock indices.get response
        mock_async_client.indices.get.return_value = {
            'test-index-1': {
                'settings': {'index': {'number_of_shards': '1'}},
                'mappings': {'properties': {'field1': {'type': 'text'}}}
            }
        }
        
        # Mock aliases response
        mock_async_client.indices.get_alias.return_value = {
            'test-index-1': {'aliases': {}}
        }
        
        connector.async_client = mock_async_client
        
        result = await connector._discover_indices()
        
        assert len(result) == 1
        assert result[0].name == 'test-index-1'
        assert result[0].health == 'green'
        assert result[0].doc_count == 1000
        assert result[0].store_size_bytes == 1048576
    
    @pytest.mark.asyncio
    async def test_search_index(self, mock_config):
        """Test searching an index."""
        connector = OpenSearchConnector(mock_config)
        
        mock_async_client = AsyncMock()
        mock_async_client.search.return_value = {
            'hits': {
                'hits': [
                    {
                        '_index': 'test-index',
                        '_id': '1',
                        '_score': 1.0,
                        '_source': {'field1': 'value1', 'timestamp': '2024-01-01T10:00:00Z'}
                    }
                ]
            }
        }
        connector.async_client = mock_async_client
        
        result = await connector.search_index(
            'test-index',
            {'match_all': {}},
            size=10
        )
        
        assert len(result) == 1
        assert result[0]['field1'] == 'value1'
        assert result[0]['_index'] == 'test-index'
        assert result[0]['_id'] == '1'
    
    @pytest.mark.asyncio
    async def test_test_connection_success(self, mock_config):
        """Test connection test success."""
        connector = OpenSearchConnector(mock_config)
        
        mock_async_client = AsyncMock()
        mock_async_client.info.return_value = {
            'cluster_name': 'test-cluster',
            'version': {'number': '2.0.0', 'build_flavor': 'default'}
        }
        mock_async_client.cluster.health.return_value = {
            'status': 'green',
            'number_of_nodes': 3,
            'number_of_data_nodes': 2
        }
        connector.async_client = mock_async_client
        
        result = await connector.test_connection()
        
        assert result['connected'] is True
        assert result['cluster_name'] == 'test-cluster'
        assert result['version'] == '2.0.0'
        assert result['health_status'] == 'green'
    
    @pytest.mark.asyncio
    async def test_test_connection_failure(self, mock_config):
        """Test connection test failure."""
        connector = OpenSearchConnector(mock_config)
        
        mock_async_client = AsyncMock()
        mock_async_client.info.side_effect = Exception("Connection error")
        connector.async_client = mock_async_client
        
        result = await connector.test_connection()
        
        assert result['connected'] is False
        assert 'error' in result
    
    @pytest.mark.asyncio
    async def test_get_search_capabilities(self, mock_config):
        """Test getting search capabilities."""
        connector = OpenSearchConnector(mock_config)
        
        mock_async_client = AsyncMock()
        mock_async_client.search.return_value = {
            'aggregations': {'test_count': {'value': 100}}
        }
        connector.async_client = mock_async_client
        
        result = await connector.get_search_capabilities()
        
        assert result['search_available'] is True
        assert result['can_list_indices'] is True
        assert result['supports_aggregations'] is True
    
    @pytest.mark.asyncio
    async def test_close(self, mock_config):
        """Test closing connections."""
        connector = OpenSearchConnector(mock_config)
        
        mock_async_client = AsyncMock()
        mock_sync_client = Mock()
        
        connector.async_client = mock_async_client
        connector.client = mock_sync_client
        
        await connector.close()
        
        mock_async_client.close.assert_called_once()
        mock_sync_client.close.assert_called_once()
        assert connector.async_client is None
        assert connector.client is None
    
    @pytest.mark.asyncio
    async def test_discover_environment_full(self, mock_config):
        """Test full environment discovery."""
        connector = OpenSearchConnector(mock_config)
        
        with patch.object(connector, 'get_cluster_info') as mock_cluster_info, \
             patch.object(connector, 'get_cluster_health') as mock_cluster_health, \
             patch.object(connector, '_discover_indices') as mock_discover_indices, \
             patch.object(connector, '_discover_mappings') as mock_discover_mappings, \
             patch.object(connector, '_discover_templates') as mock_discover_templates:
            
            # Setup mocks
            mock_cluster_info.return_value = {'cluster_name': 'test'}
            mock_cluster_health.return_value = {'status': 'green'}
            
            mock_index = Mock()
            mock_index.doc_count = 1000
            mock_index.store_size_bytes = 1048576
            mock_discover_indices.return_value = [mock_index]
            
            mock_discover_mappings.return_value = []
            mock_discover_templates.return_value = []
            
            result = await connector.discover_environment()
            
            assert result.cluster_info['cluster_name'] == 'test'
            assert result.cluster_health['status'] == 'green'
            assert len(result.indices) == 1
            assert result.total_documents == 1000
            assert result.total_size_gb == 1048576 / (1024**3)
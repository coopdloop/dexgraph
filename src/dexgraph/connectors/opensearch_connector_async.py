"""OpenSearch connector for data source discovery and analysis.

NOTE: This is a reference implementation for future async support.
Currently not working due to opensearch-py library limitations.
Use opensearch_connector_simple.py for working sync implementation.
"""

import asyncio
import json
import logging
from datetime import datetime
from typing import Dict, List, Optional, Any, Tuple
from dataclasses import dataclass

from opensearchpy import OpenSearch
from opensearchpy.exceptions import OpenSearchException, ConnectionError, AuthenticationException

from ..core.config import config
from ..core.exceptions import AnalysisError

logger = logging.getLogger(__name__)


@dataclass
class OpenSearchIndex:
    """Represents an OpenSearch index with metadata."""
    name: str
    health: str
    status: str
    doc_count: int
    doc_deleted: int
    store_size_bytes: int
    primary_store_size_bytes: int
    mapping: Dict[str, Any]
    settings: Dict[str, Any]
    aliases: List[str]


@dataclass
class OpenSearchMapping:
    """Represents field mapping information for an index."""
    index_name: str
    field_count: int
    fields: Dict[str, Any]
    sample_documents: List[Dict[str, Any]]
    field_types: Dict[str, str]


@dataclass
class OpenSearchTemplate:
    """Represents an OpenSearch index template."""
    name: str
    index_patterns: List[str]
    template: Dict[str, Any]
    priority: int
    version: Optional[int]


@dataclass
class OpenSearchEnvironment:
    """Complete OpenSearch environment discovery results."""
    cluster_info: Dict[str, Any]
    cluster_health: Dict[str, Any]
    indices: List[OpenSearchIndex]
    mappings: List[OpenSearchMapping]
    templates: List[OpenSearchTemplate]
    discovery_timestamp: datetime
    total_documents: int
    total_size_gb: float


class OpenSearchConnector:
    """Connector for OpenSearch data source discovery and analysis."""
    
    def __init__(self, opensearch_config=None):
        """Initialize OpenSearch connector with configuration."""
        self.config = opensearch_config or config.opensearch
        self.client = None
        self._validate_config()
    
    def _validate_config(self):
        """Validate OpenSearch configuration."""
        if not self.config.host:
            raise AnalysisError("OpenSearch host not configured")
        
        if not (self.config.username and self.config.password):
            raise AnalysisError("OpenSearch authentication not configured")
    
    async def connect(self) -> bool:
        """Establish connection to OpenSearch."""
        try:
            # Create connection configuration
            connection_config = {
                'hosts': [{'host': self.config.host, 'port': self.config.port}],
                'http_auth': (self.config.username, self.config.password),
                'use_ssl': getattr(self.config, 'use_ssl', True),
                'verify_certs': getattr(self.config, 'verify_certs', True),
                'ssl_show_warn': getattr(self.config, 'ssl_show_warn', True),
                'timeout': 30,
                'max_retries': 3,
                'retry_on_timeout': True
            }
            
            # Disable SSL warnings if verification is disabled
            if not connection_config['verify_certs']:
                import urllib3
                urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
                logger.info("SSL verification disabled for OpenSearch connection")
            
            # Create both sync and async clients
            self.client = OpenSearch(**connection_config)
            self.async_client = AsyncOpenSearch(**connection_config)
            
            # Test connection
            cluster_info = await self.get_cluster_info()
            logger.info(f"Successfully connected to OpenSearch cluster: {cluster_info.get('cluster_name', 'unknown')}")
            return True
            
        except (ConnectionError, AuthenticationException) as e:
            logger.error(f"Failed to connect to OpenSearch: {e}")
            raise AnalysisError(f"OpenSearch connection failed: {e}")
        except Exception as e:
            logger.error(f"Unexpected error connecting to OpenSearch: {e}")
            raise AnalysisError(f"OpenSearch connection failed: {e}")
    
    async def discover_environment(self, 
                                 sample_docs_per_index: int = 5,
                                 max_indices: Optional[int] = None) -> OpenSearchEnvironment:
        """
        Discover complete OpenSearch environment.
        
        Args:
            sample_docs_per_index: Number of sample documents to collect per index
            max_indices: Maximum number of indices to analyze (None for all)
            
        Returns:
            Complete environment discovery results
        """
        if not self.async_client:
            await self.connect()
        
        logger.info("Starting OpenSearch environment discovery")
        
        try:
            # Get cluster information
            cluster_info = await self.get_cluster_info()
            cluster_health = await self.get_cluster_health()
            
            # Discover indices
            indices = await self._discover_indices(max_indices)
            
            # Discover mappings for indices
            mappings = await self._discover_mappings(indices, sample_docs_per_index)
            
            # Discover index templates
            templates = await self._discover_templates()
            
            # Calculate totals
            total_documents = sum(idx.doc_count for idx in indices)
            total_size_gb = sum(idx.store_size_bytes for idx in indices) / (1024**3)
            
            environment = OpenSearchEnvironment(
                cluster_info=cluster_info,
                cluster_health=cluster_health,
                indices=indices,
                mappings=mappings,
                templates=templates,
                discovery_timestamp=datetime.utcnow(),
                total_documents=total_documents,
                total_size_gb=total_size_gb
            )
            
            logger.info(f"Discovery complete: {len(indices)} indices, {len(mappings)} mappings, "
                       f"{len(templates)} templates")
            
            return environment
            
        except Exception as e:
            logger.error(f"Failed to discover OpenSearch environment: {e}")
            raise AnalysisError(f"OpenSearch environment discovery failed: {e}")
    
    async def _discover_indices(self, max_indices: Optional[int] = None) -> List[OpenSearchIndex]:
        """Discover all OpenSearch indices with metadata."""
        try:
            # Get indices with stats
            cat_response = await self.async_client.cat.indices(
                format='json',
                h='index,health,status,docs.count,docs.deleted,store.size,pri.store.size',
                bytes='b'  # Get sizes in bytes
            )
            
            # Filter out system indices by default
            filtered_indices = [
                idx for idx in cat_response 
                if not idx['index'].startswith('.') or 
                   idx['index'].startswith('.security') or
                   idx['index'].startswith('.monitoring')
            ]
            
            if max_indices:
                filtered_indices = filtered_indices[:max_indices]
            
            logger.info(f"Found {len(filtered_indices)} indices in OpenSearch")
            
            indices = []
            for idx_info in filtered_indices:
                try:
                    index_name = idx_info['index']
                    
                    # Get detailed index information
                    index_stats = await self.async_client.indices.get(index=index_name)
                    
                    # Extract settings and mappings
                    index_data = index_stats[index_name]
                    settings = index_data.get('settings', {})
                    mappings = index_data.get('mappings', {})
                    
                    # Get aliases
                    aliases_response = await self.async_client.indices.get_alias(index=index_name)
                    aliases = list(aliases_response.get(index_name, {}).get('aliases', {}).keys())
                    
                    opensearch_index = OpenSearchIndex(
                        name=index_name,
                        health=idx_info.get('health', 'unknown'),
                        status=idx_info.get('status', 'unknown'),
                        doc_count=int(idx_info.get('docs.count', 0) or 0),
                        doc_deleted=int(idx_info.get('docs.deleted', 0) or 0),
                        store_size_bytes=int(idx_info.get('store.size', 0) or 0),
                        primary_store_size_bytes=int(idx_info.get('pri.store.size', 0) or 0),
                        mapping=mappings,
                        settings=settings,
                        aliases=aliases
                    )
                    
                    indices.append(opensearch_index)
                    logger.info(f"Added index {index_name} to discovery results")
                    
                except Exception as e:
                    logger.warning(f"Failed to process index {idx_info.get('index', 'unknown')}: {e}")
                    continue
            
            logger.info(f"Successfully discovered {len(indices)} indices")
            return indices
            
        except Exception as e:
            logger.error(f"Failed to discover indices: {e}")
            return []
    
    async def _discover_mappings(self, indices: List[OpenSearchIndex], 
                               sample_docs: int = 5) -> List[OpenSearchMapping]:
        """Discover field mappings for indices with sample documents."""
        mappings = []
        
        for index in indices:
            try:
                # Get field mappings
                mapping_response = await self.async_client.indices.get_mapping(index=index.name)
                index_mapping = mapping_response.get(index.name, {}).get('mappings', {})
                
                # Extract field information
                properties = index_mapping.get('properties', {})
                field_count = len(properties)
                field_types = {}
                
                for field_name, field_info in properties.items():
                    field_types[field_name] = field_info.get('type', 'unknown')
                
                # Get sample documents
                sample_documents = await self._get_sample_documents(index.name, sample_docs)
                
                mapping_obj = OpenSearchMapping(
                    index_name=index.name,
                    field_count=field_count,
                    fields=properties,
                    sample_documents=sample_documents,
                    field_types=field_types
                )
                
                mappings.append(mapping_obj)
                logger.info(f"Analyzed mapping for index {index.name}: {field_count} fields")
                
            except Exception as e:
                logger.warning(f"Failed to analyze mapping for index {index.name}: {e}")
                continue
        
        return mappings
    
    async def _get_sample_documents(self, index_name: str, count: int) -> List[Dict[str, Any]]:
        """Get sample documents from an index."""
        try:
            response = await self.async_client.search(
                index=index_name,
                body={
                    'size': count,
                    'sort': [{'_id': {'order': 'asc'}}]
                }
            )
            
            documents = []
            for hit in response.get('hits', {}).get('hits', []):
                # Extract source document and add metadata
                doc = hit.get('_source', {})
                doc['_index'] = hit.get('_index')
                doc['_id'] = hit.get('_id')
                doc['_score'] = hit.get('_score')
                documents.append(doc)
            
            return documents
            
        except Exception as e:
            logger.warning(f"Failed to get sample documents from {index_name}: {e}")
            return []
    
    async def _discover_templates(self) -> List[OpenSearchTemplate]:
        """Discover OpenSearch index templates."""
        try:
            # Get index templates
            templates_response = await self.async_client.indices.get_template()
            
            templates = []
            for template_name, template_data in templates_response.items():
                try:
                    template_obj = OpenSearchTemplate(
                        name=template_name,
                        index_patterns=template_data.get('index_patterns', []),
                        template=template_data.get('template', {}),
                        priority=template_data.get('priority', 0),
                        version=template_data.get('version')
                    )
                    
                    templates.append(template_obj)
                    
                except Exception as e:
                    logger.warning(f"Failed to process template {template_name}: {e}")
                    continue
            
            logger.info(f"Discovered {len(templates)} index templates")
            return templates
            
        except Exception as e:
            logger.warning(f"Failed to discover templates: {e}")
            return []
    
    async def get_cluster_info(self) -> Dict[str, Any]:
        """Get OpenSearch cluster information."""
        if not self.async_client:
            await self.connect()
        
        try:
            response = await self.async_client.info()
            return response
        except Exception as e:
            logger.error(f"Failed to get cluster info: {e}")
            raise AnalysisError(f"Failed to get cluster info: {e}")
    
    async def get_cluster_health(self) -> Dict[str, Any]:
        """Get OpenSearch cluster health."""
        if not self.async_client:
            await self.connect()
        
        try:
            response = await self.async_client.cluster.health()
            return response
        except Exception as e:
            logger.error(f"Failed to get cluster health: {e}")
            raise AnalysisError(f"Failed to get cluster health: {e}")
    
    async def test_connection(self) -> Dict[str, Any]:
        """Test OpenSearch connection and return basic info."""
        if not self.async_client:
            await self.connect()
        
        try:
            cluster_info = await self.get_cluster_info()
            cluster_health = await self.get_cluster_health()
            
            return {
                'connected': True,
                'cluster_name': cluster_info.get('cluster_name', 'unknown'),
                'version': cluster_info.get('version', {}).get('number', 'unknown'),
                'build_flavor': cluster_info.get('version', {}).get('build_flavor', 'unknown'),
                'health_status': cluster_health.get('status', 'unknown'),
                'number_of_nodes': cluster_health.get('number_of_nodes', 0),
                'number_of_data_nodes': cluster_health.get('number_of_data_nodes', 0)
            }
            
        except Exception as e:
            logger.error(f"Connection test failed: {e}")
            return {
                'connected': False,
                'error': str(e)
            }
    
    async def get_search_capabilities(self) -> Dict[str, Any]:
        """Get OpenSearch search capabilities and limits."""
        if not self.async_client:
            await self.connect()
        
        try:
            # Test basic search capability
            test_response = await self.async_client.search(
                body={
                    'size': 0,
                    'aggs': {
                        'test_count': {
                            'value_count': {
                                'field': '_id'
                            }
                        }
                    }
                }
            )
            
            search_works = 'aggregations' in test_response
            
        except Exception as e:
            search_works = False
            logger.warning(f"Search test failed: {e}")
        
        return {
            'search_available': search_works,
            'can_list_indices': True,
            'can_access_mappings': True,
            'supports_aggregations': search_works
        }
    
    async def search_index(self, index_name: str, query: Dict[str, Any], 
                          size: int = 100) -> List[Dict[str, Any]]:
        """Search an OpenSearch index and return results."""
        if not self.async_client:
            await self.connect()
        
        try:
            response = await self.async_client.search(
                index=index_name,
                body={
                    'query': query,
                    'size': size,
                    'sort': [{'@timestamp': {'order': 'desc'}}] if '@timestamp' in query else []
                }
            )
            
            documents = []
            for hit in response.get('hits', {}).get('hits', []):
                doc = hit.get('_source', {})
                doc['_index'] = hit.get('_index')
                doc['_id'] = hit.get('_id')
                doc['_score'] = hit.get('_score')
                documents.append(doc)
            
            return documents
            
        except Exception as e:
            logger.error(f"Search failed for index {index_name}: {e}")
            raise AnalysisError(f"Search failed: {e}")
    
    async def close(self):
        """Close OpenSearch connections."""
        if self.async_client:
            try:
                await self.async_client.close()
            except Exception as e:
                logger.warning(f"Error closing async client: {e}")
            finally:
                self.async_client = None
        
        if self.client:
            try:
                self.client.close()
            except Exception as e:
                logger.warning(f"Error closing sync client: {e}")
            finally:
                self.client = None
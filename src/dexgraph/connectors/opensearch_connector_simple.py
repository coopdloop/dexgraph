"""Simplified OpenSearch connector using synchronous client only."""

import json
import logging
from datetime import datetime
from typing import Dict, List, Optional, Any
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


class OpenSearchConnector:
    """Simplified OpenSearch connector using synchronous operations."""
    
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
    
    def connect(self) -> bool:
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
            
            # Create client
            self.client = OpenSearch(**connection_config)
            
            # Test connection
            cluster_info = self.client.info()
            logger.info(f"Successfully connected to OpenSearch cluster: {cluster_info.get('cluster_name', 'unknown')}")
            return True
            
        except (ConnectionError, AuthenticationException) as e:
            logger.error(f"Failed to connect to OpenSearch: {e}")
            raise AnalysisError(f"OpenSearch connection failed: {e}")
        except Exception as e:
            logger.error(f"Unexpected error connecting to OpenSearch: {e}")
            raise AnalysisError(f"OpenSearch connection failed: {e}")
    
    def _discover_indices(self, max_indices: Optional[int] = None) -> List[OpenSearchIndex]:
        """Discover OpenSearch indices with metadata."""
        try:
            # Get indices with stats
            cat_response = self.client.cat.indices(
                format='json',
                h='index,health,status,docs.count,docs.deleted,store.size',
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
                    opensearch_index = OpenSearchIndex(
                        name=idx_info['index'],
                        health=idx_info.get('health', 'unknown'),
                        status=idx_info.get('status', 'unknown'),
                        doc_count=int(idx_info.get('docs.count', 0) or 0),
                        doc_deleted=int(idx_info.get('docs.deleted', 0) or 0),
                        store_size_bytes=int(idx_info.get('store.size', 0) or 0)
                    )
                    
                    indices.append(opensearch_index)
                    logger.info(f"Added index {idx_info['index']} to discovery results")
                    
                except Exception as e:
                    logger.warning(f"Failed to process index {idx_info.get('index', 'unknown')}: {e}")
                    continue
            
            logger.info(f"Successfully discovered {len(indices)} indices")
            return indices
            
        except Exception as e:
            logger.error(f"Failed to discover indices: {e}")
            return []
    
    def search_index(self, index_name: str, query: Dict[str, Any], size: int = 100) -> List[Dict[str, Any]]:
        """Search an OpenSearch index and return results."""
        try:
            response = self.client.search(
                index=index_name,
                body={
                    'query': query,
                    'size': size,
                    'sort': [{'@timestamp': {'order': 'desc'}}] if '@timestamp' in str(query) else []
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
    
    def get_search_capabilities(self) -> Dict[str, Any]:
        """Get OpenSearch search capabilities."""
        try:
            # Test basic search capability
            test_response = self.client.search(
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
    
    def close(self):
        """Close OpenSearch connection."""
        if self.client:
            try:
                self.client.close()
            except Exception as e:
                logger.warning(f"Error closing client: {e}")
            finally:
                self.client = None
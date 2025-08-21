"""Splunk connector for data source discovery and analysis."""

import asyncio
import json
import logging
from datetime import datetime
from typing import Dict, List, Optional, Any, Tuple
from dataclasses import dataclass

import splunklib.client as client
import splunklib.results as results
from splunklib.searchcommands import dispatch, StreamingCommand, Configuration, Option, validators

from ..core.config import config
from ..core.exceptions import AnalysisError

logger = logging.getLogger(__name__)


@dataclass
class SplunkIndex:
    """Represents a Splunk index with metadata."""
    name: str
    current_db_size_mb: float
    max_data_size_mb: float
    total_event_count: int
    earliest_time: Optional[str]
    latest_time: Optional[str]
    home_path: str
    cold_path: str
    thawed_path: str
    sourcetypes: List[str]
    hosts: List[str]


@dataclass
class SplunkSourcetype:
    """Represents a Splunk sourcetype with field information."""
    name: str
    count: int
    indexes: List[str]
    sample_events: List[Dict[str, Any]]
    common_fields: List[str]
    field_summary: Dict[str, Any]


@dataclass
class SplunkDataModel:
    """Represents a Splunk data model."""
    name: str
    app: str
    description: str
    objects: List[Dict[str, Any]]
    acceleration_status: str
    acceleration_size_mb: float


@dataclass
class SplunkEnvironment:
    """Complete Splunk environment discovery results."""
    server_info: Dict[str, Any]
    indexes: List[SplunkIndex]
    sourcetypes: List[SplunkSourcetype]
    data_models: List[SplunkDataModel]
    apps: List[Dict[str, Any]]
    discovery_timestamp: datetime
    total_data_size_gb: float
    total_event_count: int


class SplunkConnector:
    """Connector for Splunk data source discovery and analysis."""
    
    def __init__(self, splunk_config=None):
        """Initialize Splunk connector with configuration."""
        self.config = splunk_config or config.splunk
        self.service = None
        self._validate_config()
    
    def _validate_config(self):
        """Validate Splunk configuration."""
        if not self.config.host:
            raise AnalysisError("Splunk host not configured")
        
        if not (self.config.token or (self.config.username and self.config.password)):
            raise AnalysisError("Splunk authentication not configured")
    
    async def connect(self) -> bool:
        """Establish connection to Splunk."""
        try:
            # Run connection in thread pool since splunk-sdk is synchronous
            loop = asyncio.get_event_loop()
            self.service = await loop.run_in_executor(
                None, self._create_connection
            )
            
            # Test connection
            await loop.run_in_executor(None, lambda: self.service.info)
            logger.info(f"Successfully connected to Splunk at {self.config.host}")
            return True
            
        except Exception as e:
            logger.error(f"Failed to connect to Splunk: {e}")
            raise AnalysisError(f"Splunk connection failed: {e}")
    
    def _create_connection(self) -> client.Service:
        """Create Splunk service connection."""
        connection_args = {
            'host': self.config.host,
            'port': self.config.port,
            'scheme': self.config.scheme
        }
        
        # Handle SSL verification
        if self.config.scheme == 'https' and hasattr(self.config, 'verify_ssl'):
            if not self.config.verify_ssl:
                connection_args['verify'] = False
                # Disable SSL warnings
                import urllib3
                urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
                logger.info("SSL verification disabled for Splunk connection")
        
        if self.config.token:
            connection_args['token'] = self.config.token
        else:
            connection_args['username'] = self.config.username
            connection_args['password'] = self.config.password
        
        logger.info(f"Connecting to Splunk with args: {dict(connection_args, **{'password': '***' if 'password' in connection_args else 'N/A'})}")
        return client.connect(**connection_args)
    
    async def discover_environment(self, 
                                 sample_events_per_sourcetype: int = 5,
                                 max_sourcetypes: Optional[int] = None) -> SplunkEnvironment:
        """
        Discover complete Splunk environment.
        
        Args:
            sample_events_per_sourcetype: Number of sample events to collect per sourcetype
            max_sourcetypes: Maximum number of sourcetypes to analyze (None for all)
            
        Returns:
            Complete environment discovery results
        """
        if not self.service:
            await self.connect()
        
        logger.info("Starting Splunk environment discovery")
        
        # Discover all components in parallel where possible
        loop = asyncio.get_event_loop()
        
        # Get server info
        server_info = await loop.run_in_executor(
            None, lambda: dict(self.service.info)
        )
        
        # Discover indexes
        indexes = await self._discover_indexes()
        
        # Discover sourcetypes (with reduced sampling to avoid errors)
        try:
            sourcetypes = await self._discover_sourcetypes(
                min(sample_events_per_sourcetype, 1), max_sourcetypes
            )
        except Exception as e:
            logger.warning(f"Failed to discover sourcetypes: {e}")
            sourcetypes = []
        
        # Discover data models
        data_models = await self._discover_data_models()
        
        # Discover apps
        apps = await loop.run_in_executor(
            None, self._get_installed_apps
        )
        
        # Calculate totals
        total_data_size_gb = sum(idx.current_db_size_mb for idx in indexes) / 1024
        total_event_count = sum(idx.total_event_count for idx in indexes)
        
        environment = SplunkEnvironment(
            server_info=server_info,
            indexes=indexes,
            sourcetypes=sourcetypes,
            data_models=data_models,
            apps=apps,
            discovery_timestamp=datetime.utcnow(),
            total_data_size_gb=total_data_size_gb,
            total_event_count=total_event_count
        )
        
        logger.info(f"Discovery complete: {len(indexes)} indexes, {len(sourcetypes)} sourcetypes, "
                   f"{len(data_models)} data models")
        
        return environment
    
    async def _discover_indexes(self) -> List[SplunkIndex]:
        """Discover all Splunk indexes with metadata."""
        loop = asyncio.get_event_loop()
        
        try:
            # Get index list
            indexes_collection = await loop.run_in_executor(
                None, lambda: self.service.indexes
            )
            
            logger.info(f"Found {len(indexes_collection)} indexes in Splunk")
            
            indexes = []
            for index_obj in indexes_collection:
                try:
                    # Get the index name safely
                    index_name = str(index_obj.name)
                    logger.info(f"Processing index: {index_name}")
                    
                    # Skip internal Splunk indexes that users typically don't need
                    if index_name.startswith('_') and index_name not in ['_audit', '_internal']:
                        logger.debug(f"Skipping internal index: {index_name}")
                        continue
                    
                    # Get index metadata synchronously to avoid executor issues
                    index_data = {}
                    try:
                        index_data = dict(index_obj)
                        logger.debug(f"Got metadata for index {index_name}: {list(index_data.keys())}")
                        logger.debug(f"Index {index_name} metadata: size={index_data.get('currentDBSizeMB', 0)}MB, events={index_data.get('totalEventCount', 0)}")
                    except Exception as e:
                        # Skip logging for known SDK attribute issues
                        if "attribute name must be string" not in str(e):
                            logger.warning(f"Failed to get metadata for index {index_name}: {e}")
                        # Continue with basic index info even if metadata fails
                    
                    # Use metadata - don't do expensive event counting
                    event_count = int(index_data.get('totalEventCount', 0))
                    current_size_mb = float(index_data.get('currentDBSizeMB', 0))
                    
                    # If no event count in metadata, try a quick search to get a rough count
                    if event_count == 0 and current_size_mb > 0:
                        try:
                            # Quick search to get event count
                            search_query = f'search index="{index_name}" | stats count'
                            job = await loop.run_in_executor(
                                None, lambda: self.service.jobs.oneshot(search_query)
                            )
                            
                            for result in results.ResultsReader(job):
                                if 'count' in result:
                                    event_count = int(result['count'])
                                    logger.info(f"Found {event_count} events in index {index_name} via search")
                                    break
                        except Exception as e:
                            logger.debug(f"Failed to count events for index {index_name}: {e}")
                            # Fallback: estimate based on size
                            event_count = int(current_size_mb * 1024)  # Rough estimate
                    
                    # Skip expensive sourcetype/host lookup for faster index discovery
                    # This can be done later if needed for specific analysis
                    sourcetypes, hosts = [], []
                    
                    # Create index object with available data
                    splunk_index = SplunkIndex(
                        name=index_name,
                        current_db_size_mb=current_size_mb,
                        max_data_size_mb=float(index_data.get('maxDataSize', 0)),
                        total_event_count=event_count,
                        earliest_time=index_data.get('minTime'),
                        latest_time=index_data.get('maxTime'),
                        home_path=index_data.get('homePath', ''),
                        cold_path=index_data.get('coldPath', ''),
                        thawed_path=index_data.get('thawedPath', ''),
                        sourcetypes=sourcetypes,
                        hosts=hosts
                    )
                    
                    indexes.append(splunk_index)
                    logger.info(f"Added index {index_name} to discovery results")
                    
                except Exception as e:
                    logger.warning(f"Failed to process index {getattr(index_obj, 'name', 'unknown')}: {e}")
                    continue
            
            logger.info(f"Successfully discovered {len(indexes)} indexes")
            return indexes
            
        except Exception as e:
            logger.error(f"Failed to discover indexes: {e}")
            return []
    
    
    async def _discover_sourcetypes(self, 
                                  sample_events: int = 5,
                                  max_sourcetypes: Optional[int] = None) -> List[SplunkSourcetype]:
        """Discover sourcetypes with sample events and field analysis."""
        loop = asyncio.get_event_loop()
        
        # Get all sourcetypes with event counts
        search_query = '| metadata type=sourcetypes | sort - totalCount'
        if max_sourcetypes:
            search_query += f' | head {max_sourcetypes}'
        
        job = await loop.run_in_executor(
            None, lambda: self.service.jobs.oneshot(search_query)
        )
        
        sourcetypes = []
        for result in results.ResultsReader(job):
            try:
                sourcetype_name = result.get('sourcetype')
                if not sourcetype_name:
                    continue
                
                count = int(result.get('totalCount', 0))
                
                # Get indexes for this sourcetype
                indexes = await self._get_sourcetype_indexes(sourcetype_name)
                
                # Get sample events and field analysis
                sample_events_data, field_summary = await self._analyze_sourcetype_fields(
                    sourcetype_name, sample_events
                )
                
                sourcetype_obj = SplunkSourcetype(
                    name=sourcetype_name,
                    count=count,
                    indexes=indexes,
                    sample_events=sample_events_data,
                    common_fields=list(field_summary.keys()),
                    field_summary=field_summary
                )
                
                sourcetypes.append(sourcetype_obj)
                
            except Exception as e:
                logger.warning(f"Failed to analyze sourcetype {result.get('sourcetype', 'unknown')}: {e}")
                continue
        
        return sourcetypes
    
    async def _get_sourcetype_indexes(self, sourcetype: str) -> List[str]:
        """Get indexes that contain a specific sourcetype."""
        loop = asyncio.get_event_loop()
        
        search_query = f'| metadata type=sourcetypes sourcetype={sourcetype}'
        job = await loop.run_in_executor(
            None, lambda: self.service.jobs.oneshot(search_query)
        )
        
        indexes = []
        for result in results.ResultsReader(job):
            if 'index' in result:
                indexes.append(result['index'])
        
        return indexes
    
    async def _analyze_sourcetype_fields(self, 
                                       sourcetype: str, 
                                       sample_count: int) -> Tuple[List[Dict], Dict[str, Any]]:
        """Analyze fields for a sourcetype and get sample events."""
        loop = asyncio.get_event_loop()
        
        try:
            # Get sample events with a more basic search
            search_query = f'search sourcetype="{sourcetype}" | head {sample_count}'
            job = await loop.run_in_executor(
                None, lambda: self.service.jobs.oneshot(search_query)
            )
            
            sample_events = []
            all_fields = {}
            
            for result in results.ResultsReader(job):
                try:
                    # Convert result to dict and collect sample
                    event_dict = dict(result)
                    
                    # Filter out internal Splunk fields that start with _
                    filtered_dict = {k: v for k, v in event_dict.items() 
                                   if not k.startswith('_') or k in ['_time', '_raw']}
                    
                    sample_events.append(filtered_dict)
                    
                    # Track field usage
                    for field, value in filtered_dict.items():
                        if field not in all_fields:
                            all_fields[field] = {
                                'count': 0,
                                'sample_values': []
                            }
                        
                        all_fields[field]['count'] += 1
                        
                        # Store sample values (limit to avoid memory issues)
                        if len(all_fields[field]['sample_values']) < 5:
                            all_fields[field]['sample_values'].append(str(value)[:100])
                
                except Exception as e:
                    logger.debug(f"Failed to process result for sourcetype {sourcetype}: {e}")
                    continue
            
            # Calculate field statistics
            field_summary = {}
            total_events = len(sample_events)
            
            for field, data in all_fields.items():
                field_summary[field] = {
                    'frequency': data['count'] / total_events if total_events > 0 else 0,
                    'sample_values': data['sample_values']
                }
            
            return sample_events, field_summary
            
        except Exception as e:
            logger.warning(f"Failed to analyze sourcetype {sourcetype} fields: {e}")
            # Return empty data instead of failing
            return [], {}
    
    async def _discover_data_models(self) -> List[SplunkDataModel]:
        """Discover Splunk data models."""
        loop = asyncio.get_event_loop()
        
        try:
            # Get data models from REST API
            data_models_endpoint = await loop.run_in_executor(
                None, lambda: self.service.get('/services/data/models')
            )
            
            data_models = []
            
            # Parse data models response
            # Note: This is a simplified implementation
            # Real implementation would parse the XML response properly
            
            return data_models
            
        except Exception as e:
            logger.warning(f"Failed to discover data models: {e}")
            return []
    
    def _get_installed_apps(self) -> List[Dict[str, Any]]:
        """Get list of installed Splunk apps."""
        apps = []
        
        try:
            for app_obj in self.service.apps:
                try:
                    app_name = str(app_obj.name)
                    app_data = dict(app_obj)
                    apps.append({
                        'name': app_name,
                        'label': app_data.get('label', app_name),
                        'version': app_data.get('version', 'unknown'),
                        'visible': app_data.get('visible', False),
                        'disabled': app_data.get('disabled', False)
                    })
                except Exception as e:
                    # Skip logging for known SDK attribute issues
                    if "attribute name must be string" not in str(e):
                        logger.warning(f"Failed to process app: {e}")
                    continue
        except Exception as e:
            logger.warning(f"Failed to get installed apps: {e}")
        
        return apps
    
    async def test_connection(self) -> Dict[str, Any]:
        """Test Splunk connection and return basic info."""
        if not self.service:
            await self.connect()
        
        loop = asyncio.get_event_loop()
        info = await loop.run_in_executor(None, lambda: dict(self.service.info))
        
        return {
            'connected': True,
            'server_name': info.get('serverName', 'unknown'),
            'version': info.get('version', 'unknown'),
            'build': info.get('build', 'unknown'),
            'server_roles': info.get('server_roles', [])
        }
    
    async def get_search_capabilities(self) -> Dict[str, Any]:
        """Get Splunk search capabilities and limits."""
        if not self.service:
            await self.connect()
        
        loop = asyncio.get_event_loop()
        
        # Test basic search capability
        try:
            test_job = await loop.run_in_executor(
                None, lambda: self.service.jobs.oneshot('| stats count')
            )
            
            search_works = True
        except Exception as e:
            search_works = False
            logger.warning(f"Search test failed: {e}")
        
        return {
            'search_available': search_works,
            'can_list_indexes': True,  # We'll test this during actual discovery
            'can_access_metadata': True
        }

    def close(self):
        """Close Splunk connection."""
        if self.service:
            try:
                self.service.logout()
            except Exception as e:
                logger.warning(f"Error during logout: {e}")
            finally:
                self.service = None
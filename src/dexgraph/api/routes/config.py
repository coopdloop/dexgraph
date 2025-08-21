"""Configuration management API routes."""

from typing import Dict, Any, Optional
from datetime import datetime

from fastapi import APIRouter, HTTPException, Depends
from pydantic import BaseModel
from sqlalchemy.orm import Session

from ...core.config import config as app_config
from ...core.database import db
from ...connectors.splunk_connector import SplunkConnector

router = APIRouter(prefix="/config", tags=["configuration"])


class SplunkConfigModel(BaseModel):
    """Splunk configuration model."""
    host: Optional[str] = None
    port: int = 8089
    username: Optional[str] = None
    password: Optional[str] = None
    token: Optional[str] = None
    scheme: str = "https"
    verify_ssl: bool = False


class OpenSearchConfigModel(BaseModel):
    """OpenSearch configuration model."""
    host: Optional[str] = None
    port: int = 9200
    username: Optional[str] = None
    password: Optional[str] = None
    use_ssl: bool = True
    verify_certs: bool = True


class LLMConfigModel(BaseModel):
    """LLM configuration model."""
    provider: str = "openai"
    api_key: Optional[str] = None
    model: str = "gpt-4o-mini"
    base_url: Optional[str] = None
    temperature: float = 0.1
    max_tokens: int = 4096


class DatabaseConfigModel(BaseModel):
    """Database configuration model."""
    url: str = "sqlite:///~/.dexgraph/dexgraph.db"
    echo: bool = False


class ConfigResponse(BaseModel):
    """Configuration response model."""
    database: DatabaseConfigModel
    llm: LLMConfigModel
    splunk: SplunkConfigModel
    opensearch: OpenSearchConfigModel


class ConnectionTestResponse(BaseModel):
    """Connection test response model."""
    connected: bool
    server_name: Optional[str] = None
    version: Optional[str] = None
    build: Optional[str] = None
    server_roles: Optional[list] = None
    error: Optional[str] = None


def get_db_session():
    """Get database session dependency."""
    session = db.get_session()
    try:
        yield session
    finally:
        session.close()


@router.get("/", response_model=ConfigResponse)
async def get_config(db_session: Session = Depends(get_db_session)):
    """Get current application configuration."""
    try:
        # Mask sensitive data for response
        config_data = app_config.to_dict()
        
        # Mask passwords and tokens
        if config_data["splunk"]["password"]:
            config_data["splunk"]["password"] = "***"
        if config_data["splunk"]["token"]:
            config_data["splunk"]["token"] = "***"
        if config_data["opensearch"]["password"]:
            config_data["opensearch"]["password"] = "***"
        if config_data["llm"]["api_key"]:
            config_data["llm"]["api_key"] = "***"
        
        return ConfigResponse(**config_data)
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to get configuration: {str(e)}")


@router.put("/splunk")
async def update_splunk_config(
    config: SplunkConfigModel, 
    db_session: Session = Depends(get_db_session)
):
    """Update Splunk configuration."""
    try:
        # Update configuration
        if config.host is not None:
            app_config.splunk.host = config.host
        if config.port is not None:
            app_config.splunk.port = config.port
        if config.username is not None:
            app_config.splunk.username = config.username
        if config.password is not None:
            app_config.splunk.password = config.password
        if config.token is not None:
            app_config.splunk.token = config.token
        if config.scheme is not None:
            app_config.splunk.scheme = config.scheme
        if config.verify_ssl is not None:
            app_config.splunk.verify_ssl = config.verify_ssl
        
        # Save configuration
        app_config.save_config()
        
        return {"message": "Splunk configuration updated successfully"}
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to update Splunk configuration: {str(e)}")


@router.put("/opensearch")
async def update_opensearch_config(
    config: OpenSearchConfigModel, 
    db_session: Session = Depends(get_db_session)
):
    """Update OpenSearch configuration."""
    try:
        # Update configuration
        if config.host is not None:
            app_config.opensearch.host = config.host
        if config.port is not None:
            app_config.opensearch.port = config.port
        if config.username is not None:
            app_config.opensearch.username = config.username
        if config.password is not None:
            app_config.opensearch.password = config.password
        if config.use_ssl is not None:
            app_config.opensearch.use_ssl = config.use_ssl
        if config.verify_certs is not None:
            app_config.opensearch.verify_certs = config.verify_certs
        
        # Save configuration
        app_config.save_config()
        
        return {"message": "OpenSearch configuration updated successfully"}
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to update OpenSearch configuration: {str(e)}")


@router.put("/llm")
async def update_llm_config(
    config: LLMConfigModel, 
    db_session: Session = Depends(get_db_session)
):
    """Update LLM configuration."""
    try:
        # Update configuration
        if config.provider is not None:
            app_config.llm.provider = config.provider
        if config.api_key is not None:
            app_config.llm.api_key = config.api_key
        if config.model is not None:
            app_config.llm.model = config.model
        if config.base_url is not None:
            app_config.llm.base_url = config.base_url
        if config.temperature is not None:
            app_config.llm.temperature = config.temperature
        if config.max_tokens is not None:
            app_config.llm.max_tokens = config.max_tokens
        
        # Save configuration
        app_config.save_config()
        
        return {"message": "LLM configuration updated successfully"}
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to update LLM configuration: {str(e)}")


@router.post("/test-connection/splunk", response_model=ConnectionTestResponse)
async def test_splunk_connection(db_session: Session = Depends(get_db_session)):
    """Test Splunk connection."""
    try:
        connector = SplunkConnector()
        await connector.connect()
        
        # Get connection info
        info = await connector.test_connection()
        
        return ConnectionTestResponse(
            connected=True,
            server_name=info.get("server_name"),
            version=info.get("version"),
            build=info.get("build"),
            server_roles=info.get("server_roles", [])
        )
    except Exception as e:
        return ConnectionTestResponse(
            connected=False,
            error=str(e)
        )


@router.get("/discover/splunk")
async def discover_splunk_indexes(db_session: Session = Depends(get_db_session)):
    """Discover Splunk indexes and metadata."""
    try:
        connector = SplunkConnector()
        await connector.connect()
        
        # Discover environment
        environment = await connector.discover_environment(
            sample_events_per_sourcetype=1,  # Minimal sampling for discovery
            max_sourcetypes=50  # Limit for performance
        )
        
        # Format indexes for response
        indexes = []
        for idx in environment.indexes:
            indexes.append({
                "name": idx.name,
                "current_db_size_mb": idx.current_db_size_mb,
                "total_event_count": idx.total_event_count,
                "earliest_time": idx.earliest_time,
                "latest_time": idx.latest_time,
                "sourcetypes": idx.sourcetypes,
                "hosts": idx.hosts
            })
        
        return {
            "indexes": indexes,
            "total_data_size_gb": environment.total_data_size_gb,
            "total_event_count": environment.total_event_count,
            "discovery_timestamp": environment.discovery_timestamp.isoformat()
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to discover Splunk indexes: {str(e)}")


@router.get("/discover/opensearch")
async def discover_opensearch_indexes(db_session: Session = Depends(get_db_session)):
    """Discover OpenSearch indexes and metadata."""
    try:
        # TODO: Implement OpenSearch discovery
        # This would require creating an OpenSearch connector similar to SplunkConnector
        raise HTTPException(status_code=501, detail="OpenSearch discovery not yet implemented")
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to discover OpenSearch indexes: {str(e)}")
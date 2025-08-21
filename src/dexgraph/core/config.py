"""Configuration management for DexGraph."""

import os
from pathlib import Path
from typing import Optional, Dict, Any
import yaml
from dataclasses import dataclass, asdict


@dataclass
class DatabaseConfig:
    """Database configuration."""

    url: str = "sqlite:///~/.dexgraph/dexgraph.db"
    echo: bool = False


@dataclass
class LLMConfig:
    """LLM provider configuration."""

    provider: str = "openai"  # openai, anthropic, local
    api_key: Optional[str] = None
    model: str = "gpt-5-mini"
    base_url: Optional[str] = None  # For local models
    temperature: float = 0.1
    max_tokens: int = 4096


@dataclass
class LangSmithConfig:
    """LangSmith tracing configuration."""

    tracing: bool = True
    endpoint: str = "https://api.smith.langchain.com"
    api_key: Optional[str] = None
    project: str = "dexgraph-default"


@dataclass
class SplunkConfig:
    """Splunk connector configuration."""

    host: Optional[str] = None
    port: int = 8089
    username: Optional[str] = None
    password: Optional[str] = None
    token: Optional[str] = None
    scheme: str = "https"
    verify_ssl: bool = False


@dataclass
class OpenSearchConfig:
    """OpenSearch connector configuration."""

    host: Optional[str] = None
    port: int = 9200
    username: Optional[str] = None
    password: Optional[str] = None
    use_ssl: bool = True
    verify_certs: bool = True


@dataclass
class Config:
    """Main configuration class for DexGraph."""

    database: DatabaseConfig
    llm: LLMConfig
    langsmith: LangSmithConfig
    splunk: SplunkConfig
    opensearch: OpenSearchConfig

    def __init__(self):
        """Initialize with default configuration."""
        self.database = DatabaseConfig()
        self.llm = LLMConfig()
        self.langsmith = LangSmithConfig()
        self.splunk = SplunkConfig()
        self.opensearch = OpenSearchConfig()

        # Load from config file if it exists
        self.load_config()

        # Override with environment variables
        self.load_from_env()

    @property
    def config_dir(self) -> Path:
        """Get configuration directory."""
        config_dir = Path.home() / ".dexgraph"
        config_dir.mkdir(exist_ok=True)
        return config_dir

    @property
    def config_file(self) -> Path:
        """Get configuration file path."""
        return self.config_dir / "config.yaml"

    def load_config(self) -> None:
        """Load configuration from file."""
        if self.config_file.exists():
            try:
                with open(self.config_file, "r") as f:
                    data = yaml.safe_load(f)

                if data:
                    if "database" in data:
                        self.database = DatabaseConfig(**data["database"])
                    if "llm" in data:
                        self.llm = LLMConfig(**data["llm"])
                    if "langsmith" in data:
                        self.langsmith = LangSmithConfig(**data["langsmith"])
                    if "splunk" in data:
                        self.splunk = SplunkConfig(**data["splunk"])
                    if "opensearch" in data:
                        self.opensearch = OpenSearchConfig(**data["opensearch"])

            except Exception as e:
                print(f"Warning: Failed to load config file: {e}")

    def load_from_env(self) -> None:
        """Load configuration from environment variables."""
        # LLM configuration
        if os.getenv("OPENAI_API_KEY"):
            self.llm.api_key = os.getenv("OPENAI_API_KEY")
            if os.getenv("OPENAI_MODEL"):
                self.llm.model = os.getenv("OPENAI_MODEL")
        elif os.getenv("ANTHROPIC_API_KEY"):
            self.llm.provider = "anthropic"
            self.llm.api_key = os.getenv("ANTHROPIC_API_KEY")
            self.llm.model = os.getenv("ANTHROPIC_MODEL", "claude-3-7-sonnet-latest")

        # Database configuration
        if os.getenv("DEXGRAPH_DB_URL"):
            self.database.url = os.getenv("DEXGRAPH_DB_URL")

        # Splunk configuration
        if os.getenv("SPLUNK_HOST"):
            self.splunk.host = os.getenv("SPLUNK_HOST")
        if os.getenv("SPLUNK_USERNAME"):
            self.splunk.username = os.getenv("SPLUNK_USERNAME")
        if os.getenv("SPLUNK_PASSWORD"):
            self.splunk.password = os.getenv("SPLUNK_PASSWORD")
        if os.getenv("SPLUNK_TOKEN"):
            self.splunk.token = os.getenv("SPLUNK_TOKEN")

        # LangSmith configuration
        if os.getenv("LANGSMITH_TRACING"):
            self.langsmith.tracing = os.getenv("LANGSMITH_TRACING").lower() == "true"
        if os.getenv("LANGSMITH_ENDPOINT"):
            self.langsmith.endpoint = os.getenv("LANGSMITH_ENDPOINT")
        if os.getenv("LANGSMITH_API_KEY"):
            self.langsmith.api_key = os.getenv("LANGSMITH_API_KEY")
        if os.getenv("LANGSMITH_PROJECT"):
            self.langsmith.project = os.getenv("LANGSMITH_PROJECT")

        # OpenSearch configuration
        if os.getenv("OPENSEARCH_HOST"):
            self.opensearch.host = os.getenv("OPENSEARCH_HOST")
        if os.getenv("OPENSEARCH_USERNAME"):
            self.opensearch.username = os.getenv("OPENSEARCH_USERNAME")
        if os.getenv("OPENSEARCH_PASSWORD"):
            self.opensearch.password = os.getenv("OPENSEARCH_PASSWORD")

    def save_config(self) -> None:
        """Save configuration to file."""
        config_data = {
            "database": asdict(self.database),
            "llm": asdict(self.llm),
            "langsmith": asdict(self.langsmith),
            "splunk": asdict(self.splunk),
            "opensearch": asdict(self.opensearch),
        }

        # Store the actual passwords, but mark them for security
        # We'll mask them only during display, not storage
        with open(self.config_file, "w") as f:
            yaml.dump(config_data, f, default_flow_style=False)

    def to_dict(self) -> Dict[str, Any]:
        """Convert configuration to dictionary."""
        return {
            "database": asdict(self.database),
            "llm": asdict(self.llm),
            "langsmith": asdict(self.langsmith),
            "splunk": asdict(self.splunk),
            "opensearch": asdict(self.opensearch),
        }


# Global configuration instance
config = Config()


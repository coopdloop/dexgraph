"""Configuration commands."""

import click
from rich.console import Console
from rich.table import Table
from rich.prompt import Prompt

from ...core.config import config as app_config
from ...core.exceptions import ConfigError

console = Console()


@click.group(name='config')
def config():
    """Manage DexGraph configuration."""
    pass


@config.command()
def show():
    """Show current configuration."""
    console.print("[bold]DexGraph Configuration[/bold]")
    
    # Database configuration
    db_table = Table(title="Database")
    db_table.add_column("Setting", style="cyan")
    db_table.add_column("Value", style="magenta")
    
    db_table.add_row("URL", app_config.database.url)
    db_table.add_row("Echo", str(app_config.database.echo))
    
    console.print(db_table)
    
    # LLM configuration
    llm_table = Table(title="LLM")
    llm_table.add_column("Setting", style="cyan")
    llm_table.add_column("Value", style="magenta")
    
    llm_table.add_row("Provider", app_config.llm.provider)
    llm_table.add_row("Model", app_config.llm.model)
    llm_table.add_row("API Key", "***" if app_config.llm.api_key else "Not set")
    llm_table.add_row("Temperature", str(app_config.llm.temperature))
    llm_table.add_row("Max Tokens", str(app_config.llm.max_tokens))
    
    console.print(llm_table)
    
    # Splunk configuration
    splunk_table = Table(title="Splunk")
    splunk_table.add_column("Setting", style="cyan")
    splunk_table.add_column("Value", style="magenta")
    
    splunk_table.add_row("Host", app_config.splunk.host or "Not set")
    splunk_table.add_row("Port", str(app_config.splunk.port))
    splunk_table.add_row("Scheme", app_config.splunk.scheme)
    splunk_table.add_row("Username", app_config.splunk.username or "Not set")
    splunk_table.add_row("Password", "***" if app_config.splunk.password else "Not set")
    splunk_table.add_row("Token", "***" if app_config.splunk.token else "Not set")
    
    console.print(splunk_table)
    
    # OpenSearch configuration
    os_table = Table(title="OpenSearch")
    os_table.add_column("Setting", style="cyan")
    os_table.add_column("Value", style="magenta")
    
    os_table.add_row("Host", app_config.opensearch.host or "Not set")
    os_table.add_row("Port", str(app_config.opensearch.port))
    os_table.add_row("Username", app_config.opensearch.username or "Not set")
    os_table.add_row("Password", "***" if app_config.opensearch.password else "Not set")
    os_table.add_row("Use SSL", str(app_config.opensearch.use_ssl))
    
    console.print(os_table)


@config.command()
@click.option('--provider', type=click.Choice(['openai', 'anthropic', 'local']))
@click.option('--model', help='Model name')
@click.option('--api-key', help='API key')
def llm(provider, model, api_key):
    """Configure LLM settings."""
    if provider:
        app_config.llm.provider = provider
        console.print(f"[green]✓[/green] Set LLM provider to {provider}")
    
    if model:
        app_config.llm.model = model
        console.print(f"[green]✓[/green] Set LLM model to {model}")
    
    if api_key:
        app_config.llm.api_key = api_key
        console.print(f"[green]✓[/green] Set API key")
    
    if provider or model or api_key:
        app_config.save_config()
        console.print("[green]✓[/green] Configuration saved")


@config.command()
@click.option('--host', help='Splunk host')
@click.option('--port', type=int, help='Splunk port')
@click.option('--username', help='Splunk username')
@click.option('--password', help='Splunk password')
@click.option('--token', help='Splunk token')
@click.option('--scheme', type=click.Choice(['http', 'https']), help='Connection scheme (http or https)')
def splunk(host, port, username, password, token, scheme):
    """Configure Splunk connection."""
    if host:
        app_config.splunk.host = host
        console.print(f"[green]✓[/green] Set Splunk host to {host}")
    
    if port:
        app_config.splunk.port = port
        console.print(f"[green]✓[/green] Set Splunk port to {port}")
    
    if username:
        app_config.splunk.username = username
        console.print(f"[green]✓[/green] Set Splunk username to {username}")
    
    if password:
        app_config.splunk.password = password
        console.print(f"[green]✓[/green] Set Splunk password")
    
    if token:
        app_config.splunk.token = token
        console.print(f"[green]✓[/green] Set Splunk token")
    
    if scheme:
        app_config.splunk.scheme = scheme
        console.print(f"[green]✓[/green] Set Splunk scheme to {scheme}")
    
    if any([host, port, username, password, token, scheme]):
        app_config.save_config()
        console.print("[green]✓[/green] Configuration saved")


@config.command()
@click.option('--host', help='OpenSearch host')
@click.option('--port', type=int, help='OpenSearch port')
@click.option('--username', help='OpenSearch username')
@click.option('--password', help='OpenSearch password')
def opensearch(host, port, username, password):
    """Configure OpenSearch connection."""
    if host:
        app_config.opensearch.host = host
        console.print(f"[green]✓[/green] Set OpenSearch host to {host}")
    
    if port:
        app_config.opensearch.port = port
        console.print(f"[green]✓[/green] Set OpenSearch port to {port}")
    
    if username:
        app_config.opensearch.username = username
        console.print(f"[green]✓[/green] Set OpenSearch username to {username}")
    
    if password:
        app_config.opensearch.password = password
        console.print(f"[green]✓[/green] Set OpenSearch password")
    
    if any([host, port, username, password]):
        app_config.save_config()
        console.print("[green]✓[/green] Configuration saved")
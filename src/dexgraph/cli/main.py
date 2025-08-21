"""Main CLI entry point for DexGraph."""

import click
from rich.console import Console
from rich.table import Table

from ..core.config import config
from ..core.database import db
from ..core.exceptions import DexGraphError
from .commands import analyze, project, config_cmd, tui_cmd, discover

console = Console()


@click.group()
@click.version_option(version="0.1.0", prog_name="dexgraph")
@click.option('--verbose', '-v', is_flag=True, help='Enable verbose output')
@click.pass_context
def cli(ctx, verbose):
    """
    DexGraph: AI-powered security log analysis tool.

    Leverages ML/AI and LLM technologies to provide automated security log
    analysis, gap detection, and intelligent SIGMA rule generation.
    """
    ctx.ensure_object(dict)
    ctx.obj['verbose'] = verbose

    # Initialize database on first run
    try:
        db.create_tables()
    except Exception as e:
        if verbose:
            console.print(f"[red]Database initialization error: {e}[/red]")


@cli.command()
def init():
    """Initialize DexGraph configuration and database."""
    try:
        # Create database tables
        db.create_tables()
        console.print("[green]✓[/green] Database initialized")

        # Save default configuration
        config.save_config()
        console.print(f"[green]✓[/green] Configuration saved to {config.config_file}")

        console.print("\n[bold]DexGraph initialized successfully![/bold]")
        console.print(f"Configuration directory: {config.config_dir}")

    except Exception as e:
        console.print(f"[red]Initialization failed: {e}[/red]")
        raise click.Abort()


@cli.command()
@click.option('--host', default='127.0.0.1', help='Host to bind the API server')
@click.option('--port', default=9000, help='Port to bind the API server')
@click.option('--reload', is_flag=True, help='Enable auto-reload for development')
def api(host, port, reload):
    """Start the DexGraph API server."""
    try:
        from ..api.main import run_server
        run_server(host=host, port=port, reload=reload)
    except ImportError as e:
        console.print(f"[red]API dependencies not available: {e}[/red]")
        console.print("[yellow]Install with: pip install fastapi uvicorn[/yellow]")
        raise click.Abort()
    except Exception as e:
        console.print(f"[red]Failed to start API server: {e}[/red]")
        raise click.Abort()


@cli.command()
def status():
    """Show DexGraph status and configuration."""
    console.print("[bold]DexGraph Status[/bold]")

    # Configuration status
    config_table = Table(title="Configuration")
    config_table.add_column("Setting", style="cyan")
    config_table.add_column("Value", style="magenta")

    config_table.add_row("Config File", str(config.config_file))
    config_table.add_row("Database URL", config.database.url)
    config_table.add_row("LLM Provider", config.llm.provider)
    config_table.add_row("LLM Model", config.llm.model)

    console.print(config_table)

    # Project status
    try:
        projects = db.list_projects()

        project_table = Table(title="Projects")
        project_table.add_column("ID", style="cyan")
        project_table.add_column("Name", style="magenta")
        project_table.add_column("Created", style="green")

        for project in projects:
            project_table.add_row(
                str(project.id),
                project.name,
                project.created_at.strftime("%Y-%m-%d %H:%M")
            )

        console.print(project_table)

    except Exception as e:
        console.print(f"[red]Error reading projects: {e}[/red]")


# Register command groups
cli.add_command(analyze.analyze)
cli.add_command(project.project)
cli.add_command(config_cmd.config)
cli.add_command(tui_cmd.tui)
cli.add_command(discover.discover)


if __name__ == "__main__":
    cli()

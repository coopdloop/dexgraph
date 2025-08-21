"""TUI launch command."""

import click
from rich.console import Console

console = Console()


@click.command()
def tui():
    """Launch the terminal user interface."""
    try:
        from ...tui.app import DexGraphApp
        
        app = DexGraphApp()
        app.run()
        
    except ImportError as e:
        console.print(f"[red]TUI dependencies not available: {e}[/red]")
        console.print("Install with: uv add textual")
    except Exception as e:
        console.print(f"[red]Failed to launch TUI: {e}[/red]")
"""Project management commands."""

import click
from rich.console import Console
from rich.table import Table
from rich.prompt import Prompt

from ...core.database import db
from ...core.exceptions import DatabaseError

console = Console()


@click.group()
def project():
    """Manage analysis projects."""
    pass


@project.command()
@click.option('--name', '-n', help='Project name')
@click.option('--description', '-d', help='Project description')
def create(name, description):
    """Create a new analysis project."""
    if not name:
        name = Prompt.ask("Project name")
    
    if not description:
        description = Prompt.ask("Project description", default="")
    
    try:
        project = db.create_project(name=name, description=description)
        console.print(f"[green]✓[/green] Created project '{project.name}' (ID: {project.id})")
        
    except Exception as e:
        console.print(f"[red]Failed to create project: {e}[/red]")
        raise click.Abort()


@project.command()
def list():
    """List all projects."""
    try:
        projects = db.list_projects()
        
        if not projects:
            console.print("[yellow]No projects found. Create one with 'dexgraph project create'[/yellow]")
            return
        
        table = Table(title="DexGraph Projects")
        table.add_column("ID", style="cyan")
        table.add_column("Name", style="magenta") 
        table.add_column("Description", style="white")
        table.add_column("Created", style="green")
        table.add_column("Updated", style="green")
        
        for proj in projects:
            table.add_row(
                str(proj.id),
                proj.name,
                proj.description or "",
                proj.created_at.strftime("%Y-%m-%d %H:%M"),
                proj.updated_at.strftime("%Y-%m-%d %H:%M")
            )
        
        console.print(table)
        
    except Exception as e:
        console.print(f"[red]Failed to list projects: {e}[/red]")


@project.command()
@click.argument('project_id', type=int)
def show(project_id):
    """Show project details."""
    try:
        proj = db.get_project(project_id)
        
        if not proj:
            console.print(f"[red]Project {project_id} not found[/red]")
            return
        
        console.print(f"[bold]Project: {proj.name}[/bold]")
        console.print(f"ID: {proj.id}")
        console.print(f"Description: {proj.description or 'None'}")
        console.print(f"Created: {proj.created_at}")
        console.print(f"Updated: {proj.updated_at}")
        
        # Show analysis runs
        if proj.analysis_runs:
            table = Table(title="Analysis Runs")
            table.add_column("ID", style="cyan")
            table.add_column("Name", style="magenta")
            table.add_column("Status", style="white")
            table.add_column("Start Time", style="green")
            
            for run in proj.analysis_runs:
                table.add_row(
                    str(run.id),
                    run.name,
                    run.status,
                    run.start_time.strftime("%Y-%m-%d %H:%M")
                )
            
            console.print(table)
        
    except Exception as e:
        console.print(f"[red]Failed to show project: {e}[/red]")
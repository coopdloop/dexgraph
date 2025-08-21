"""Discovery commands for data source exploration."""

import click
import asyncio
import json
from datetime import datetime
from pathlib import Path
from rich.console import Console
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn, TaskProgressColumn
from rich.table import Table

from ...core.database import db
from ...core.exceptions import AnalysisError
from ...connectors.splunk_connector import SplunkConnector

console = Console()


@click.group()
def discover():
    """Discover and analyze data sources."""
    pass


@discover.command()
@click.option('--project', '-p', type=int, required=True, help='Project ID')
@click.option('--name', '-n', help='Discovery run name')
@click.option('--environment', '-e', help='Environment name (e.g., prod, dev, test)')
@click.option('--max-sourcetypes', type=int, help='Maximum sourcetypes to analyze (default: all)')
@click.option('--sample-events', type=int, default=5, help='Sample events per sourcetype')
@click.option('--output', '-o', type=click.Path(), help='Export results to file')
@click.option('--format', 'output_format', type=click.Choice(['json', 'csv']), 
              default='json', help='Output format')
@click.option('--store/--no-store', default=True, help='Store results in database')
def splunk(project, name, environment, max_sourcetypes, sample_events, output, output_format, store):
    """Discover Splunk environment data sources."""
    
    # Generate default name if not provided
    if not name:
        env_suffix = f" ({environment})" if environment else ""
        name = f"Splunk Discovery{env_suffix} - {datetime.now().strftime('%Y-%m-%d %H:%M')}"
    
    try:
        # Verify project exists
        proj = db.get_project(project)
        if not proj:
            console.print(f"[red]Project {project} not found[/red]")
            return
        
        console.print(f"[blue]Starting Splunk discovery for project: {proj.name}[/blue]")
        
        # Run discovery
        result = asyncio.run(_run_splunk_discovery(
            project_id=project,
            run_name=name,
            environment=environment,
            max_sourcetypes=max_sourcetypes,
            sample_events=sample_events,
            store_results=store
        ))
        
        # Display results
        _display_discovery_summary(result)
        
        # Export if requested
        if output:
            _export_discovery_results(result, output, output_format)
        
        console.print(f"[green]✓[/green] Splunk discovery completed successfully")
        
    except Exception as e:
        console.print(f"[red]Discovery failed: {e}[/red]")
        raise click.Abort()


async def _run_splunk_discovery(project_id: int, 
                              run_name: str,
                              environment: str = None,
                              max_sourcetypes: int = None,
                              sample_events: int = 5,
                              store_results: bool = True):
    """Run Splunk discovery workflow."""
    
    # Create analysis run for tracking
    analysis_run = None
    if store_results:
        analysis_run = db.create_analysis_run(
            project_id=project_id,
            name=run_name,
            config_data={
                'analysis_type': 'discovery',
                'source_type': 'splunk',
                'environment': environment,
                'max_sourcetypes': max_sourcetypes,
                'sample_events': sample_events
            }
        )
        
        console.print(f"[green]✓[/green] Created discovery run '{analysis_run.name}' (ID: {analysis_run.id})")
    
    # Initialize Splunk connector
    connector = SplunkConnector()
    
    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        BarColumn(),
        TaskProgressColumn(),
        console=console
    ) as progress:
        
        # Test connection
        connection_task = progress.add_task("Testing Splunk connection...", total=None)
        
        try:
            connection_info = await connector.test_connection()
            progress.update(connection_task, description="✓ Connected to Splunk", completed=True)
            
            console.print(f"[green]Connected to: {connection_info['server_name']} "
                         f"(v{connection_info['version']})[/green]")
            
        except Exception as e:
            progress.update(connection_task, description="✗ Connection failed", completed=True)
            if analysis_run:
                db.update_analysis_run(analysis_run.id, status='failed')
            raise AnalysisError(f"Splunk connection failed: {e}")
        
        # Run environment discovery
        discovery_task = progress.add_task("Discovering Splunk environment...", total=100)
        
        try:
            # Update progress during discovery
            progress.update(discovery_task, advance=10, description="Discovering indexes...")
            
            environment_data = await connector.discover_environment(
                sample_events_per_sourcetype=sample_events,
                max_sourcetypes=max_sourcetypes
            )
            
            progress.update(discovery_task, advance=30, description="Analyzing sourcetypes...")
            progress.update(discovery_task, advance=30, description="Discovering data models...")
            progress.update(discovery_task, advance=30, description="Finalizing discovery...")
            
            progress.update(discovery_task, completed=100, description="✓ Discovery complete")
            
        except Exception as e:
            progress.update(discovery_task, description="✗ Discovery failed")
            if analysis_run:
                db.update_analysis_run(analysis_run.id, status='failed')
            raise AnalysisError(f"Environment discovery failed: {e}")
        finally:
            connector.close()
    
    # Store results in database
    if store_results and analysis_run:
        storage_task_id = None
        with Progress(SpinnerColumn(), TextColumn("[progress.description]{task.description}"), console=console) as progress:
            storage_task_id = progress.add_task("Storing discovery results...", total=None)
            
            try:
                await _store_discovery_results(analysis_run.id, environment_data, environment)
                progress.update(storage_task_id, description="✓ Results stored", completed=True)
                
                # Update analysis run
                db.update_analysis_run(
                    analysis_run.id, 
                    status='completed',
                    log_entry_count=environment_data.total_event_count,
                    processing_time=10.0  # TODO: Track actual processing time
                )
                
            except Exception as e:
                progress.update(storage_task_id, description="✗ Storage failed")
                console.print(f"[yellow]Warning: Failed to store results in database: {e}[/yellow]")
    
    return {
        'environment_data': environment_data,
        'analysis_run_id': analysis_run.id if analysis_run else None,
        'discovery_timestamp': environment_data.discovery_timestamp
    }


async def _store_discovery_results(analysis_run_id: int, 
                                 environment_data, 
                                 environment_name: str = None):
    """Store discovery results in database."""
    
    # Get the analysis run and its project properly
    analysis_run = db.get_analysis_run(analysis_run_id)
    project = db.get_project(analysis_run.project_id)
    
    # Store each index as a LogSource
    for index in environment_data.indexes:
        config_data = {
            'discovery_type': 'splunk_index',
            'environment': environment_name,
            'index_metadata': {
                'current_db_size_mb': index.current_db_size_mb,
                'max_data_size_mb': index.max_data_size_mb,
                'total_event_count': index.total_event_count,
                'earliest_time': index.earliest_time,
                'latest_time': index.latest_time,
                'home_path': index.home_path,
                'cold_path': index.cold_path,
                'thawed_path': index.thawed_path,
                'sourcetypes': index.sourcetypes,
                'hosts': index.hosts
            },
            'discovery_run_id': analysis_run_id,
            'discovered_at': environment_data.discovery_timestamp.isoformat()
        }
        
        # Check if this index already exists for this project
        existing_source = db.get_log_source_by_name(project.id, f"splunk_index_{index.name}")
        
        if existing_source:
            # Update existing source
            existing_source.config_data = config_data
            db.session.commit()
        else:
            # Create new log source
            db.create_log_source(
                project_id=project.id,
                name=f"splunk_index_{index.name}",
                source_type='splunk_index',
                config_data=config_data
            )
    
    # Store each sourcetype as a LogSource
    for sourcetype in environment_data.sourcetypes:
        config_data = {
            'discovery_type': 'splunk_sourcetype',
            'environment': environment_name,
            'sourcetype_metadata': {
                'count': sourcetype.count,
                'indexes': sourcetype.indexes,
                'common_fields': sourcetype.common_fields,
                'field_summary': sourcetype.field_summary,
                'sample_events': sourcetype.sample_events[:2]  # Store limited samples
            },
            'discovery_run_id': analysis_run_id,
            'discovered_at': environment_data.discovery_timestamp.isoformat()
        }
        
        existing_source = db.get_log_source_by_name(project.id, f"splunk_sourcetype_{sourcetype.name}")
        
        if existing_source:
            existing_source.config_data = config_data
            db.session.commit()
        else:
            db.create_log_source(
                project_id=project.id,
                name=f"splunk_sourcetype_{sourcetype.name}",
                source_type='splunk_sourcetype',
                config_data=config_data
            )


def _display_discovery_summary(result):
    """Display discovery results summary."""
    environment_data = result['environment_data']
    
    # Main summary table
    summary_table = Table(title="Splunk Environment Discovery Summary")
    summary_table.add_column("Metric", style="cyan")
    summary_table.add_column("Value", style="magenta")
    
    summary_table.add_row("Server", environment_data.server_info.get('serverName', 'Unknown'))
    summary_table.add_row("Version", environment_data.server_info.get('version', 'Unknown'))
    summary_table.add_row("Total Indexes", str(len(environment_data.indexes)))
    summary_table.add_row("Total Sourcetypes", str(len(environment_data.sourcetypes)))
    summary_table.add_row("Total Data Models", str(len(environment_data.data_models)))
    summary_table.add_row("Total Apps", str(len(environment_data.apps)))
    summary_table.add_row("Total Data Size", f"{environment_data.total_data_size_gb:.2f} GB")
    summary_table.add_row("Total Events", f"{environment_data.total_event_count:,}")
    summary_table.add_row("Discovery Time", environment_data.discovery_timestamp.strftime('%Y-%m-%d %H:%M:%S'))
    
    console.print(summary_table)
    
    # Top indexes by size
    if environment_data.indexes:
        indexes_table = Table(title="Top Indexes by Size")
        indexes_table.add_column("Index", style="cyan")
        indexes_table.add_column("Size (MB)", style="green")
        indexes_table.add_column("Events", style="blue")
        indexes_table.add_column("Sourcetypes", style="yellow")
        
        # Sort by size and show top 10
        top_indexes = sorted(
            environment_data.indexes, 
            key=lambda x: x.current_db_size_mb, 
            reverse=True
        )[:10]
        
        for index in top_indexes:
            indexes_table.add_row(
                index.name,
                f"{index.current_db_size_mb:,.1f}",
                f"{index.total_event_count:,}",
                f"{len(index.sourcetypes)}"
            )
        
        console.print(indexes_table)
    
    # Top sourcetypes by event count
    if environment_data.sourcetypes:
        sourcetypes_table = Table(title="Top Sourcetypes by Event Count")
        sourcetypes_table.add_column("Sourcetype", style="cyan")
        sourcetypes_table.add_column("Events", style="green")
        sourcetypes_table.add_column("Indexes", style="blue")
        sourcetypes_table.add_column("Fields", style="yellow")
        
        # Sort by count and show top 10
        top_sourcetypes = sorted(
            environment_data.sourcetypes, 
            key=lambda x: x.count, 
            reverse=True
        )[:10]
        
        for sourcetype in top_sourcetypes:
            sourcetypes_table.add_row(
                sourcetype.name,
                f"{sourcetype.count:,}",
                f"{len(sourcetype.indexes)}",
                f"{len(sourcetype.common_fields)}"
            )
        
        console.print(sourcetypes_table)


def _export_discovery_results(result, output_path: str, format: str):
    """Export discovery results to file."""
    environment_data = result['environment_data']
    
    try:
        if format == 'json':
            # Convert to JSON-serializable format
            export_data = {
                'discovery_metadata': {
                    'timestamp': environment_data.discovery_timestamp.isoformat(),
                    'server_info': environment_data.server_info,
                    'total_data_size_gb': environment_data.total_data_size_gb,
                    'total_event_count': environment_data.total_event_count
                },
                'indexes': [
                    {
                        'name': idx.name,
                        'current_db_size_mb': idx.current_db_size_mb,
                        'max_data_size_mb': idx.max_data_size_mb,
                        'total_event_count': idx.total_event_count,
                        'earliest_time': idx.earliest_time,
                        'latest_time': idx.latest_time,
                        'sourcetypes': idx.sourcetypes,
                        'hosts': idx.hosts
                    }
                    for idx in environment_data.indexes
                ],
                'sourcetypes': [
                    {
                        'name': st.name,
                        'count': st.count,
                        'indexes': st.indexes,
                        'common_fields': st.common_fields,
                        'field_summary': st.field_summary
                    }
                    for st in environment_data.sourcetypes
                ],
                'data_models': [
                    {
                        'name': dm.name,
                        'app': dm.app,
                        'description': dm.description,
                        'objects': dm.objects,
                        'acceleration_status': dm.acceleration_status
                    }
                    for dm in environment_data.data_models
                ],
                'apps': environment_data.apps
            }
            
            with open(output_path, 'w') as f:
                json.dump(export_data, f, indent=2)
            
            console.print(f"[green]✓[/green] Results exported to {output_path}")
        
        elif format == 'csv':
            # Export multiple CSV files
            base_path = Path(output_path)
            base_name = base_path.stem
            
            # Export indexes
            indexes_path = base_path.parent / f"{base_name}_indexes.csv"
            _export_indexes_csv(environment_data.indexes, str(indexes_path))
            
            # Export sourcetypes
            sourcetypes_path = base_path.parent / f"{base_name}_sourcetypes.csv"
            _export_sourcetypes_csv(environment_data.sourcetypes, str(sourcetypes_path))
            
            console.print(f"[green]✓[/green] CSV files exported:")
            console.print(f"  Indexes: {indexes_path}")
            console.print(f"  Sourcetypes: {sourcetypes_path}")
        
    except Exception as e:
        console.print(f"[red]Export failed: {e}[/red]")


def _export_indexes_csv(indexes, output_path: str):
    """Export indexes to CSV format."""
    import csv
    
    with open(output_path, 'w', newline='') as csvfile:
        writer = csv.writer(csvfile)
        writer.writerow([
            'Index', 'Size_MB', 'Max_Size_MB', 'Event_Count', 
            'Earliest_Time', 'Latest_Time', 'Sourcetypes_Count', 'Hosts_Count'
        ])
        
        for index in indexes:
            writer.writerow([
                index.name,
                index.current_db_size_mb,
                index.max_data_size_mb,
                index.total_event_count,
                index.earliest_time,
                index.latest_time,
                len(index.sourcetypes),
                len(index.hosts)
            ])


def _export_sourcetypes_csv(sourcetypes, output_path: str):
    """Export sourcetypes to CSV format."""
    import csv
    
    with open(output_path, 'w', newline='') as csvfile:
        writer = csv.writer(csvfile)
        writer.writerow([
            'Sourcetype', 'Event_Count', 'Indexes_Count', 'Fields_Count'
        ])
        
        for sourcetype in sourcetypes:
            writer.writerow([
                sourcetype.name,
                sourcetype.count,
                len(sourcetype.indexes),
                len(sourcetype.common_fields)
            ])


@discover.command()
@click.option('--project', '-p', type=int, required=True, help='Project ID')
def status(project):
    """Show discovery status for a project."""
    try:
        proj = db.get_project(project)
        if not proj:
            console.print(f"[red]Project {project} not found[/red]")
            return
        
        # Get discovery runs
        discovery_runs = db.get_analysis_runs(
            project_id=project,
            analysis_type='discovery'
        )
        
        if not discovery_runs:
            console.print(f"[yellow]No discovery runs found for project: {proj.name}[/yellow]")
            return
        
        # Display discovery runs
        runs_table = Table(title=f"Discovery Runs - {proj.name}")
        runs_table.add_column("ID", style="cyan")
        runs_table.add_column("Name", style="white")
        runs_table.add_column("Status", style="green")
        runs_table.add_column("Started", style="blue")
        runs_table.add_column("Events", style="yellow")
        
        for run in discovery_runs:
            status_color = "green" if run.status == 'completed' else "red" if run.status == 'failed' else "yellow"
            runs_table.add_row(
                str(run.id),
                run.name,
                f"[{status_color}]{run.status}[/{status_color}]",
                run.start_time.strftime('%Y-%m-%d %H:%M'),
                f"{run.log_entry_count:,}" if run.log_entry_count else "0"
            )
        
        console.print(runs_table)
        
    except Exception as e:
        console.print(f"[red]Failed to get discovery status: {e}[/red]")
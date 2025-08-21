"""Analysis commands."""

import click
import asyncio
import logging
from pathlib import Path
from rich.console import Console
from rich.progress import Progress, SpinnerColumn, TextColumn

logger = logging.getLogger(__name__)

from ...core.database import db
from ...core.exceptions import (
    AnalysisError, ValidationError, ConnectorError, 
    ParserError, handle_cli_error
)
from ...core.validation import (
    validate_project_id, validate_analysis_name, 
    AnalysisValidator, FileValidator
)
from ...parsers.auto_detect import auto_detector
from ...ml.bulk_analyzer import bulk_analyzer
from ...ml.threat_analysis_workflow import threat_analysis_workflow
from ...connectors.splunk_connector import SplunkConnector
from ...connectors.opensearch_connector_simple import OpenSearchConnector
from ...export.bulk_output import bulk_exporter

console = Console()


@click.group()
def analyze():
    """Run security log analysis."""
    pass


@analyze.command()
@click.option('--project', '-p', type=int, required=True, help='Project ID')
@click.option('--name', '-n', help='Analysis run name')
@click.option('--file', '-f', type=click.Path(exists=True), help='Log file to analyze')
@click.option('--format', type=click.Choice(['auto', 'json', 'syslog', 'cim', 'cef']), 
              default='auto', help='Log format')
def file(project, name, file, format):
    """Analyze log file."""
    try:
        # Validate inputs
        project_id = validate_project_id(project)
        file_path = FileValidator.validate_log_file(file)
        log_format = AnalysisValidator.validate_log_format(format)
        
        if not name:
            name = f"Analysis of {file_path.name}"
        analysis_name = validate_analysis_name(name)
        
        # Verify project exists
        proj = db.get_project(project_id)
        if not proj:
            raise ValidationError(
                f"Project {project_id} not found",
                field="project",
                value=str(project_id),
                user_message=f"Project {project_id} does not exist. Use 'dexgraph project list' to see available projects."
            )
        
        # Create analysis run
        analysis_run = db.create_analysis_run(
            project_id=project_id,
            name=analysis_name,
            config_data={
                'source_type': 'file',
                'file_path': str(file_path),
                'format': log_format
            }
        )
        
        console.print(f"[green]✓[/green] Created analysis run '{analysis_run.name}' (ID: {analysis_run.id})")
        
        # Parse log file with auto-detection
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            console=console
        ) as progress:
            parse_task = progress.add_task("Parsing log file...", total=None)
            
            # Auto-detect format if needed
            if log_format == 'auto':
                parser = auto_detector.detect_format(str(file_path))
                if not parser:
                    raise ParserError(
                        f"Could not detect log format for {file_path}",
                        log_format="auto",
                        user_message=f"Unable to detect the log format for {file_path}. Try specifying the format explicitly with --format."
                    )
                console.print(f"[blue]Detected format: {parser.format_name}[/blue]")
            else:
                parser = auto_detector.get_parser_by_name(log_format)
                if not parser:
                    raise ParserError(
                        f"Parser not available for format: {log_format}",
                        log_format=log_format,
                        user_message=f"Parser for '{log_format}' format is not available."
                    )
            
            # Parse log events
            try:
                log_events = list(parser.parse_file(str(file_path)))
                progress.update(parse_task, description=f"Parsed {len(log_events)} events")
            except Exception as e:
                console.print(f"[red]Failed to parse log file: {e}[/red]")
                return
            
            if not log_events:
                console.print("[yellow]No log events found in file[/yellow]")
                return
            
            # Convert LogEvent objects to dictionaries for workflow
            event_dicts = []
            for event in log_events:
                event_dict = {
                    'timestamp': event.timestamp.isoformat() if event.timestamp else None,
                    'source': event.source,
                    'level': event.level,
                    'message': event.message,
                    'event_type': event.event_type,
                    'user': event.user,
                    'host': event.host,
                    'process': event.process,
                    'pid': event.pid,
                    'raw_data': event.raw_data or {}
                }
                event_dicts.append(event_dict)
            
            # Run threat analysis workflow
            analysis_task = progress.add_task("Running threat analysis...", total=None)
            
            try:
                # Get project configuration
                project_config = {
                    'name': proj.name,
                    'confidence_thresholds': getattr(proj, 'confidence_thresholds', {
                        'benign': 40,
                        'indeterminate': [40, 60],
                        'suspicious': [60, 80],
                        'malicious': 80
                    })
                }
                
                # Execute workflow
                result = asyncio.run(
                    threat_analysis_workflow.analyze(
                        events=event_dicts,
                        analysis_run_id=analysis_run.id,
                        project_config=project_config
                    )
                )
                
                progress.update(analysis_task, description="Analysis complete")
                
                # Display results summary
                _display_file_analysis_summary(result, len(log_events))
                
            except Exception as e:
                progress.update(analysis_task, description="Analysis failed")
                console.print(f"[red]Threat analysis failed: {e}[/red]")
                db.update_analysis_run(analysis_run.id, status='failed')
                return
        
        # Update analysis run status
        db.update_analysis_run(analysis_run.id, status='completed')
        console.print(f"[green]✓[/green] Analysis completed")
        
    except Exception as e:
        exit_code = handle_cli_error(e, console)
        raise click.Abort() from e


@analyze.command()
@click.option('--project', '-p', type=int, required=True, help='Project ID')
@click.option('--name', '-n', help='Analysis run name')
def splunk(project, name):
    """Analyze logs from Splunk."""
    if not name:
        name = "Splunk Analysis"
    
    try:
        # Verify project exists
        proj = db.get_project(project)
        if not proj:
            console.print(f"[red]Project {project} not found[/red]")
            return
        
        # Create analysis run
        analysis_run = db.create_analysis_run(
            project_id=project,
            name=name,
            config_data={
                'source_type': 'splunk',
                'platform': 'splunk'
            }
        )
        
        console.print(f"[green]✓[/green] Created analysis run '{analysis_run.name}' (ID: {analysis_run.id})")
        
        # Connect to Splunk and analyze
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            console=console
        ) as progress:
            connect_task = progress.add_task("Connecting to Splunk...", total=None)
            
            try:
                connector = SplunkConnector()
                asyncio.run(connector.connect())
                progress.update(connect_task, description="Connected to Splunk")
                
                # Test search capabilities
                test_task = progress.add_task("Testing search capabilities...", total=None)
                capabilities = asyncio.run(connector.get_search_capabilities())
                
                if not capabilities.get('search_available', False):
                    console.print("[red]Splunk search not available[/red]")
                    db.update_analysis_run(analysis_run.id, status='failed')
                    return
                
                progress.update(test_task, description="Search capabilities verified")
                
                # Get sample events for analysis
                sample_task = progress.add_task("Retrieving sample events...", total=None)
                
                # Simple query to get recent events across all indexes
                search_query = 'search earliest=-1h | head 100'
                
                # Execute search using executor to handle sync SDK
                loop = asyncio.get_event_loop()
                job = loop.run_until_complete(loop.run_in_executor(
                    None, lambda: connector.service.jobs.oneshot(search_query)
                ))
                
                # Process results
                events = []
                from splunklib import results
                for result in results.ResultsReader(job):
                    event_dict = dict(result)
                    if event_dict and '_raw' in event_dict:
                        events.append({
                            'timestamp': event_dict.get('_time', ''),
                            'raw': event_dict.get('_raw', ''),
                            'index': event_dict.get('index', ''),
                            'sourcetype': event_dict.get('sourcetype', ''),
                            'host': event_dict.get('host', ''),
                            **{k: v for k, v in event_dict.items() if not k.startswith('_')}
                        })
                
                progress.update(sample_task, description=f"Retrieved {len(events)} events")
                
                if not events:
                    console.print("[yellow]No events found in Splunk[/yellow]")
                    db.update_analysis_run(analysis_run.id, status='completed')
                    return
                
                # Run threat analysis
                analysis_task = progress.add_task("Running threat analysis...", total=None)
                
                project_config = {
                    'name': proj.name,
                    'confidence_thresholds': getattr(proj, 'confidence_thresholds', {
                        'benign': 40,
                        'indeterminate': [40, 60], 
                        'suspicious': [60, 80],
                        'malicious': 80
                    })
                }
                
                result = asyncio.run(
                    threat_analysis_workflow.analyze(
                        events=events,
                        analysis_run_id=analysis_run.id,
                        project_config=project_config
                    )
                )
                
                progress.update(analysis_task, description="Analysis complete")
                
                # Display results
                _display_platform_analysis_summary(result, len(events), 'Splunk')
                
                # Close connection
                connector.close()
                
            except Exception as e:
                console.print(f"[red]Splunk analysis failed: {e}[/red]")
                db.update_analysis_run(analysis_run.id, status='failed')
                return
        
        # Update analysis run status
        db.update_analysis_run(analysis_run.id, status='completed')
        console.print(f"[green]✓[/green] Splunk analysis completed")
        
    except Exception as e:
        console.print(f"[red]Splunk analysis failed: {e}[/red]")


@analyze.command()
@click.option('--project', '-p', type=int, required=True, help='Project ID')
@click.option('--name', '-n', help='Analysis run name')
def opensearch(project, name):
    """Analyze logs from OpenSearch."""
    if not name:
        name = "OpenSearch Analysis"
    
    try:
        # Verify project exists
        proj = db.get_project(project)
        if not proj:
            console.print(f"[red]Project {project} not found[/red]")
            return
        
        # Create analysis run
        analysis_run = db.create_analysis_run(
            project_id=project,
            name=name,
            config_data={
                'source_type': 'opensearch',
                'platform': 'opensearch'
            }
        )
        
        console.print(f"[green]✓[/green] Created analysis run '{analysis_run.name}' (ID: {analysis_run.id})")
        
        # Connect to OpenSearch and analyze
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            console=console
        ) as progress:
            connect_task = progress.add_task("Connecting to OpenSearch...", total=None)
            
            try:
                connector = OpenSearchConnector()
                connector.connect()
                progress.update(connect_task, description="Connected to OpenSearch")
                
                # Test search capabilities
                test_task = progress.add_task("Testing search capabilities...", total=None)
                capabilities = connector.get_search_capabilities()
                
                if not capabilities.get('search_available', False):
                    console.print("[red]OpenSearch search not available[/red]")
                    db.update_analysis_run(analysis_run.id, status='failed')
                    return
                
                progress.update(test_task, description="Search capabilities verified")
                
                # Get available indices
                indices_task = progress.add_task("Discovering indices...", total=None)
                indices = connector._discover_indices(max_indices=5)  # Limit for quick analysis
                
                if not indices:
                    console.print("[yellow]No accessible indices found in OpenSearch[/yellow]")
                    db.update_analysis_run(analysis_run.id, status='completed')
                    return
                
                progress.update(indices_task, description=f"Found {len(indices)} indices")
                
                # Get sample documents from indices
                sample_task = progress.add_task("Retrieving sample documents...", total=None)
                
                events = []
                for index in indices[:3]:  # Analyze top 3 indices
                    try:
                        # Search for recent documents
                        docs = connector.search_index(
                            index_name=index.name,
                            query={'match_all': {}},
                            size=30
                        )
                        
                        for doc in docs:
                            # Convert OpenSearch doc to event format
                            event = {
                                'timestamp': doc.get('@timestamp', doc.get('timestamp', '')),
                                'raw': str(doc),  # Use full document as raw
                                'index': index.name,
                                'source_type': doc.get('event', {}).get('type', 'opensearch'),
                                'host': doc.get('host', {}).get('name', doc.get('host', '')),
                                'message': doc.get('message', ''),
                                **doc  # Include all fields
                            }
                            events.append(event)
                        
                    except Exception as e:
                        logger.warning(f"Failed to search index {index.name}: {e}")
                        continue
                
                progress.update(sample_task, description=f"Retrieved {len(events)} documents")
                
                if not events:
                    console.print("[yellow]No documents found in OpenSearch indices[/yellow]")
                    db.update_analysis_run(analysis_run.id, status='completed')
                    return
                
                # Run threat analysis
                analysis_task = progress.add_task("Running threat analysis...", total=None)
                
                project_config = {
                    'name': proj.name,
                    'confidence_thresholds': getattr(proj, 'confidence_thresholds', {
                        'benign': 40,
                        'indeterminate': [40, 60],
                        'suspicious': [60, 80],
                        'malicious': 80
                    })
                }
                
                result = asyncio.run(
                    threat_analysis_workflow.analyze(
                        events=events,
                        analysis_run_id=analysis_run.id,
                        project_config=project_config
                    )
                )
                
                progress.update(analysis_task, description="Analysis complete")
                
                # Display results
                _display_platform_analysis_summary(result, len(events), 'OpenSearch')
                
                # Close connection
                connector.close()
                
            except Exception as e:
                console.print(f"[red]OpenSearch analysis failed: {e}[/red]")
                db.update_analysis_run(analysis_run.id, status='failed')
                return
        
        # Update analysis run status
        db.update_analysis_run(analysis_run.id, status='completed')
        console.print(f"[green]✓[/green] OpenSearch analysis completed")
        
    except Exception as e:
        console.print(f"[red]OpenSearch analysis failed: {e}[/red]")


@analyze.command()
@click.option('--project', '-p', type=int, required=True, help='Project ID')
@click.option('--modules', default='detection,traffic,anomaly,gap', help='Analysis modules to run (comma-separated)')
@click.option('--confidence-threshold', type=float, default=0.5, help='Minimum confidence threshold')
@click.option('--output', type=click.Path(), help='Output file path')
@click.option('--format', 'output_format', type=click.Choice(['json', 'csv', 'html']), default='json', help='Output format')
@click.option('--file', '-f', type=click.Path(exists=True), help='Log file to analyze (for file-based bulk analysis)')
@click.option('--log-format', type=click.Choice(['auto', 'json', 'syslog']), default='auto', help='Log file format')
def bulk(project, modules, confidence_threshold, output, output_format, file, log_format):
    """Analyze bulk log entries with comprehensive analysis."""
    try:
        # Verify project exists
        proj = db.get_project(project)
        if not proj:
            console.print(f"[red]Project {project} not found[/red]")
            return
        
        # Parse modules list
        module_list = [m.strip() for m in modules.split(',')]
        valid_modules = ['detection', 'traffic', 'anomaly', 'gap', 'mitre']
        invalid_modules = [m for m in module_list if m not in valid_modules]
        
        if invalid_modules:
            console.print(f"[red]Invalid modules: {', '.join(invalid_modules)}[/red]")
            console.print(f"Valid modules: {', '.join(valid_modules)}")
            return
        
        # Create analysis run
        analysis_run = db.create_analysis_run(
            project_id=project,
            name=f"Bulk Analysis - {', '.join(module_list)}",
            config_data={
                'analysis_type': 'bulk',
                'modules': module_list,
                'confidence_threshold': confidence_threshold,
                'log_format': log_format
            }
        )
        
        console.print(f"[green]✓[/green] Created bulk analysis run '{analysis_run.name}' (ID: {analysis_run.id})")
        
        # Load log events
        log_events = []
        
        if file:
            # File-based analysis
            console.print(f"[blue]Loading log events from {file}...[/blue]")
            
            # Auto-detect format if needed
            if log_format == 'auto':
                parser = auto_detector.detect_format(str(file))
                if not parser:
                    console.print(f"[red]Could not detect log format for {file}[/red]")
                    return
                console.print(f"[blue]Detected format: {parser.format_name}[/blue]")
            else:
                parser = auto_detector.get_parser_by_name(log_format)
                if not parser:
                    console.print(f"[red]Invalid log format: {log_format}[/red]")
                    return
            
            # Parse log file
            try:
                log_events = list(parser.parse_file(str(file)))
                console.print(f"[green]✓[/green] Loaded {len(log_events)} log events")
            except Exception as e:
                console.print(f"[red]Failed to parse log file: {e}[/red]")
                return
        else:
            # TODO: Implement database-based log loading
            console.print("[red]Database-based log loading not yet implemented[/red]")
            console.print("[yellow]Please specify a log file with --file option[/yellow]")
            return
        
        if not log_events:
            console.print("[yellow]No log events to analyze[/yellow]")
            return
        
        if len(log_events) < 5:
            console.print(f"[yellow]Warning: Only {len(log_events)} events found. Bulk analysis works best with 100+ events[/yellow]")
        
        # Get project configuration with defaults
        confidence_thresholds = getattr(proj, 'confidence_thresholds', None)
        if confidence_thresholds is None:
            confidence_thresholds = {
                'benign': 40,
                'indeterminate': [40, 60],
                'suspicious': [60, 80],
                'malicious': 80
            }
        
        mitre_environment = getattr(proj, 'mitre_environment', None)
        if mitre_environment is None:
            mitre_environment = {
                'type': 'windows_enterprise',
                'additional_techniques': [],
                'excluded_techniques': []
            }
        
        project_config = {
            'confidence_thresholds': confidence_thresholds,
            'mitre_environment': mitre_environment
        }
        
        # Run bulk analysis
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            console=console
        ) as progress:
            task = progress.add_task("Running bulk analysis...", total=None)
            
            try:
                # Run async analysis
                result = asyncio.run(
                    bulk_analyzer.analyze_bulk(
                        log_events=log_events,
                        analysis_run_id=analysis_run.id,
                        modules=module_list,
                        project_config=project_config
                    )
                )
                
                progress.update(task, description="Analysis complete")
                
            except Exception as e:
                progress.update(task, description="Analysis failed")
                console.print(f"[red]Bulk analysis failed: {e}[/red]")
                return
        
        # Display results summary
        _display_analysis_summary(result)
        
        # Export results if requested
        if output:
            _export_results(result, output, output_format)
        
        console.print(f"[green]✓[/green] Bulk analysis completed successfully")
        
    except Exception as e:
        console.print(f"[red]Bulk analysis failed: {e}[/red]")
        raise click.Abort()


def _display_analysis_summary(result):
    """Display analysis results summary."""
    from rich.table import Table
    
    # Summary table
    summary_table = Table(title="Analysis Summary")
    summary_table.add_column("Metric", style="cyan")
    summary_table.add_column("Value", style="magenta")
    
    summary_table.add_row("Log Entries Analyzed", str(result.metadata.get("log_entry_count", 0)))
    summary_table.add_row("Processing Time", f"{result.metadata.get('processing_time_seconds', 0):.2f}s")
    summary_table.add_row("Modules Executed", ", ".join(result.metadata.get("modules_executed", [])))
    summary_table.add_row("Total Detections", str(result.summary.get("total_detections", 0)))
    summary_table.add_row("High Confidence", str(result.summary.get("high_confidence_count", 0)))
    summary_table.add_row("Anomalies Found", str(result.summary.get("anomalies_found", 0)))
    summary_table.add_row("Coverage Gaps", str(result.summary.get("coverage_gaps", 0)))
    summary_table.add_row("MITRE Gaps", str(result.summary.get("mitre_techniques_missing", 0)))
    
    console.print(summary_table)
    
    # Top detections
    if result.detections:
        detection_table = Table(title="Top Detections")
        detection_table.add_column("Type", style="cyan")
        detection_table.add_column("Confidence", style="green")
        detection_table.add_column("Severity", style="red")
        detection_table.add_column("Description", style="white")
        
        # Sort by confidence and show top 5
        top_detections = sorted(
            result.detections, 
            key=lambda x: x.get('confidence', 0), 
            reverse=True
        )[:5]
        
        for detection in top_detections:
            detection_table.add_row(
                detection.get('type', 'Unknown'),
                f"{detection.get('confidence', 0):.2f}",
                detection.get('severity', 'unknown'),
                detection.get('description', '')[:50] + "..."
            )
        
        console.print(detection_table)


def _export_results(result, output_path, output_format):
    """Export analysis results to specified format."""
    try:
        if output_format == 'json':
            bulk_exporter.export_json(result, output_path)
            console.print(f"[green]✓[/green] Results exported to {output_path}")
        
        elif output_format == 'csv':
            # Export multiple CSV files
            base_path = Path(output_path)
            base_name = base_path.stem
            
            summary_path = base_path.parent / f"{base_name}_summary.csv"
            detections_path = base_path.parent / f"{base_name}_detections.csv"
            gaps_path = base_path.parent / f"{base_name}_gaps.csv"
            
            bulk_exporter.export_csv_summary(result, str(summary_path))
            bulk_exporter.export_detections_csv(result, str(detections_path))
            bulk_exporter.export_gaps_csv(result, str(gaps_path))
            
            console.print(f"[green]✓[/green] CSV files exported:")
            console.print(f"  Summary: {summary_path}")
            console.print(f"  Detections: {detections_path}")
            console.print(f"  Gaps: {gaps_path}")
        
        elif output_format == 'html':
            bulk_exporter.generate_report_html(result, output_path)
            console.print(f"[green]✓[/green] HTML report exported to {output_path}")
        
    except Exception as e:
        console.print(f"[red]Export failed: {e}[/red]")


def _display_file_analysis_summary(result, event_count):
    """Display analysis results summary for file analysis."""
    from rich.table import Table
    
    # Summary table
    summary_table = Table(title="File Analysis Summary")
    summary_table.add_column("Metric", style="cyan")
    summary_table.add_column("Value", style="magenta")
    
    summary_table.add_row("Log Events Processed", str(event_count))
    summary_table.add_row("Processing Time", f"{result.get('processing_time', 0):.2f}s")
    summary_table.add_row("Confidence Score", f"{result.get('confidence_score', 0):.2f}")
    summary_table.add_row("Detections Found", str(len(result.get('detections', []))))
    summary_table.add_row("SIGMA Rules Created", str(len(result.get('sigma_rules', []))))
    summary_table.add_row("MITRE Techniques", str(len(result.get('mitre_techniques', []))))
    summary_table.add_row("Recommendations", str(len(result.get('recommendations', []))))
    
    console.print(summary_table)
    
    # Detections table
    detections = result.get('detections', [])
    if detections:
        detection_table = Table(title="Threat Detections")
        detection_table.add_column("Title", style="cyan")
        detection_table.add_column("Severity", style="red")
        detection_table.add_column("Confidence", style="green")
        detection_table.add_column("Description", style="white")
        
        for detection in detections[:5]:  # Show top 5
            detection_table.add_row(
                detection.get('title', 'Unknown'),
                detection.get('severity', 'unknown'),
                f"{detection.get('confidence', 0):.2f}",
                detection.get('description', '')[:50] + "..." if len(detection.get('description', '')) > 50 else detection.get('description', '')
            )
        
        console.print(detection_table)
    
    # MITRE techniques
    techniques = result.get('mitre_techniques', [])
    if techniques:
        mitre_table = Table(title="MITRE ATT&CK Techniques")
        mitre_table.add_column("Technique ID", style="cyan")
        
        for technique in techniques[:10]:  # Show top 10
            mitre_table.add_row(technique)
        
        console.print(mitre_table)
    
    # Show analysis excerpts
    if result.get('initial_analysis'):
        console.print(f"\n[bold]Initial Analysis:[/bold]")
        console.print(result['initial_analysis'][:300] + "..." if len(result['initial_analysis']) > 300 else result['initial_analysis'])
    
    if result.get('recommendations'):
        console.print(f"\n[bold]Key Recommendations:[/bold]")
        for i, rec in enumerate(result['recommendations'][:3], 1):
            console.print(f"{i}. {rec}")
    
    console.print(f"\n[blue]Analysis ID:[/blue] {result.get('analysis_id', 'N/A')}")


def _display_platform_analysis_summary(result, event_count, platform_name):
    """Display analysis results summary for platform analysis."""
    from rich.table import Table
    
    # Summary table
    summary_table = Table(title=f"{platform_name} Analysis Summary")
    summary_table.add_column("Metric", style="cyan")
    summary_table.add_column("Value", style="magenta")
    
    summary_table.add_row("Platform", platform_name)
    summary_table.add_row("Events Analyzed", str(event_count))
    summary_table.add_row("Processing Time", f"{result.get('processing_time', 0):.2f}s")
    summary_table.add_row("Confidence Score", f"{result.get('confidence_score', 0):.2f}")
    summary_table.add_row("Detections Found", str(len(result.get('detections', []))))
    summary_table.add_row("SIGMA Rules Created", str(len(result.get('sigma_rules', []))))
    summary_table.add_row("MITRE Techniques", str(len(result.get('mitre_techniques', []))))
    summary_table.add_row("Recommendations", str(len(result.get('recommendations', []))))
    
    console.print(summary_table)
    
    # Detections table
    detections = result.get('detections', [])
    if detections:
        detection_table = Table(title="Threat Detections")
        detection_table.add_column("Title", style="cyan")
        detection_table.add_column("Severity", style="red")
        detection_table.add_column("Confidence", style="green")
        detection_table.add_column("Description", style="white")
        
        for detection in detections[:5]:  # Show top 5
            detection_table.add_row(
                detection.get('title', 'Unknown'),
                detection.get('severity', 'unknown'),
                f"{detection.get('confidence', 0):.2f}",
                detection.get('description', '')[:50] + "..." if len(detection.get('description', '')) > 50 else detection.get('description', '')
            )
        
        console.print(detection_table)
    
    # MITRE techniques
    techniques = result.get('mitre_techniques', [])
    if techniques:
        mitre_table = Table(title="MITRE ATT&CK Techniques")
        mitre_table.add_column("Technique ID", style="cyan")
        
        for technique in techniques[:10]:  # Show top 10
            mitre_table.add_row(technique)
        
        console.print(mitre_table)
    
    # Show key insights
    if result.get('initial_analysis'):
        console.print(f"\n[bold]Analysis Insights:[/bold]")
        console.print(result['initial_analysis'][:300] + "..." if len(result['initial_analysis']) > 300 else result['initial_analysis'])
    
    if result.get('recommendations'):
        console.print(f"\n[bold]Key Recommendations:[/bold]")
        for i, rec in enumerate(result['recommendations'][:3], 1):
            console.print(f"{i}. {rec}")
    
    console.print(f"\n[blue]Analysis ID:[/blue] {result.get('analysis_id', 'N/A')}")
    console.print(f"[blue]Platform:[/blue] {platform_name}")
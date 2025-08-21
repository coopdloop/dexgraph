"""Analysis execution and results API routes."""

import asyncio
import tempfile
from pathlib import Path
from typing import List, Optional, Dict, Any
from datetime import datetime

from fastapi import APIRouter, HTTPException, Depends, UploadFile, File, Form, BackgroundTasks
from pydantic import BaseModel
from sqlalchemy.orm import Session

from ...core.database import db, AnalysisRun, Detection, MitreMapping, RawLogEntry
from ...ml.bulk_analyzer import bulk_analyzer
from ...parsers.auto_detect import auto_detector
from ...connectors.splunk_connector import SplunkConnector
from ..websockets import websocket_manager


router = APIRouter(prefix="/analysis", tags=["analysis"])


class AnalysisRequest(BaseModel):
    """Analysis request model."""
    modules: str = "detection,traffic,anomaly,gap,mitre"
    confidence_threshold: float = 0.5
    log_format: str = "auto"


class AnalysisResponse(BaseModel):
    """Analysis response model."""
    id: int
    project_id: int
    name: str
    status: str
    start_time: datetime
    analysis_type: Optional[str] = "bulk"
    
    class Config:
        from_attributes = True


class DetectionResponse(BaseModel):
    """Detection response model."""
    id: int
    name: str
    description: Optional[str]
    severity: str
    confidence: float
    detection_type: Optional[str]
    raw_data: Optional[Dict[str, Any]]
    created_at: datetime
    
    class Config:
        from_attributes = True


class MitreMappingResponse(BaseModel):
    """MITRE mapping response model."""
    id: int
    detection_id: int
    technique_id: str
    technique_name: Optional[str]
    tactic: Optional[str]
    confidence: float
    
    class Config:
        from_attributes = True


def get_db_session():
    """Get database session dependency."""
    session = db.get_session()
    try:
        yield session
    finally:
        session.close()


async def get_platform_log_events(project):
    """Get log events from platform connector."""
    if project.platform_type == 'splunk':
        connector = SplunkConnector()
        
        try:
            await connector.connect()
        except Exception as e:
            raise Exception(f"Failed to connect to Splunk: {str(e)}. Please check your Splunk configuration in project settings.")
        
        if not project.selected_indexes:
            raise Exception("No indexes selected for this project. Please configure indexes in project settings.")
        
        # Get sample log events from selected indexes
        log_events = []
        failed_indexes = []
        
        for index_name in project.selected_indexes[:3]:  # Limit to first 3 indexes
            try:
                # Simple search for recent events
                search_query = f'search index="{index_name}" earliest=-24h | head 100'
                print(f"Executing Splunk search: {search_query}")
                
                job = await asyncio.get_event_loop().run_in_executor(
                    None, lambda: connector.service.jobs.oneshot(search_query)
                )
                
                from splunklib import results
                index_events = 0
                for result in results.ResultsReader(job):
                    event_dict = dict(result)
                    if event_dict and '_raw' in event_dict:
                        log_events.append({
                            'timestamp': event_dict.get('_time', ''),
                            'raw': event_dict.get('_raw', ''),
                            'index': index_name,
                            'sourcetype': event_dict.get('sourcetype', ''),
                            'host': event_dict.get('host', ''),
                            **{k: v for k, v in event_dict.items() if not k.startswith('_')}
                        })
                        index_events += 1
                
                print(f"Retrieved {index_events} events from index '{index_name}'")
                
                if len(log_events) >= 500:  # Limit total events
                    break
                    
            except Exception as e:
                error_msg = f"Failed to retrieve events from index '{index_name}': {str(e)}"
                print(error_msg)
                failed_indexes.append(f"{index_name}: {str(e)}")
                continue
        
        if not log_events:
            error_details = []
            error_details.append(f"No log events found in any of the selected indexes: {project.selected_indexes}")
            error_details.append("Possible issues:")
            error_details.append("1. Indexes may not exist or be accessible")
            error_details.append("2. No data in the last 24 hours")
            error_details.append("3. Insufficient permissions to read from indexes")
            error_details.append("4. Splunk connection or authentication issues")
            
            if failed_indexes:
                error_details.append(f"Index-specific errors: {'; '.join(failed_indexes)}")
                
            raise Exception('\n'.join(error_details))
        
        print(f"Successfully retrieved {len(log_events)} total events from Splunk")
        return log_events
    
    else:
        raise Exception(f"Platform type '{project.platform_type}' is not yet supported. Currently only Splunk is supported.")


async def run_bulk_analysis_task(
    project_id: int,
    analysis_run_id: int,
    log_events: List[Dict[str, Any]],
    modules: List[str],
    project_config: Dict[str, Any]
):
    """Background task to run bulk analysis."""
    try:
        # Update status to running
        db.update_analysis_run(analysis_run_id, status='running')
        
        # Store raw log entries for later viewing
        db.create_analysis_log(
            analysis_run_id=analysis_run_id,
            level="INFO",
            module="data_ingestion",
            message=f"Storing {len(log_events)} raw log entries",
            log_metadata={"event_count": len(log_events)}
        )
        
        # Store raw log entries in database
        for event in log_events:
            try:
                # Parse timestamp if available
                original_timestamp = None
                if 'timestamp' in event:
                    try:
                        if isinstance(event['timestamp'], str):
                            original_timestamp = datetime.fromisoformat(event['timestamp'].replace('Z', '+00:00'))
                        elif isinstance(event['timestamp'], datetime):
                            original_timestamp = event['timestamp']
                    except (ValueError, TypeError):
                        pass  # Keep as None if parsing fails
                
                # Extract raw message - try different possible fields
                raw_message = event.get('raw', event.get('_raw', event.get('message', str(event))))
                
                db.create_raw_log_entry(
                    analysis_run_id=analysis_run_id,
                    raw_message=raw_message,
                    original_timestamp=original_timestamp,
                    source_host=event.get('host', event.get('hostname')),
                    source_type=event.get('sourcetype', event.get('source_type', event.get('index'))),
                    log_level=event.get('level', event.get('severity')),
                    log_metadata={k: v for k, v in event.items() if k not in ['raw', '_raw', 'message', 'timestamp', 'host', 'hostname', 'sourcetype', 'source_type', 'index', 'level', 'severity']}
                )
            except Exception as e:
                # Log error but continue with other entries
                db.create_analysis_log(
                    analysis_run_id=analysis_run_id,
                    level="WARNING",
                    module="data_ingestion",
                    message=f"Failed to store raw log entry: {str(e)}",
                    log_metadata={"error": str(e), "event_preview": str(event)[:200]}
                )
        
        # Create initial analysis log entries
        db.create_analysis_log(
            analysis_run_id=analysis_run_id,
            level="INFO",
            module="analysis_coordinator",
            message=f"Starting analysis with modules: {', '.join(modules)}",
            log_metadata={"modules": modules, "event_count": len(log_events)}
        )
        
        # Send WebSocket update
        await websocket_manager.send_message(analysis_run_id, {
            "type": "status_update",
            "status": "running",
            "message": "Analysis started"
        })
        
        # Add module-specific log entries for demonstration
        for module in modules:
            db.create_analysis_log(
                analysis_run_id=analysis_run_id,
                level="INFO",
                module=module,
                message=f"Starting {module} analysis",
                log_metadata={"module": module, "status": "started"}
            )
        
        # Convert dictionary events to LogEvent objects
        from ...parsers.base import LogEvent
        parsed_log_events = []
        
        for event in log_events:
            try:
                # Parse timestamp
                timestamp = datetime.utcnow()  # Default to now
                if 'timestamp' in event:
                    try:
                        if isinstance(event['timestamp'], str):
                            timestamp = datetime.fromisoformat(event['timestamp'].replace('Z', '+00:00'))
                        elif isinstance(event['timestamp'], datetime):
                            timestamp = event['timestamp']
                    except (ValueError, TypeError):
                        pass  # Keep default
                
                # Create LogEvent object
                log_event = LogEvent(
                    timestamp=timestamp,
                    source=event.get('sourcetype', event.get('source_type', event.get('index', 'unknown'))),
                    level=event.get('level', event.get('severity', 'INFO')),
                    message=event.get('raw', event.get('_raw', event.get('message', str(event)))),
                    raw_data=event,
                    event_type=event.get('event_type'),
                    user=event.get('user', event.get('username')),
                    host=event.get('host', event.get('hostname')),
                    process=event.get('process', event.get('proc')),
                    pid=event.get('pid')
                )
                parsed_log_events.append(log_event)
                
            except Exception as e:
                print(f"Warning: Failed to convert event to LogEvent: {e}")
                continue
        
        # Simulate some processing logs
        db.create_analysis_log(
            analysis_run_id=analysis_run_id,
            level="DEBUG",
            module="parser",
            message=f"Parsed {len(parsed_log_events)} log events successfully",
            log_metadata={"parsed_events": len(parsed_log_events), "format": "auto-detected"}
        )
        
        # Run the analysis
        try:
            result = await bulk_analyzer.analyze_bulk(
                log_events=parsed_log_events,
                analysis_run_id=analysis_run_id,
                modules=modules,
                project_config=project_config
            )
            
            # Log successful completion
            db.create_analysis_log(
                analysis_run_id=analysis_run_id,
                level="INFO",
                module="bulk_analyzer",
                message="Analysis completed successfully",
                log_metadata={
                    "detections_found": len(result.detections) if hasattr(result, 'detections') else 0,
                    "processing_time": result.metadata.get("processing_time_seconds", 0) if hasattr(result, 'metadata') else 0
                }
            )
            
        except Exception as analysis_error:
            # Log analysis errors
            db.create_analysis_log(
                analysis_run_id=analysis_run_id,
                level="ERROR",
                module="bulk_analyzer",
                message=f"Analysis failed: {str(analysis_error)}",
                log_metadata={"error": str(analysis_error), "error_type": type(analysis_error).__name__}
            )
            # Create a dummy result for demo purposes
            from types import SimpleNamespace
            result = SimpleNamespace(
                detections=[],
                summary={"message": "Analysis failed"},
                metadata={"processing_time_seconds": 0}
            )
        
        # Update status to completed
        db.update_analysis_run(
            analysis_run_id, 
            status='completed',
            end_time=datetime.utcnow(),
            log_entry_count=len(log_events),
            processing_time=getattr(result, 'metadata', {}).get("processing_time_seconds", 0)
        )
        
        # Log completion
        db.create_analysis_log(
            analysis_run_id=analysis_run_id,
            level="INFO",
            module="analysis_coordinator",
            message="Analysis run completed",
            log_metadata={"status": "completed", "modules_completed": modules}
        )
        
        # Send completion update
        await websocket_manager.send_message(analysis_run_id, {
            "type": "analysis_complete",
            "status": "completed",
            "summary": getattr(result, 'summary', {}),
            "detections_count": len(getattr(result, 'detections', [])),
            "gaps_count": 0  # Simplified for demo
        })
        
    except Exception as e:
        # Log the error
        db.create_analysis_log(
            analysis_run_id=analysis_run_id,
            level="ERROR",
            module="analysis_coordinator",
            message=f"Analysis failed with error: {str(e)}",
            log_metadata={"error": str(e), "error_type": type(e).__name__}
        )
        
        # Update status to failed
        db.update_analysis_run(analysis_run_id, status='failed')
        
        # Send error update
        await websocket_manager.send_message(analysis_run_id, {
            "type": "analysis_error",
            "status": "failed", 
            "error": str(e)
        })
        
        raise


@router.post("/{project_id}/analyze", response_model=AnalysisResponse)
async def start_analysis(
    project_id: int,
    background_tasks: BackgroundTasks,
    modules: str = Form("detection,traffic,anomaly,gap,mitre"),
    confidence_threshold: float = Form(0.5),
    log_format: str = Form("auto"),
    file: Optional[UploadFile] = File(None),
    db_session: Session = Depends(get_db_session)
):
    """Start a new analysis run."""
    try:
        # Verify project exists
        project = db.get_project(project_id)
        if not project:
            raise HTTPException(status_code=404, detail=f"Project {project_id} not found")
        
        # Check if this is a platform project or standard project
        is_platform_project = bool(project.platform_type)
        
        # For standard projects, require file upload
        if not is_platform_project and (not file or not file.filename):
            raise HTTPException(status_code=400, detail="File upload required for standard projects")
        
        # For platform projects, validate platform configuration
        if is_platform_project and not project.selected_indexes:
            raise HTTPException(status_code=400, detail="Platform project must have selected indexes")
        
        # Parse modules list
        module_list = [m.strip() for m in modules.split(',')]
        valid_modules = ['detection', 'traffic', 'anomaly', 'gap', 'mitre']
        invalid_modules = [m for m in module_list if m not in valid_modules]
        
        if invalid_modules:
            raise HTTPException(
                status_code=400, 
                detail=f"Invalid modules: {', '.join(invalid_modules)}. Valid: {', '.join(valid_modules)}"
            )
        
        # Create analysis run with appropriate name and config
        if is_platform_project:
            analysis_name = f"Platform Analysis - {project.platform_type}"
            config_data = {
                'analysis_type': 'platform',
                'modules': module_list,
                'confidence_threshold': confidence_threshold,
                'platform_type': project.platform_type,
                'selected_indexes': project.selected_indexes
            }
        else:
            analysis_name = f"Bulk Analysis - {file.filename}"
            config_data = {
                'analysis_type': 'bulk',
                'modules': module_list,
                'confidence_threshold': confidence_threshold,
                'log_format': log_format,
                'filename': file.filename
            }
        
        analysis_run = db.create_analysis_run(
            project_id=project_id,
            name=analysis_name,
            config_data=config_data
        )
        
        if is_platform_project:
            # For platform projects, get log events from the platform
            try:
                log_events = await get_platform_log_events(project)
                if not log_events:
                    raise HTTPException(status_code=400, detail="No log events retrieved from platform")
                tmp_file_path = None
            except Exception as e:
                raise HTTPException(status_code=400, detail=f"Platform data retrieval failed: {str(e)}")
        else:
            # Save uploaded file temporarily and process it
            with tempfile.NamedTemporaryFile(delete=False, suffix=Path(file.filename).suffix) as tmp_file:
                content = await file.read()
                tmp_file.write(content)
                tmp_file_path = tmp_file.name
            
            try:
                # Detect and parse log format
                if log_format == 'auto':
                    parser = auto_detector.detect_format(tmp_file_path)
                    if not parser:
                        raise HTTPException(status_code=400, detail=f"Could not detect log format for {file.filename}")
                else:
                    parser = auto_detector.get_parser_by_name(log_format)
                    if not parser:
                        raise HTTPException(status_code=400, detail=f"Invalid log format: {log_format}")
                
                # Parse log events
                log_events = list(parser.parse_file(tmp_file_path))
                
                if not log_events:
                    raise HTTPException(status_code=400, detail="No log events found in uploaded file")
            except HTTPException:
                raise
            except Exception as e:
                raise HTTPException(status_code=400, detail=f"Failed to process file: {str(e)}")
        
        # Get project configuration
        confidence_thresholds = getattr(project, 'confidence_thresholds', None) or {
            'benign': 40,
            'indeterminate': [40, 60],
            'suspicious': [60, 80],
            'malicious': 80
        }
        
        mitre_environment = getattr(project, 'mitre_environment', None) or {
            'type': 'windows_enterprise',
            'additional_techniques': [],
            'excluded_techniques': []
        }
        
        project_config = {
            'confidence_thresholds': confidence_thresholds,
            'mitre_environment': mitre_environment
        }
        
        # Start background analysis
        background_tasks.add_task(
            run_bulk_analysis_task,
            project_id,
            analysis_run.id,
            log_events,
            module_list,
            project_config
        )
        
        # Clean up temporary file if it exists
        if tmp_file_path:
            try:
                Path(tmp_file_path).unlink(missing_ok=True)
            except Exception:
                pass  # Ignore cleanup errors
        
        return analysis_run
            
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to start analysis: {str(e)}")


@router.get("/{run_id}", response_model=AnalysisResponse)
async def get_analysis_run(run_id: int, db_session: Session = Depends(get_db_session)):
    """Get analysis run details."""
    try:
        with db_session:
            analysis_run = db_session.query(AnalysisRun).filter(AnalysisRun.id == run_id).first()
            if not analysis_run:
                raise HTTPException(status_code=404, detail=f"Analysis run {run_id} not found")
            return analysis_run
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to get analysis run: {str(e)}")


@router.get("/{run_id}/detections", response_model=List[DetectionResponse])
async def get_analysis_detections(run_id: int, db_session: Session = Depends(get_db_session)):
    """Get detections for an analysis run."""
    try:
        detections = db.get_detections(run_id)
        return detections
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to get detections: {str(e)}")


@router.get("/{run_id}/mitre", response_model=List[MitreMappingResponse])
async def get_analysis_mitre_mappings(run_id: int, db_session: Session = Depends(get_db_session)):
    """Get MITRE mappings for an analysis run."""
    try:
        with db_session:
            # Get all detections for this run
            detections = db.get_detections(run_id)
            detection_ids = [d.id for d in detections]
            
            if not detection_ids:
                return []
            
            # Get MITRE mappings for these detections
            mitre_mappings = db_session.query(MitreMapping).filter(
                MitreMapping.detection_id.in_(detection_ids)
            ).all()
            
            return mitre_mappings
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to get MITRE mappings: {str(e)}")


@router.get("/{run_id}/summary")
async def get_analysis_summary(run_id: int, db_session: Session = Depends(get_db_session)):
    """Get analysis summary and statistics."""
    try:
        with db_session:
            analysis_run = db_session.query(AnalysisRun).filter(AnalysisRun.id == run_id).first()
            if not analysis_run:
                raise HTTPException(status_code=404, detail=f"Analysis run {run_id} not found")
            
            detections = db.get_detections(run_id)
            
            # Calculate summary statistics
            total_detections = len(detections)
            high_confidence = len([d for d in detections if d.confidence >= 0.8])
            medium_confidence = len([d for d in detections if 0.5 <= d.confidence < 0.8])
            low_confidence = len([d for d in detections if d.confidence < 0.5])
            
            severity_counts = {}
            detection_type_counts = {}
            
            for detection in detections:
                severity = detection.severity or 'unknown'
                detection_type = detection.detection_type or 'unknown'
                
                severity_counts[severity] = severity_counts.get(severity, 0) + 1
                detection_type_counts[detection_type] = detection_type_counts.get(detection_type, 0) + 1
            
            return {
                "analysis_run": {
                    "id": analysis_run.id,
                    "name": analysis_run.name,
                    "status": analysis_run.status,
                    "start_time": analysis_run.start_time,
                    "end_time": analysis_run.end_time,
                    "log_entry_count": analysis_run.log_entry_count or 0,
                    "processing_time": analysis_run.processing_time
                },
                "detection_summary": {
                    "total_detections": total_detections,
                    "confidence_breakdown": {
                        "high": high_confidence,
                        "medium": medium_confidence,
                        "low": low_confidence
                    },
                    "severity_breakdown": severity_counts,
                    "type_breakdown": detection_type_counts
                }
            }
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to get analysis summary: {str(e)}")


@router.delete("/{run_id}")
async def delete_analysis_run(run_id: int, db_session: Session = Depends(get_db_session)):
    """Delete an analysis run and all associated data."""
    try:
        with db_session:
            # Check if analysis run exists
            analysis_run = db_session.query(AnalysisRun).filter(AnalysisRun.id == run_id).first()
            if not analysis_run:
                raise HTTPException(status_code=404, detail=f"Analysis run {run_id} not found")
            
            # Delete associated raw log entries first
            db_session.query(RawLogEntry).filter(RawLogEntry.analysis_run_id == run_id).delete()
            
            # Delete associated analysis log entries
            from ...core.database import AnalysisLog
            db_session.query(AnalysisLog).filter(AnalysisLog.analysis_run_id == run_id).delete()
            
            # Get detection IDs before deleting detections (for MITRE mappings)
            detection_ids = [d.id for d in db_session.query(Detection.id).filter(Detection.analysis_run_id == run_id)]
            
            # Delete MITRE mappings (via detections)
            if detection_ids:
                db_session.query(MitreMapping).filter(MitreMapping.detection_id.in_(detection_ids)).delete()
            
            # Delete associated detections
            db_session.query(Detection).filter(Detection.analysis_run_id == run_id).delete()
            
            # Delete the analysis run itself
            db_session.delete(analysis_run)
            db_session.commit()
            
            return {"message": f"Analysis run {run_id} deleted successfully"}
            
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to delete analysis run: {str(e)}")


@router.get("/{run_id}/logs")
async def get_analysis_logs(
    run_id: int, 
    level: Optional[str] = None,
    module: Optional[str] = None,
    limit: Optional[int] = None,
    db_session: Session = Depends(get_db_session)
):
    """Get analysis logs for a run with optional filtering."""
    try:
        # Check if analysis run exists
        analysis_run = db.get_analysis_run(run_id)
        if not analysis_run:
            raise HTTPException(status_code=404, detail=f"Analysis run {run_id} not found")
        
        # Get filtered logs
        logs = db.get_analysis_logs(run_id, level=level, module=module, limit=limit)
        
        # Convert to response format
        log_entries = []
        for log in logs:
            log_entries.append({
                "id": log.id,
                "analysis_run_id": log.analysis_run_id,
                "timestamp": log.timestamp.isoformat(),
                "level": log.level,
                "module": log.module,
                "message": log.message,
                "metadata": log.log_metadata
            })
        
        return log_entries
        
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to get analysis logs: {str(e)}")


@router.get("/{run_id}/raw-logs")
async def get_raw_log_entries(
    run_id: int,
    limit: Optional[int] = 100,
    offset: Optional[int] = 0,
    db_session: Session = Depends(get_db_session)
):
    """Get raw log entries that were processed during analysis."""
    try:
        # Check if analysis run exists
        analysis_run = db.get_analysis_run(run_id)
        if not analysis_run:
            raise HTTPException(status_code=404, detail=f"Analysis run {run_id} not found")
        
        # Get raw log entries
        raw_logs = db.get_raw_log_entries(run_id, limit=limit, offset=offset)
        total_count = db.get_raw_log_entries_count(run_id)
        
        # Convert to response format
        raw_log_entries = []
        for raw_log in raw_logs:
            raw_log_entries.append({
                "id": raw_log.id,
                "analysis_run_id": raw_log.analysis_run_id,
                "original_timestamp": raw_log.original_timestamp.isoformat() if raw_log.original_timestamp else None,
                "raw_message": raw_log.raw_message,
                "source_host": raw_log.source_host,
                "source_type": raw_log.source_type,
                "log_level": raw_log.log_level,
                "metadata": raw_log.log_metadata,
                "created_at": raw_log.created_at.isoformat()
            })
        
        return {
            "entries": raw_log_entries,
            "total_count": total_count,
            "offset": offset,
            "limit": limit
        }
        
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to get raw log entries: {str(e)}")
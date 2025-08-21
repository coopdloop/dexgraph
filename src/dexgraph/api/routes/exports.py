"""Export API routes for analysis results."""

import tempfile
from pathlib import Path
from typing import Optional

from fastapi import APIRouter, HTTPException, Depends
from fastapi.responses import FileResponse
from sqlalchemy.orm import Session

from ...core.database import db, AnalysisRun
from ...export.bulk_output import bulk_exporter
from ...ml.bulk_analyzer import BulkAnalysisResult


router = APIRouter(prefix="/exports", tags=["exports"])


def get_db_session():
    """Get database session dependency."""
    session = db.get_session()
    try:
        yield session
    finally:
        session.close()


async def get_analysis_result(run_id: int) -> BulkAnalysisResult:
    """Get analysis result object from database."""
    try:
        with db.get_session() as session:
            analysis_run = session.query(AnalysisRun).filter(AnalysisRun.id == run_id).first()
            if not analysis_run:
                raise HTTPException(status_code=404, detail=f"Analysis run {run_id} not found")
            
            if analysis_run.status != 'completed':
                raise HTTPException(status_code=400, detail=f"Analysis run {run_id} is not completed")
            
            # Get related data
            detections = db.get_detections(run_id)
            
            # Convert to format expected by bulk_exporter
            # This is a simplified conversion - in practice you might want to 
            # store the full result object or reconstruct it more carefully
            detection_data = []
            for detection in detections:
                detection_data.append({
                    "id": str(detection.id),
                    "type": detection.detection_type or "unknown",
                    "confidence": detection.confidence,
                    "severity": detection.severity,
                    "description": detection.description,
                    "affected_hosts": [],  # Would need to parse from raw_data
                    "affected_users": [],  # Would need to parse from raw_data
                    "mitre_techniques": []  # Would need to get from MitreMapping
                })
            
            # Create a simplified BulkAnalysisResult object
            result = BulkAnalysisResult(
                analysis_id=f"analysis_{run_id}",
                analysis_run_id=run_id,
                timestamp=analysis_run.start_time,
                metadata={
                    "log_entry_count": analysis_run.log_entry_count or 0,
                    "processing_time_seconds": analysis_run.processing_time or 0,
                    "modules_executed": analysis_run.config_data.get("modules", []) if analysis_run.config_data else []
                },
                summary={
                    "total_detections": len(detections),
                    "high_confidence_count": len([d for d in detections if d.confidence >= 0.8]),
                    "anomalies_found": len([d for d in detections if d.detection_type == "anomaly"]),
                    "coverage_gaps": 0,  # Would need to calculate
                    "mitre_techniques_missing": 0  # Would need to calculate
                },
                detections=detection_data,
                insights=[],  # Would need to generate
                traffic={},   # Would need to get from traffic analyzer
                gaps={"coverage": [], "mitre_gaps": []}  # Would need to get from gap analyzer
            )
            
            return result
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to get analysis result: {str(e)}")


@router.get("/{run_id}/json")
async def export_json(run_id: int, db_session: Session = Depends(get_db_session)):
    """Export analysis results as JSON."""
    try:
        result = await get_analysis_result(run_id)
        
        # Export to temporary file
        with tempfile.NamedTemporaryFile(mode='w', suffix='.json', delete=False) as tmp_file:
            json_data = bulk_exporter.export_json(result, tmp_file.name)
            tmp_file_path = tmp_file.name
        
        # Return file response
        return FileResponse(
            path=tmp_file_path,
            filename=f"analysis_{run_id}_results.json",
            media_type="application/json"
        )
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to export JSON: {str(e)}")


@router.get("/{run_id}/csv/summary")
async def export_csv_summary(run_id: int, db_session: Session = Depends(get_db_session)):
    """Export analysis summary as CSV."""
    try:
        result = await get_analysis_result(run_id)
        
        # Export to temporary file
        with tempfile.NamedTemporaryFile(mode='w', suffix='.csv', delete=False) as tmp_file:
            bulk_exporter.export_csv_summary(result, tmp_file.name)
            tmp_file_path = tmp_file.name
        
        return FileResponse(
            path=tmp_file_path,
            filename=f"analysis_{run_id}_summary.csv",
            media_type="text/csv"
        )
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to export CSV summary: {str(e)}")


@router.get("/{run_id}/csv/detections")
async def export_csv_detections(run_id: int, db_session: Session = Depends(get_db_session)):
    """Export detections as CSV."""
    try:
        result = await get_analysis_result(run_id)
        
        # Export to temporary file
        with tempfile.NamedTemporaryFile(mode='w', suffix='.csv', delete=False) as tmp_file:
            bulk_exporter.export_detections_csv(result, tmp_file.name)
            tmp_file_path = tmp_file.name
        
        return FileResponse(
            path=tmp_file_path,
            filename=f"analysis_{run_id}_detections.csv",
            media_type="text/csv"
        )
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to export detections CSV: {str(e)}")


@router.get("/{run_id}/csv/gaps")
async def export_csv_gaps(run_id: int, db_session: Session = Depends(get_db_session)):
    """Export gaps analysis as CSV."""
    try:
        result = await get_analysis_result(run_id)
        
        # Export to temporary file
        with tempfile.NamedTemporaryFile(mode='w', suffix='.csv', delete=False) as tmp_file:
            bulk_exporter.export_gaps_csv(result, tmp_file.name)
            tmp_file_path = tmp_file.name
        
        return FileResponse(
            path=tmp_file_path,
            filename=f"analysis_{run_id}_gaps.csv",
            media_type="text/csv"
        )
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to export gaps CSV: {str(e)}")


@router.get("/{run_id}/html")
async def export_html_report(run_id: int, db_session: Session = Depends(get_db_session)):
    """Export analysis results as HTML report."""
    try:
        result = await get_analysis_result(run_id)
        
        # Export to temporary file
        with tempfile.NamedTemporaryFile(mode='w', suffix='.html', delete=False) as tmp_file:
            bulk_exporter.generate_report_html(result, tmp_file.name)
            tmp_file_path = tmp_file.name
        
        return FileResponse(
            path=tmp_file_path,
            filename=f"analysis_{run_id}_report.html",
            media_type="text/html"
        )
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to export HTML report: {str(e)}")


@router.get("/{run_id}/formats")
async def get_available_formats(run_id: int, db_session: Session = Depends(get_db_session)):
    """Get available export formats for an analysis run."""
    try:
        # Verify analysis run exists and is completed
        with db_session:
            analysis_run = db_session.query(AnalysisRun).filter(AnalysisRun.id == run_id).first()
            if not analysis_run:
                raise HTTPException(status_code=404, detail=f"Analysis run {run_id} not found")
        
        return {
            "available_formats": [
                {
                    "format": "json",
                    "description": "Complete analysis results in JSON format",
                    "endpoint": f"/api/exports/{run_id}/json"
                },
                {
                    "format": "csv_summary",
                    "description": "Analysis summary in CSV format",
                    "endpoint": f"/api/exports/{run_id}/csv/summary"
                },
                {
                    "format": "csv_detections",
                    "description": "Detections data in CSV format",
                    "endpoint": f"/api/exports/{run_id}/csv/detections"
                },
                {
                    "format": "csv_gaps",
                    "description": "Gap analysis in CSV format",
                    "endpoint": f"/api/exports/{run_id}/csv/gaps"
                },
                {
                    "format": "html",
                    "description": "Formatted HTML report",
                    "endpoint": f"/api/exports/{run_id}/html"
                }
            ],
            "analysis_status": analysis_run.status,
            "can_export": analysis_run.status == 'completed'
        }
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to get export formats: {str(e)}")
"""Project management API routes."""

from typing import List, Optional, Dict, Any
from datetime import datetime

from fastapi import APIRouter, HTTPException, Depends
from pydantic import BaseModel
from sqlalchemy.orm import Session

from ...core.database import db, Project, AnalysisRun


router = APIRouter(prefix="/projects", tags=["projects"])


class ProjectCreate(BaseModel):
    """Project creation model."""
    name: str
    description: Optional[str] = ""
    platform_type: Optional[str] = None
    platform_config: Optional[Dict[str, Any]] = None
    selected_indexes: Optional[List[str]] = None


class ProjectResponse(BaseModel):
    """Project response model."""
    id: int
    name: str
    description: Optional[str]
    created_at: datetime
    updated_at: datetime
    platform_type: Optional[str] = None
    platform_config: Optional[Dict[str, Any]] = None
    selected_indexes: Optional[List[str]] = None
    
    class Config:
        from_attributes = True


def get_db_session():
    """Get database session dependency."""
    session = db.get_session()
    try:
        yield session
    finally:
        session.close()


@router.get("/", response_model=List[ProjectResponse])
async def list_projects(db_session: Session = Depends(get_db_session)):
    """List all projects."""
    try:
        projects = db.list_projects()
        return projects
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to list projects: {str(e)}")


@router.post("/", response_model=ProjectResponse)
async def create_project(project: ProjectCreate, db_session: Session = Depends(get_db_session)):
    """Create a new project."""
    try:
        # Check if project name already exists
        existing = db.get_project_by_name(project.name)
        if existing:
            raise HTTPException(status_code=400, detail=f"Project '{project.name}' already exists")
        
        new_project = db.create_project(
            name=project.name,
            description=project.description,
            platform_type=project.platform_type,
            platform_config=project.platform_config,
            selected_indexes=project.selected_indexes
        )
        return new_project
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to create project: {str(e)}")


@router.get("/{project_id}", response_model=ProjectResponse)
async def get_project(project_id: int, db_session: Session = Depends(get_db_session)):
    """Get project by ID."""
    try:
        project = db.get_project(project_id)
        if not project:
            raise HTTPException(status_code=404, detail=f"Project {project_id} not found")
        return project
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to get project: {str(e)}")


@router.delete("/{project_id}")
async def delete_project(project_id: int, db_session: Session = Depends(get_db_session)):
    """Delete a project."""
    try:
        project = db.get_project(project_id)
        if not project:
            raise HTTPException(status_code=404, detail=f"Project {project_id} not found")
        
        # TODO: Add cascade delete for related analysis runs
        with db_session:
            db_session.delete(project)
            db_session.commit()
        
        return {"message": f"Project {project_id} deleted successfully"}
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to delete project: {str(e)}")


@router.get("/{project_id}/analysis-runs")
async def get_project_analysis_runs(project_id: int, db_session: Session = Depends(get_db_session)):
    """Get analysis runs for a project."""
    try:
        # Use the session to query both project and analysis runs
        with db_session:
            project = db_session.query(Project).filter(Project.id == project_id).first()
            if not project:
                raise HTTPException(status_code=404, detail=f"Project {project_id} not found")
            
            # Get analysis runs from relationship within the session
            from ...core.database import AnalysisLog
            analysis_runs = []
            for run in project.analysis_runs:
                # Count actual analysis log entries for this run
                analysis_log_count = db_session.query(AnalysisLog).filter(
                    AnalysisLog.analysis_run_id == run.id
                ).count()
                
                analysis_runs.append({
                    "id": run.id,
                    "name": run.name,
                    "status": run.status,
                    "log_count": analysis_log_count,  # Actual analysis log entries count
                    "start_time": run.start_time,
                    "end_time": run.end_time,
                    "analysis_type": run.analysis_type or "single",
                    "log_entry_count": run.log_entry_count or 0,  # Original log events count
                    "processing_time": run.processing_time
                })
            
            return analysis_runs
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to get analysis runs: {str(e)}")
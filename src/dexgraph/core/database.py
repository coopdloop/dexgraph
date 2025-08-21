"""Database models and operations for DexGraph."""

from datetime import datetime
from pathlib import Path
from typing import Optional, List, Dict, Any
import json

from sqlalchemy import (
    create_engine, Column, Integer, String, DateTime, Text, 
    Boolean, JSON, ForeignKey, Float
)
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import sessionmaker, relationship, Session
from sqlalchemy.sql import func

from .config import config

Base = declarative_base()


class Project(Base):
    """Analysis project."""
    __tablename__ = 'projects'
    
    id = Column(Integer, primary_key=True)
    name = Column(String(255), nullable=False, unique=True)
    description = Column(Text)
    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    
    # Bulk analysis configuration (nullable for backward compatibility)
    mitre_environment = Column(JSON, nullable=True)  # Environment-specific MITRE technique subset
    confidence_thresholds = Column(JSON, nullable=True)  # Confidence thresholds
    
    # Logging platform integration (nullable for backward compatibility)
    platform_type = Column(String(50), nullable=True)  # splunk, opensearch, elastic, etc.
    platform_config = Column(JSON, nullable=True)  # Platform-specific configuration
    selected_indexes = Column(JSON, nullable=True)  # Array of selected indexes for this project
    
    # Relationships
    log_sources = relationship("LogSource", back_populates="project")
    analysis_runs = relationship("AnalysisRun", back_populates="project")


class LogSource(Base):
    """Configured log sources and connectors."""
    __tablename__ = 'log_sources'
    
    id = Column(Integer, primary_key=True)
    project_id = Column(Integer, ForeignKey('projects.id'), nullable=False)
    name = Column(String(255), nullable=False)
    source_type = Column(String(50), nullable=False)  # file, splunk, opensearch
    config_data = Column(JSON)
    created_at = Column(DateTime, default=datetime.utcnow)
    
    # Relationships
    project = relationship("Project", back_populates="log_sources")


class AnalysisRun(Base):
    """Historical analysis executions."""
    __tablename__ = 'analysis_runs'
    
    id = Column(Integer, primary_key=True)
    project_id = Column(Integer, ForeignKey('projects.id'), nullable=False)
    name = Column(String(255), nullable=False)
    status = Column(String(50), default='pending')  # pending, running, completed, failed
    log_count = Column(Integer, default=0)
    start_time = Column(DateTime, default=datetime.utcnow)
    end_time = Column(DateTime)
    config_data = Column(JSON)
    
    # Bulk analysis fields (nullable for backward compatibility)
    analysis_type = Column(String(50), default='single', nullable=True)  # 'single', 'bulk'
    log_entry_count = Column(Integer, default=0, nullable=True)
    module_config = Column(JSON, nullable=True)  # Selected analysis modules
    processing_time = Column(Float, nullable=True)  # Analysis duration in seconds
    
    # Relationships
    project = relationship("Project", back_populates="analysis_runs")
    detections = relationship("Detection", back_populates="analysis_run")
    sigma_rules = relationship("SigmaRule", back_populates="analysis_run")
    logs = relationship("AnalysisLog", back_populates="analysis_run")
    raw_logs = relationship("RawLogEntry", back_populates="analysis_run")


class Detection(Base):
    """Generated detections and findings."""
    __tablename__ = 'detections'
    
    id = Column(Integer, primary_key=True)
    analysis_run_id = Column(Integer, ForeignKey('analysis_runs.id'), nullable=False)
    name = Column(String(255), nullable=False)
    description = Column(Text)
    severity = Column(String(20), default='medium')  # low, medium, high, critical
    confidence = Column(Float, default=0.5)
    detection_type = Column(String(50))  # gap, anomaly, threat, violation
    raw_data = Column(JSON)
    created_at = Column(DateTime, default=datetime.utcnow)
    
    # Relationships
    analysis_run = relationship("AnalysisRun", back_populates="detections")
    mitre_mappings = relationship("MitreMapping", back_populates="detection")


class SigmaRule(Base):
    """Generated and custom SIGMA rules."""
    __tablename__ = 'sigma_rules'
    
    id = Column(Integer, primary_key=True)
    analysis_run_id = Column(Integer, ForeignKey('analysis_runs.id'))
    name = Column(String(255), nullable=False)
    title = Column(String(255), nullable=False)
    description = Column(Text)
    author = Column(String(255), default='DexGraph')
    rule_yaml = Column(Text, nullable=False)
    is_custom = Column(Boolean, default=False)
    created_at = Column(DateTime, default=datetime.utcnow)
    
    # Relationships
    analysis_run = relationship("AnalysisRun", back_populates="sigma_rules")


class MitreMapping(Base):
    """MITRE ATT&CK technique mappings."""
    __tablename__ = 'mitre_mappings'
    
    id = Column(Integer, primary_key=True)
    detection_id = Column(Integer, ForeignKey('detections.id'), nullable=False)
    technique_id = Column(String(20), nullable=False)  # T1055, T1078, etc.
    technique_name = Column(String(255))
    tactic = Column(String(100))
    confidence = Column(Float, default=0.5)
    
    # Relationships
    detection = relationship("Detection", back_populates="mitre_mappings")


class AnalysisLog(Base):
    """Analysis execution logs for real-time monitoring and historical access."""
    __tablename__ = 'analysis_logs'
    
    id = Column(Integer, primary_key=True)
    analysis_run_id = Column(Integer, ForeignKey('analysis_runs.id'), nullable=False)
    timestamp = Column(DateTime, default=datetime.utcnow)
    level = Column(String(20), default='INFO')  # DEBUG, INFO, WARNING, ERROR, CRITICAL
    module = Column(String(100))  # Which analyzer module generated the log
    message = Column(Text, nullable=False)
    log_metadata = Column(JSON, nullable=True)  # Additional structured data
    
    # Relationships
    analysis_run = relationship("AnalysisRun", back_populates="logs")


class RawLogEntry(Base):
    """Raw log entries that were processed during analysis."""
    __tablename__ = 'raw_log_entries'
    
    id = Column(Integer, primary_key=True)
    analysis_run_id = Column(Integer, ForeignKey('analysis_runs.id'), nullable=False)
    original_timestamp = Column(DateTime, nullable=True)  # Original log timestamp from source
    raw_message = Column(Text, nullable=False)  # Raw log message/content
    source_host = Column(String(255), nullable=True)  # Source host/system
    source_type = Column(String(100), nullable=True)  # Log source type (syslog, windows, etc.)
    log_level = Column(String(20), nullable=True)  # Original log level if available
    log_metadata = Column(JSON, nullable=True)  # Additional parsed metadata
    created_at = Column(DateTime, default=datetime.utcnow)
    
    # Relationships
    analysis_run = relationship("AnalysisRun", back_populates="raw_logs")


class Database:
    """Database manager for DexGraph."""
    
    def __init__(self, db_url: Optional[str] = None):
        """Initialize database connection."""
        self.db_url = db_url or config.database.url
        
        # Expand user path for SQLite
        if self.db_url.startswith('sqlite:///~/'):
            expanded_path = str(Path.home() / self.db_url[12:])
            self.db_url = f'sqlite:///{expanded_path}'
            
            # Ensure directory exists
            db_path = Path(expanded_path)
            db_path.parent.mkdir(parents=True, exist_ok=True)
        
        self.engine = create_engine(self.db_url, echo=config.database.echo)
        self.SessionLocal = sessionmaker(bind=self.engine)
        
    def create_tables(self):
        """Create all database tables."""
        Base.metadata.create_all(bind=self.engine)
        
    def get_session(self) -> Session:
        """Get database session."""
        return self.SessionLocal()
        
    def close(self):
        """Close database connection."""
        self.engine.dispose()
    
    # Project operations
    def create_project(self, name: str, description: str = "", 
                      platform_type: Optional[str] = None,
                      platform_config: Optional[Dict[str, Any]] = None,
                      selected_indexes: Optional[List[str]] = None) -> Project:
        """Create a new project."""
        with self.get_session() as session:
            project = Project(
                name=name, 
                description=description,
                platform_type=platform_type,
                platform_config=platform_config,
                selected_indexes=selected_indexes
            )
            session.add(project)
            session.commit()
            session.refresh(project)
            return project
    
    def get_project(self, project_id: int) -> Optional[Project]:
        """Get project by ID."""
        with self.get_session() as session:
            return session.query(Project).filter(Project.id == project_id).first()
    
    def get_project_by_name(self, name: str) -> Optional[Project]:
        """Get project by name."""
        with self.get_session() as session:
            return session.query(Project).filter(Project.name == name).first()
    
    def list_projects(self) -> List[Project]:
        """List all projects."""
        with self.get_session() as session:
            return session.query(Project).order_by(Project.updated_at.desc()).all()
    
    # Analysis run operations
    def create_analysis_run(self, project_id: int, name: str, config_data: Dict[str, Any] = None) -> AnalysisRun:
        """Create a new analysis run."""
        with self.get_session() as session:
            analysis_run = AnalysisRun(
                project_id=project_id,
                name=name,
                config_data=config_data or {}
            )
            session.add(analysis_run)
            session.commit()
            session.refresh(analysis_run)
            return analysis_run
    
    def get_analysis_run(self, run_id: int) -> Optional[AnalysisRun]:
        """Get analysis run by ID."""
        with self.get_session() as session:
            return session.query(AnalysisRun).filter(AnalysisRun.id == run_id).first()
    
    def get_analysis_runs(self, project_id: int, analysis_type: str = None) -> List[AnalysisRun]:
        """Get analysis runs for a project."""
        with self.get_session() as session:
            query = session.query(AnalysisRun).filter(AnalysisRun.project_id == project_id)
            if analysis_type:
                query = query.filter(AnalysisRun.analysis_type == analysis_type)
            return query.order_by(AnalysisRun.start_time.desc()).all()
    
    def update_analysis_run(self, run_id: int, **kwargs) -> Optional[AnalysisRun]:
        """Update analysis run."""
        with self.get_session() as session:
            analysis_run = session.query(AnalysisRun).filter(AnalysisRun.id == run_id).first()
            if analysis_run:
                for key, value in kwargs.items():
                    if hasattr(analysis_run, key):
                        setattr(analysis_run, key, value)
                session.commit()
                session.refresh(analysis_run)
            return analysis_run
    
    # Log source operations
    def create_log_source(self, project_id: int, name: str, source_type: str, config_data: Dict[str, Any] = None) -> LogSource:
        """Create a new log source."""
        with self.get_session() as session:
            log_source = LogSource(
                project_id=project_id,
                name=name,
                source_type=source_type,
                config_data=config_data or {}
            )
            session.add(log_source)
            session.commit()
            session.refresh(log_source)
            return log_source
    
    def get_log_source_by_name(self, project_id: int, name: str) -> Optional[LogSource]:
        """Get log source by name."""
        with self.get_session() as session:
            return session.query(LogSource).filter(
                LogSource.project_id == project_id,
                LogSource.name == name
            ).first()
    
    def get_log_sources(self, project_id: int, source_type: str = None) -> List[LogSource]:
        """Get log sources for a project."""
        with self.get_session() as session:
            query = session.query(LogSource).filter(LogSource.project_id == project_id)
            if source_type:
                query = query.filter(LogSource.source_type == source_type)
            return query.all()
    
    @property
    def session(self):
        """Get current session for transaction management."""
        if not hasattr(self, '_session'):
            self._session = self.get_session()
        return self._session
    
    # Detection operations
    def create_detection(self, analysis_run_id: int, name: str, **kwargs) -> Detection:
        """Create a new detection."""
        with self.get_session() as session:
            detection = Detection(
                analysis_run_id=analysis_run_id,
                name=name,
                **kwargs
            )
            session.add(detection)
            session.commit()
            session.refresh(detection)
            return detection
    
    def get_detections(self, analysis_run_id: int) -> List[Detection]:
        """Get detections for analysis run."""
        with self.get_session() as session:
            return session.query(Detection).filter(
                Detection.analysis_run_id == analysis_run_id
            ).all()
    
    # SIGMA rule operations
    def create_sigma_rule(self, name: str, title: str, rule_yaml: str, **kwargs) -> SigmaRule:
        """Create a new SIGMA rule."""
        with self.get_session() as session:
            sigma_rule = SigmaRule(
                name=name,
                title=title,
                rule_yaml=rule_yaml,
                **kwargs
            )
            session.add(sigma_rule)
            session.commit()
            session.refresh(sigma_rule)
            return sigma_rule
    
    def get_sigma_rules(self, analysis_run_id: Optional[int] = None) -> List[SigmaRule]:
        """Get SIGMA rules."""
        with self.get_session() as session:
            query = session.query(SigmaRule)
            if analysis_run_id:
                query = query.filter(SigmaRule.analysis_run_id == analysis_run_id)
            return query.all()
    
    # Analysis log operations
    def create_analysis_log(self, analysis_run_id: int, level: str, message: str, 
                           module: str = None, log_metadata: Dict[str, Any] = None) -> AnalysisLog:
        """Create a new analysis log entry."""
        with self.get_session() as session:
            log_entry = AnalysisLog(
                analysis_run_id=analysis_run_id,
                level=level,
                message=message,
                module=module,
                log_metadata=log_metadata
            )
            session.add(log_entry)
            session.commit()
            session.refresh(log_entry)
            return log_entry
    
    def get_analysis_logs(self, analysis_run_id: int, level: str = None, 
                         module: str = None, limit: int = None) -> List[AnalysisLog]:
        """Get analysis logs for a run with optional filtering."""
        with self.get_session() as session:
            query = session.query(AnalysisLog).filter(
                AnalysisLog.analysis_run_id == analysis_run_id
            ).order_by(AnalysisLog.timestamp.desc())
            
            if level:
                query = query.filter(AnalysisLog.level == level)
            if module:
                query = query.filter(AnalysisLog.module == module)
            if limit:
                query = query.limit(limit)
            
            return query.all()

    # Raw log entry operations
    def create_raw_log_entry(self, analysis_run_id: int, raw_message: str, 
                           original_timestamp: Optional[datetime] = None,
                           source_host: Optional[str] = None,
                           source_type: Optional[str] = None,
                           log_level: Optional[str] = None,
                           log_metadata: Optional[Dict[str, Any]] = None) -> RawLogEntry:
        """Create a new raw log entry."""
        with self.get_session() as session:
            raw_log = RawLogEntry(
                analysis_run_id=analysis_run_id,
                raw_message=raw_message,
                original_timestamp=original_timestamp,
                source_host=source_host,
                source_type=source_type,
                log_level=log_level,
                log_metadata=log_metadata
            )
            session.add(raw_log)
            session.commit()
            session.refresh(raw_log)
            return raw_log
    
    def get_raw_log_entries(self, analysis_run_id: int, limit: int = None, 
                           offset: int = None) -> List[RawLogEntry]:
        """Get raw log entries for an analysis run."""
        with self.get_session() as session:
            query = session.query(RawLogEntry).filter(
                RawLogEntry.analysis_run_id == analysis_run_id
            ).order_by(RawLogEntry.original_timestamp.desc(), RawLogEntry.created_at.desc())
            
            if offset:
                query = query.offset(offset)
            if limit:
                query = query.limit(limit)
            
            return query.all()
    
    def get_raw_log_entries_count(self, analysis_run_id: int) -> int:
        """Get count of raw log entries for an analysis run."""
        with self.get_session() as session:
            return session.query(RawLogEntry).filter(
                RawLogEntry.analysis_run_id == analysis_run_id
            ).count()


# Global database instance
db = Database()
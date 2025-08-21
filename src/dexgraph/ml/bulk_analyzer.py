"""Bulk log analysis coordinator."""

import asyncio
import time
import uuid
from datetime import datetime
from typing import List, Dict, Any, Optional
from dataclasses import dataclass, asdict

from langsmith import traceable
from contextlib import contextmanager
import functools

from ..parsers.base import LogEvent
from ..core.database import db
from ..core.exceptions import AnalysisError
from .analyzers.base import BaseAnalyzer, AnalysisResult
from .analyzers.detection_analyzer import DetectionAnalyzer
from .analyzers.traffic_analyzer import TrafficAnalyzer
from .analyzers.anomaly_analyzer import AnomalyAnalyzer
from .analyzers.gap_analyzer import GapAnalyzer
from .analyzers.mitre_analyzer import MitreAnalyzer
from .confidence import ConfidenceScorer
from .llm_client import traced_llm_client


@contextmanager
def trace_operation(name: str, metadata: Dict[str, Any] = None):
    """Context manager wrapper for langsmith traceable operations."""
    # Check if tracing is enabled and configured
    import os
    
    # Only attempt tracing if LANGCHAIN_API_KEY is set
    if not os.getenv('LANGCHAIN_API_KEY'):
        # No tracing configured, just yield None and continue
        yield None
        return
    
    run = None
    client = None
    
    try:
        import langsmith
        # Create a traced operation using langsmith's client directly
        client = langsmith.Client()
        run = client.create_run(
            name=name,
            inputs=metadata or {},
            run_type="tool"
        )
        yield run
        # Mark as successful
        if run and client:
            client.update_run(run.id, outputs={"status": "success"})
    except (ImportError, Exception) as e:
        # If langsmith is not available or authentication fails, just yield None and continue
        # Don't let tracing errors interrupt the actual analysis
        yield None


@dataclass
class BulkAnalysisResult:
    """Result of bulk log analysis."""
    analysis_id: str
    analysis_run_id: int
    timestamp: datetime
    metadata: Dict[str, Any]
    summary: Dict[str, Any]
    detections: List[Dict[str, Any]]
    insights: List[Dict[str, Any]]
    traffic: Dict[str, Any]
    gaps: Dict[str, Any]


class BulkAnalyzer:
    """Coordinator for bulk log analysis with multiple modules."""

    def __init__(self):
        """Initialize bulk analyzer with available modules."""
        self.confidence_scorer = ConfidenceScorer()
        self.analyzers = {
            'detection': DetectionAnalyzer(),
            'traffic': TrafficAnalyzer(),
            'anomaly': AnomalyAnalyzer(),
            'gap': GapAnalyzer(),
            'mitre': MitreAnalyzer()
        }

    @traceable(name="bulk_analysis_workflow")
    async def analyze_bulk(self,
                          log_events: List[LogEvent],
                          analysis_run_id: int,
                          modules: List[str],
                          project_config: Dict[str, Any]) -> BulkAnalysisResult:
        """
        Perform bulk analysis with specified modules.

        Args:
            log_events: List of parsed log events
            analysis_run_id: Database analysis run ID
            modules: List of analysis modules to run
            project_config: Project configuration including MITRE settings

        Returns:
            Comprehensive analysis results
        """
        start_time = time.time()
        analysis_id = str(uuid.uuid4())
        
        # Setup tracing metadata
        trace_metadata = {
            "analysis_id": analysis_id,
            "analysis_run_id": analysis_run_id,
            "event_count": len(log_events),
            "modules": modules,
            "project_name": project_config.get("name", "unknown")
        }

        try:
            # Update analysis run status with tracing
            with trace_operation("update_analysis_run_start"):
                db.update_analysis_run(
                    analysis_run_id,
                    status='running',
                    log_entry_count=len(log_events),
                    analysis_type='bulk',
                    module_config={'modules': modules}
                )

            # Run selected analysis modules concurrently
            selected_analyzers = {
                name: analyzer for name, analyzer in self.analyzers.items()
                if name in modules
            }

            # Execute analysis modules in parallel with tracing
            with trace_operation("parallel_analyzer_execution", trace_metadata):
                tasks = [
                    self._run_analyzer(name, analyzer, log_events, project_config, trace_metadata)
                    for name, analyzer in selected_analyzers.items()
                ]

                analysis_results = await asyncio.gather(*tasks, return_exceptions=True)

            # Process results
            results_by_module = {}
            for i, (module_name, result) in enumerate(zip(selected_analyzers.keys(), analysis_results)):
                if isinstance(result, Exception):
                    print(f"Error in {module_name} analyzer: {result}")
                    results_by_module[module_name] = None
                else:
                    results_by_module[module_name] = result

            # Compile final results
            processing_time = time.time() - start_time
            bulk_result = self._compile_results(
                analysis_id,
                analysis_run_id,
                log_events,
                results_by_module,
                processing_time,
                modules
            )

            # Update analysis run with completion and tracing
            with trace_operation("update_analysis_run_complete", {
                "processing_time": processing_time,
                "detection_count": len(bulk_result.detections),
                "insight_count": len(bulk_result.insights)
            }):
                db.update_analysis_run(
                    analysis_run_id,
                    status='completed',
                    end_time=datetime.utcnow(),
                    processing_time=processing_time
                )

            # Store analysis results in database with tracing
            await self._store_results(bulk_result, trace_metadata)
            
            # Store MITRE mappings separately
            await self._store_mitre_mappings(results_by_module, analysis_run_id, trace_metadata)
            
            # Store gap analysis results as detections
            await self._store_gap_analysis(results_by_module, analysis_run_id, trace_metadata)

            return bulk_result

        except Exception as e:
            # Update analysis run with error
            db.update_analysis_run(
                analysis_run_id,
                status='failed',
                end_time=datetime.utcnow()
            )
            raise AnalysisError(f"Bulk analysis failed: {e}")

    @traceable(name="run_individual_analyzer")
    async def _run_analyzer(self,
                           name: str,
                           analyzer: BaseAnalyzer,
                           log_events: List[LogEvent],
                           project_config: Dict[str, Any],
                           trace_metadata: Dict[str, Any]) -> AnalysisResult:
        """Run individual analyzer module with tracing."""
        analyzer_metadata = {
            "analyzer_name": name,
            "analyzer_type": type(analyzer).__name__,
            **trace_metadata
        }
        
        try:
            with trace_operation(f"{name}_analyzer_execution", analyzer_metadata):
                result = await analyzer.analyze(log_events, project_config)
                
                # Add result metadata to trace
                if hasattr(result, 'data') and isinstance(result.data, dict):
                    analyzer_metadata.update({
                        "result_keys": list(result.data.keys()),
                        "result_size": len(str(result.data))
                    })
                
                return result
        except Exception as e:
            raise AnalysisError(f"{name} analyzer failed: {e}")

    def _compile_results(self,
                        analysis_id: str,
                        analysis_run_id: int,
                        log_events: List[LogEvent],
                        results_by_module: Dict[str, Optional[AnalysisResult]],
                        processing_time: float,
                        modules: List[str]) -> BulkAnalysisResult:
        """Compile individual module results into final output."""

        # Build metadata
        metadata = {
            'log_entry_count': len(log_events),
            'processing_time_seconds': round(processing_time, 2),
            'modules_executed': modules,
            'dexgraph_version': '0.1.0',
            'module_versions': {
                module: '1.0.0' for module in modules
            }
        }

        # Extract results by type
        detections = []
        insights = []
        traffic = {'patterns': [], 'anomalies': []}
        gaps = {'coverage': [], 'mitre_gaps': []}

        # Process detection results
        if 'detection' in results_by_module and results_by_module['detection']:
            detection_result = results_by_module['detection']
            if detection_result.data and isinstance(detection_result.data, dict):
                detections.extend(detection_result.data.get('detections', []))
                insights.extend(detection_result.data.get('insights', []))

        # Process traffic results
        if 'traffic' in results_by_module and results_by_module['traffic']:
            traffic_result = results_by_module['traffic']
            if traffic_result.data and isinstance(traffic_result.data, dict):
                traffic.update(traffic_result.data)

        # Process anomaly results
        if 'anomaly' in results_by_module and results_by_module['anomaly']:
            anomaly_result = results_by_module['anomaly']
            if anomaly_result.data and isinstance(anomaly_result.data, dict):
                anomalies = anomaly_result.data.get('anomalies', [])
                if 'anomalies' not in traffic:
                    traffic['anomalies'] = []
                traffic['anomalies'].extend(anomalies)

        # Process gap analysis results
        if 'gap' in results_by_module and results_by_module['gap']:
            gap_result = results_by_module['gap']
            if gap_result.data and isinstance(gap_result.data, dict):
                gaps['coverage'].extend(gap_result.data.get('gaps', []))

        # Process MITRE results
        if 'mitre' in results_by_module and results_by_module['mitre']:
            mitre_result = results_by_module['mitre']
            if mitre_result.data and isinstance(mitre_result.data, dict):
                gaps['mitre_gaps'].extend(mitre_result.data.get('mitre_gaps', []))

        # Build summary
        summary = {
            'total_detections': len(detections),
            'high_confidence_count': len([d for d in detections if d.get('confidence', 0) > 0.8]),
            'anomalies_found': len(traffic.get('anomalies', [])),
            'coverage_gaps': len(gaps.get('coverage', [])),
            'mitre_techniques_missing': len(gaps.get('mitre_gaps', []))
        }

        return BulkAnalysisResult(
            analysis_id=analysis_id,
            analysis_run_id=analysis_run_id,
            timestamp=datetime.utcnow(),
            metadata=metadata,
            summary=summary,
            detections=detections,
            insights=insights,
            traffic=traffic,
            gaps=gaps
        )

    @traceable(name="store_analysis_results")
    async def _store_results(self, result: BulkAnalysisResult, trace_metadata: Dict[str, Any] = None):
        """Store analysis results in database with tracing."""
        storage_metadata = {
            "detection_count": len(result.detections),
            "insight_count": len(result.insights),
            "analysis_id": result.analysis_id
        }
        
        if trace_metadata:
            storage_metadata.update(trace_metadata)
        
        try:
            # Store detections with tracing
            with trace_operation("store_detections", storage_metadata):
                for detection in result.detections:
                    db.create_detection(
                        analysis_run_id=result.analysis_run_id,
                        name=detection.get('type', 'Unknown'),
                        description=detection.get('description', ''),
                        confidence=detection.get('confidence', 0.5),
                        detection_type='bulk_detection',
                        raw_data=detection
                    )

            # Store insights as detections with different type and tracing
            with trace_operation("store_insights", storage_metadata):
                for insight in result.insights:
                    db.create_detection(
                        analysis_run_id=result.analysis_run_id,
                        name=insight.get('title', 'Unknown Insight'),
                        description=insight.get('description', ''),
                        confidence=insight.get('confidence', 0.5),
                        detection_type='insight',
                        raw_data=insight
                    )

        except Exception as e:
            print(f"Warning: Failed to store some results in database: {e}")
    
    async def _store_mitre_mappings(self, results_by_module: Dict[str, Any], analysis_run_id: int, trace_metadata: Dict[str, Any] = None):
        """Store MITRE mappings from analysis results."""
        storage_metadata = {
            "analysis_run_id": analysis_run_id,
            "operation": "store_mitre_mappings"
        }
        
        if trace_metadata:
            storage_metadata.update(trace_metadata)
        
        try:
            # Get MITRE analysis results
            if 'mitre' not in results_by_module or not results_by_module['mitre']:
                print(f"No MITRE results found in results_by_module: {list(results_by_module.keys())}")
                return
                
            mitre_result = results_by_module['mitre']
            print(f"MITRE result type: {type(mitre_result)}, has data: {hasattr(mitre_result, 'data')}")
            
            if not mitre_result.data or not isinstance(mitre_result.data, dict):
                print(f"MITRE result data is invalid: {mitre_result.data}")
                return
                
            covered_techniques = mitre_result.data.get('covered_techniques', [])
            print(f"Found {len(covered_techniques)} covered techniques to store")
            
            with trace_operation("store_mitre_mappings", storage_metadata):
                for technique in covered_techniques:
                    # Create a detection for this covered technique
                    detection = db.create_detection(
                        analysis_run_id=analysis_run_id,
                        name=f"MITRE Coverage: {technique.get('technique_name', 'Unknown')}",
                        description=f"Coverage for MITRE technique {technique.get('technique_id')} detected in log analysis",
                        severity=technique.get('coverage_quality', 'medium'),
                        confidence=technique.get('confidence', 0.5),
                        detection_type='mitre_coverage',
                        raw_data=technique
                    )
                    
                    # Import the MitreMapping model
                    from dexgraph.core.database import MitreMapping
                    
                    # Create the MITRE mapping using db session
                    with db.get_session() as session:
                        mitre_mapping = MitreMapping(
                            detection_id=detection.id,
                            technique_id=technique.get('technique_id'),
                            technique_name=technique.get('technique_name'),
                            tactic=technique.get('tactic'),
                            confidence=technique.get('confidence', 0.5)
                        )
                        session.add(mitre_mapping)
                        session.commit()
                        
        except Exception as e:
            print(f"Failed to store MITRE mappings: {e}")
            # Don't fail the entire analysis if MITRE storage fails
    
    async def _store_gap_analysis(self, results_by_module: Dict[str, Any], analysis_run_id: int, trace_metadata: Dict[str, Any] = None):
        """Store gap analysis results as detections."""
        storage_metadata = {
            "analysis_run_id": analysis_run_id,
            "operation": "store_gap_analysis"
        }
        
        if trace_metadata:
            storage_metadata.update(trace_metadata)
        
        try:
            # Get gap analysis results
            if 'gap' not in results_by_module or not results_by_module['gap']:
                print(f"No gap results found in results_by_module: {list(results_by_module.keys())}")
                return
                
            gap_result = results_by_module['gap']
            print(f"Gap result type: {type(gap_result)}, has data: {hasattr(gap_result, 'data')}")
            
            if not gap_result.data or not isinstance(gap_result.data, dict):
                print(f"Gap result data is invalid: {gap_result.data}")
                return
                
            gaps = gap_result.data.get('gaps', [])
            print(f"Found {len(gaps)} gaps to store")
            
            with trace_operation("store_gap_analysis", storage_metadata):
                for gap in gaps:
                    # Create a detection for this gap
                    db.create_detection(
                        analysis_run_id=analysis_run_id,
                        name=f"Coverage Gap: {gap.get('type', 'Unknown')}",
                        description=gap.get('description', 'Security coverage gap identified'),
                        severity=gap.get('severity', 'medium'),
                        confidence=gap.get('confidence', 0.5),
                        detection_type='coverage_gap',
                        raw_data=gap
                    )
                        
        except Exception as e:
            print(f"Failed to store gap analysis: {e}")
            # Don't fail the entire analysis if gap storage fails


# Global bulk analyzer instance
bulk_analyzer = BulkAnalyzer()

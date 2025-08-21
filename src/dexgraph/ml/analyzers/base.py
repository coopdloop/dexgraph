"""Base analyzer interface for analysis modules."""

from abc import ABC, abstractmethod
from typing import List, Dict, Any
from dataclasses import dataclass

from ...parsers.base import LogEvent


@dataclass
class AnalysisResult:
    """Result from an analysis module."""
    module_name: str
    confidence: float
    data: Dict[str, Any]
    processing_time: float
    error: str = None


class BaseAnalyzer(ABC):
    """Abstract base class for analysis modules."""
    
    def __init__(self):
        """Initialize analyzer."""
        self.module_name = self.__class__.__name__.replace('Analyzer', '').lower()
    
    @abstractmethod
    async def analyze(self, 
                     log_events: List[LogEvent], 
                     project_config: Dict[str, Any]) -> AnalysisResult:
        """
        Analyze log events and return results.
        
        Args:
            log_events: List of normalized log events
            project_config: Project configuration including thresholds
            
        Returns:
            Analysis results with confidence scoring
        """
        pass
    
    def calculate_confidence(self, result_data: Dict[str, Any]) -> float:
        """
        Calculate confidence score for analysis results.
        
        Args:
            result_data: Raw analysis results
            
        Returns:
            Confidence score between 0.0 and 1.0
        """
        # Base implementation - override in subclasses
        return 0.5
    
    def get_severity_level(self, confidence: float) -> str:
        """
        Map confidence score to severity level.
        
        Args:
            confidence: Confidence score (0.0-1.0)
            
        Returns:
            Severity level string
        """
        confidence_percent = confidence * 100
        
        if confidence_percent < 40:
            return 'benign'
        elif confidence_percent < 60:
            return 'indeterminate'
        elif confidence_percent < 80:
            return 'suspicious'
        else:
            return 'malicious'
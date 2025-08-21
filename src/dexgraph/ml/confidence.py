"""Confidence scoring engine for analysis results."""

from typing import Dict, Any, List
import numpy as np


class ConfidenceScorer:
    """Engine for calculating and calibrating confidence scores."""
    
    def __init__(self):
        """Initialize confidence scorer with default thresholds."""
        self.default_thresholds = {
            'benign': 40,
            'indeterminate': [40, 60],
            'suspicious': [60, 80],
            'malicious': 80
        }
    
    def calibrate_score(self, 
                       raw_score: float, 
                       context: Dict[str, Any],
                       thresholds: Dict[str, Any] = None) -> float:
        """
        Calibrate raw score based on context and thresholds.
        
        Args:
            raw_score: Raw confidence score (0.0-1.0)
            context: Analysis context (event counts, patterns, etc.)
            thresholds: Custom confidence thresholds
            
        Returns:
            Calibrated confidence score (0.0-1.0)
        """
        thresholds = thresholds or self.default_thresholds
        
        # Apply context-based adjustments
        calibrated_score = raw_score
        
        # Boost confidence for multiple corroborating evidence
        evidence_count = context.get('evidence_count', 1)
        if evidence_count > 1:
            calibrated_score = min(1.0, calibrated_score + (evidence_count - 1) * 0.1)
        
        # Reduce confidence for sparse data
        event_count = context.get('event_count', 0)
        if event_count < 10:
            calibrated_score = calibrated_score * 0.8
        
        # Apply temporal consistency boost
        if context.get('temporal_consistency', False):
            calibrated_score = min(1.0, calibrated_score + 0.15)
        
        return calibrated_score
    
    def get_severity_level(self, 
                          confidence: float, 
                          thresholds: Dict[str, Any] = None) -> str:
        """
        Map confidence score to severity level.
        
        Args:
            confidence: Confidence score (0.0-1.0)
            thresholds: Custom confidence thresholds
            
        Returns:
            Severity level string
        """
        thresholds = thresholds or self.default_thresholds
        confidence_percent = confidence * 100
        
        if confidence_percent < thresholds['benign']:
            return 'benign'
        elif confidence_percent < thresholds['indeterminate'][1]:
            return 'indeterminate'
        elif confidence_percent < thresholds['suspicious'][1]:
            return 'suspicious'
        else:
            return 'malicious'
    
    def ensemble_score(self, scores: List[float], weights: List[float] = None) -> float:
        """
        Calculate ensemble confidence from multiple scores.
        
        Args:
            scores: List of individual confidence scores
            weights: Optional weights for each score
            
        Returns:
            Ensemble confidence score
        """
        if not scores:
            return 0.0
        
        if weights is None:
            weights = [1.0] * len(scores)
        
        if len(scores) != len(weights):
            raise ValueError("Scores and weights must have same length")
        
        # Weighted average
        weighted_sum = sum(score * weight for score, weight in zip(scores, weights))
        total_weight = sum(weights)
        
        return weighted_sum / total_weight if total_weight > 0 else 0.0
    
    def statistical_confidence(self, 
                             values: List[float], 
                             expected_mean: float = None,
                             threshold_std: float = 2.0) -> float:
        """
        Calculate statistical confidence based on deviation from expected values.
        
        Args:
            values: List of numerical values to analyze
            expected_mean: Expected mean value (uses sample mean if None)
            threshold_std: Standard deviation threshold for anomaly detection
            
        Returns:
            Statistical confidence score
        """
        if not values:
            return 0.0
        
        values_array = np.array(values)
        mean = np.mean(values_array)
        std = np.std(values_array)
        
        if expected_mean is None:
            expected_mean = mean
        
        if std == 0:
            return 1.0 if mean == expected_mean else 0.0
        
        # Calculate z-score for deviation
        z_score = abs(mean - expected_mean) / std
        
        # Convert z-score to confidence (higher z-score = higher confidence of anomaly)
        confidence = min(1.0, z_score / threshold_std)
        
        return confidence
    
    def pattern_match_confidence(self, 
                                matches: int, 
                                total_events: int,
                                pattern_strength: float = 1.0) -> float:
        """
        Calculate confidence based on pattern matching results.
        
        Args:
            matches: Number of pattern matches
            total_events: Total number of events analyzed
            pattern_strength: Strength/quality of the pattern (0.0-1.0)
            
        Returns:
            Pattern-based confidence score
        """
        if total_events == 0:
            return 0.0
        
        # Base confidence from match ratio
        match_ratio = matches / total_events
        
        # Apply pattern strength modifier
        base_confidence = match_ratio * pattern_strength
        
        # Boost confidence for significant match counts
        if matches >= 5:
            base_confidence = min(1.0, base_confidence + 0.2)
        elif matches >= 10:
            base_confidence = min(1.0, base_confidence + 0.3)
        
        return base_confidence
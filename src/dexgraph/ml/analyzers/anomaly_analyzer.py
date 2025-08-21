"""Statistical and ML-based anomaly analyzer module."""

import time
import numpy as np
from typing import List, Dict, Any
from collections import defaultdict, Counter
from datetime import datetime, timedelta
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler

from .base import BaseAnalyzer, AnalysisResult
from ...parsers.base import LogEvent
from ..confidence import ConfidenceScorer


class AnomalyAnalyzer(BaseAnalyzer):
    """Analyzer for statistical and ML-based anomaly detection."""
    
    def __init__(self):
        """Initialize anomaly analyzer."""
        super().__init__()
        self.confidence_scorer = ConfidenceScorer()
        
        # Anomaly detection parameters
        self.contamination_rate = 0.1  # Expected anomaly rate
        self.time_window_minutes = 5   # Time window for temporal analysis
    
    async def analyze(self, 
                     log_events: List[LogEvent], 
                     project_config: Dict[str, Any]) -> AnalysisResult:
        """Analyze log events for statistical and behavioral anomalies."""
        start_time = time.time()
        
        try:
            anomalies = []
            
            # Statistical anomaly detection
            statistical_anomalies = self._detect_statistical_anomalies(log_events)
            anomalies.extend(statistical_anomalies)
            
            # Temporal anomaly detection
            temporal_anomalies = self._detect_temporal_anomalies(log_events)
            anomalies.extend(temporal_anomalies)
            
            # Frequency-based anomaly detection
            frequency_anomalies = self._detect_frequency_anomalies(log_events)
            anomalies.extend(frequency_anomalies)
            
            # ML-based anomaly detection
            ml_anomalies = self._detect_ml_anomalies(log_events)
            anomalies.extend(ml_anomalies)
            
            # Calculate overall confidence
            overall_confidence = self._calculate_anomaly_confidence(anomalies, len(log_events))
            
            processing_time = time.time() - start_time
            
            return AnalysisResult(
                module_name=self.module_name,
                confidence=overall_confidence,
                data={
                    'anomalies': anomalies,
                    'summary': {
                        'total_anomalies': len(anomalies),
                        'high_confidence_anomalies': len([a for a in anomalies if a['confidence'] > 0.8]),
                        'anomaly_types': list(set(a['type'] for a in anomalies)),
                        'anomaly_rate': len(anomalies) / len(log_events) if log_events else 0
                    }
                },
                processing_time=processing_time
            )
            
        except Exception as e:
            return AnalysisResult(
                module_name=self.module_name,
                confidence=0.0,
                data={},
                processing_time=time.time() - start_time,
                error=str(e)
            )
    
    def _detect_statistical_anomalies(self, log_events: List[LogEvent]) -> List[Dict[str, Any]]:
        """Detect statistical anomalies in log patterns."""
        anomalies = []
        
        # Analyze message length distribution
        message_lengths = [len(event.message) for event in log_events]
        length_anomalies = self._detect_outliers(
            message_lengths, 
            'message_length',
            'Unusually long/short log messages detected'
        )
        anomalies.extend(length_anomalies)
        
        # Analyze log level distribution
        level_counts = Counter(event.level for event in log_events)
        total_events = len(log_events)
        
        # Detect unusual error rates
        error_levels = ['ERROR', 'CRITICAL', 'ALERT', 'EMERGENCY']
        error_count = sum(level_counts.get(level, 0) for level in error_levels)
        error_rate = error_count / total_events if total_events > 0 else 0
        
        if error_rate > 0.2:  # More than 20% errors
            confidence = min(0.9, error_rate * 2)
            anomaly = {
                'type': 'high_error_rate',
                'confidence': confidence,
                'severity': self.get_severity_level(confidence),
                'description': f'High error rate detected: {error_rate*100:.1f}%',
                'error_rate': error_rate,
                'error_count': error_count,
                'total_events': total_events
            }
            anomalies.append(anomaly)
        
        return anomalies
    
    def _detect_temporal_anomalies(self, log_events: List[LogEvent]) -> List[Dict[str, Any]]:
        """Detect temporal anomalies in log event patterns."""
        anomalies = []
        
        if len(log_events) < 10:  # Need sufficient data
            return anomalies
        
        # Group events by time windows
        time_windows = defaultdict(list)
        
        for event in log_events:
            # Round to time window
            window = event.timestamp.replace(
                minute=(event.timestamp.minute // self.time_window_minutes) * self.time_window_minutes,
                second=0,
                microsecond=0
            )
            time_windows[window].append(event)
        
        # Analyze event count per time window
        window_counts = [len(events) for events in time_windows.values()]
        
        if len(window_counts) >= 3:  # Need multiple windows for comparison
            outlier_windows = self._detect_outliers(
                window_counts,
                'event_volume',
                'Unusual event volume in time window'
            )
            
            # Map back to time windows
            sorted_windows = sorted(time_windows.keys())
            for i, outlier in enumerate(outlier_windows):
                if i < len(sorted_windows):
                    window_time = sorted_windows[i]
                    outlier['timeframe'] = window_time.strftime('%H:%M')
                    outlier['window_size_minutes'] = self.time_window_minutes
                    anomalies.append(outlier)
        
        return anomalies
    
    def _detect_frequency_anomalies(self, log_events: List[LogEvent]) -> List[Dict[str, Any]]:
        """Detect frequency-based anomalies."""
        anomalies = []
        
        # Analyze source frequency
        source_counts = Counter(event.source for event in log_events)
        source_frequencies = list(source_counts.values())
        
        if len(source_frequencies) > 1:
            source_anomalies = self._detect_outliers(
                source_frequencies,
                'source_frequency',
                'Unusual source activity frequency'
            )
            
            # Add source details
            for anomaly in source_anomalies:
                # Find which source corresponds to this anomaly
                sorted_sources = sorted(source_counts.items(), key=lambda x: x[1], reverse=True)
                if sorted_sources:
                    anomaly['source'] = sorted_sources[0][0]  # Most frequent source
                anomalies.extend(source_anomalies)
        
        # Analyze host frequency (if available)
        host_counts = Counter(event.host for event in log_events if event.host)
        if len(host_counts) > 1:
            host_frequencies = list(host_counts.values())
            host_anomalies = self._detect_outliers(
                host_frequencies,
                'host_frequency',
                'Unusual host activity frequency'
            )
            anomalies.extend(host_anomalies)
        
        return anomalies
    
    def _detect_ml_anomalies(self, log_events: List[LogEvent]) -> List[Dict[str, Any]]:
        """Detect anomalies using machine learning (Isolation Forest)."""
        anomalies = []
        
        if len(log_events) < 20:  # Need sufficient data for ML
            return anomalies
        
        try:
            # Feature extraction
            features = self._extract_ml_features(log_events)
            
            if len(features) == 0:
                return anomalies
            
            # Standardize features
            scaler = StandardScaler()
            features_scaled = scaler.fit_transform(features)
            
            # Apply Isolation Forest
            iso_forest = IsolationForest(
                contamination=self.contamination_rate,
                random_state=42,
                n_estimators=100
            )
            
            anomaly_labels = iso_forest.fit_predict(features_scaled)
            anomaly_scores = iso_forest.decision_function(features_scaled)
            
            # Process results
            for i, (label, score) in enumerate(zip(anomaly_labels, anomaly_scores)):
                if label == -1:  # Anomaly detected
                    # Convert isolation forest score to confidence
                    # Scores are typically between -0.5 and 0.5, with lower being more anomalous
                    confidence = max(0.0, min(1.0, (-score + 0.5) * 2))
                    
                    event = log_events[i]
                    anomaly = {
                        'type': 'ml_behavioral_anomaly',
                        'confidence': confidence,
                        'severity': self.get_severity_level(confidence),
                        'description': f'ML-detected behavioral anomaly in event from {event.source}',
                        'event_timestamp': event.timestamp.isoformat(),
                        'event_source': event.source,
                        'event_host': event.host,
                        'anomaly_score': float(score),
                        'features_analyzed': ['message_length', 'timestamp_features', 'categorical_features']
                    }
                    anomalies.append(anomaly)
            
        except Exception as e:
            # ML analysis failed, but don't fail the entire analysis
            print(f"ML anomaly detection failed: {e}")
        
        return anomalies
    
    def _extract_ml_features(self, log_events: List[LogEvent]) -> List[List[float]]:
        """Extract numerical features for ML anomaly detection."""
        features = []
        
        # Get baseline timestamp for relative calculations
        if not log_events:
            return features
        
        base_timestamp = min(event.timestamp for event in log_events)
        
        for event in log_events:
            feature_vector = []
            
            # Temporal features
            time_since_base = (event.timestamp - base_timestamp).total_seconds()
            feature_vector.append(time_since_base)
            feature_vector.append(event.timestamp.hour)
            feature_vector.append(event.timestamp.minute)
            feature_vector.append(event.timestamp.weekday())
            
            # Message features
            feature_vector.append(len(event.message))
            feature_vector.append(event.message.count(' '))  # Word count approximation
            feature_vector.append(event.message.count('.'))  # Sentence count approximation
            
            # Categorical features (one-hot encoded)
            level_mapping = {'DEBUG': 0, 'INFO': 1, 'WARNING': 2, 'ERROR': 3, 'CRITICAL': 4}
            feature_vector.append(level_mapping.get(event.level.upper(), 1))
            
            # Source features (hash-based encoding for categorical data)
            source_hash = hash(event.source) % 1000  # Simple hash encoding
            feature_vector.append(source_hash)
            
            # Host features
            host_hash = hash(event.host or 'unknown') % 1000
            feature_vector.append(host_hash)
            
            features.append(feature_vector)
        
        return features
    
    def _detect_outliers(self, 
                        values: List[float], 
                        anomaly_type: str, 
                        description: str) -> List[Dict[str, Any]]:
        """Detect statistical outliers using IQR method."""
        if len(values) < 5:  # Need sufficient data
            return []
        
        # Calculate quartiles and IQR
        q1 = np.percentile(values, 25)
        q3 = np.percentile(values, 75)
        iqr = q3 - q1
        
        # Define outlier bounds
        lower_bound = q1 - 1.5 * iqr
        upper_bound = q3 + 1.5 * iqr
        
        outliers = []
        mean_value = np.mean(values)
        
        for i, value in enumerate(values):
            if value < lower_bound or value > upper_bound:
                # Calculate confidence based on how far outside bounds
                if value < lower_bound:
                    deviation = (lower_bound - value) / (mean_value or 1)
                else:
                    deviation = (value - upper_bound) / (mean_value or 1)
                
                confidence = min(0.9, 0.5 + deviation * 0.2)
                
                outlier = {
                    'type': anomaly_type,
                    'confidence': confidence,
                    'severity': self.get_severity_level(confidence),
                    'description': description,
                    'value': float(value),
                    'expected_range': [float(lower_bound), float(upper_bound)],
                    'deviation_factor': float(deviation)
                }
                outliers.append(outlier)
        
        return outliers
    
    def _calculate_anomaly_confidence(self, 
                                    anomalies: List[Dict[str, Any]], 
                                    total_events: int) -> float:
        """Calculate overall confidence for anomaly analysis."""
        if not anomalies:
            return 0.3  # Low confidence when no anomalies detected
        
        # Use ensemble scoring from individual anomaly confidences
        anomaly_scores = [a['confidence'] for a in anomalies]
        ensemble_confidence = self.confidence_scorer.ensemble_score(anomaly_scores)
        
        # Apply context adjustments
        context = {
            'evidence_count': len(anomalies),
            'event_count': total_events,
            'temporal_consistency': len(anomalies) > 2
        }
        
        return self.confidence_scorer.calibrate_score(ensemble_confidence, context)
"""Security detection analyzer module."""

import time
import re
from typing import List, Dict, Any, Set
from collections import defaultdict, Counter
from datetime import datetime, timedelta

from .base import BaseAnalyzer, AnalysisResult
from ...parsers.base import LogEvent
from ..confidence import ConfidenceScorer


class DetectionAnalyzer(BaseAnalyzer):
    """Analyzer for security detection patterns and threats."""
    
    def __init__(self):
        """Initialize detection analyzer."""
        super().__init__()
        self.confidence_scorer = ConfidenceScorer()
        
        # Security patterns to detect
        self.threat_patterns = {
            'lateral_movement': {
                'patterns': [
                    r'(smb|rdp|ssh|winrm).*connection.*failed',
                    r'(net use|psexec|wmic).*remote',
                    r'authentication.*failure.*multiple'
                ],
                'events': ['4624', '4625', '4648', '4656'],
                'severity': 0.8
            },
            'privilege_escalation': {
                'patterns': [
                    r'(runas|sudo|su|elevation).*privilege',
                    r'token.*manipulation',
                    r'uac.*bypass'
                ],
                'events': ['4672', '4648', '4688'],
                'severity': 0.9
            },
            'data_exfiltration': {
                'patterns': [
                    r'(ftp|scp|curl|wget).*external',
                    r'(copy|xcopy|robocopy).*suspicious',
                    r'compression.*archive.*large'
                ],
                'events': ['4663', '5156'],
                'severity': 0.85
            },
            'malware_execution': {
                'patterns': [
                    r'(powershell|cmd).*encoded.*command',
                    r'suspicious.*process.*creation',
                    r'(rundll32|regsvr32).*unusual'
                ],
                'events': ['4688', '4689'],
                'severity': 0.95
            },
            'reconnaissance': {
                'patterns': [
                    r'(nmap|masscan|portscan)',
                    r'(whoami|net user|net group)',
                    r'(ipconfig|ifconfig|netstat)'
                ],
                'events': ['4624', '4648'],
                'severity': 0.6
            }
        }
    
    async def analyze(self, 
                     log_events: List[LogEvent], 
                     project_config: Dict[str, Any]) -> AnalysisResult:
        """Analyze log events for security detection patterns."""
        start_time = time.time()
        
        try:
            detections = []
            insights = []
            
            # Group events by type and time
            grouped_events = self._group_events(log_events)
            
            # Detect threat patterns
            pattern_detections = self._detect_patterns(log_events)
            detections.extend(pattern_detections)
            
            # Detect behavioral anomalies
            behavior_detections = self._detect_behavioral_anomalies(grouped_events)
            detections.extend(behavior_detections)
            
            # Generate insights
            insights = self._generate_insights(log_events, detections)
            
            # Calculate overall confidence
            overall_confidence = self._calculate_overall_confidence(detections, len(log_events))
            
            processing_time = time.time() - start_time
            
            return AnalysisResult(
                module_name=self.module_name,
                confidence=overall_confidence,
                data={
                    'detections': detections,
                    'insights': insights,
                    'event_summary': {
                        'total_events': len(log_events),
                        'unique_sources': len(set(event.source for event in log_events)),
                        'unique_hosts': len(set(event.host for event in log_events if event.host)),
                        'time_range': self._get_time_range(log_events)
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
    
    def _group_events(self, log_events: List[LogEvent]) -> Dict[str, List[LogEvent]]:
        """Group events by various criteria for analysis."""
        grouped = {
            'by_source': defaultdict(list),
            'by_host': defaultdict(list),
            'by_user': defaultdict(list),
            'by_level': defaultdict(list)
        }
        
        for event in log_events:
            grouped['by_source'][event.source].append(event)
            if event.host:
                grouped['by_host'][event.host].append(event)
            if event.user:
                grouped['by_user'][event.user].append(event)
            grouped['by_level'][event.level].append(event)
        
        return grouped
    
    def _detect_patterns(self, log_events: List[LogEvent]) -> List[Dict[str, Any]]:
        """Detect security threat patterns in log events."""
        detections = []
        
        for threat_type, config in self.threat_patterns.items():
            matches = []
            
            for event in log_events:
                # Check message patterns
                for pattern in config['patterns']:
                    if re.search(pattern, event.message, re.IGNORECASE):
                        matches.append(event)
                        break
                
                # Check event IDs if available
                event_id = str(event.raw_data.get('event_id', ''))
                if event_id in config['events']:
                    matches.append(event)
            
            if matches:
                # Calculate confidence based on matches
                confidence = self.confidence_scorer.pattern_match_confidence(
                    len(matches), 
                    len(log_events),
                    config['severity']
                )
                
                # Extract affected hosts and users
                affected_hosts = list(set(event.host for event in matches if event.host))
                affected_users = list(set(event.user for event in matches if event.user))
                
                detection = {
                    'id': f'det_{threat_type}_{int(time.time())}',
                    'type': threat_type,
                    'confidence': confidence,
                    'severity': self.get_severity_level(confidence),
                    'description': f'Potential {threat_type.replace("_", " ")} activity detected',
                    'match_count': len(matches),
                    'affected_hosts': affected_hosts,
                    'affected_users': affected_users,
                    'evidence': [
                        {
                            'timestamp': event.timestamp.isoformat(),
                            'host': event.host,
                            'message': event.message[:200]
                        }
                        for event in matches[:5]  # Limit evidence samples
                    ],
                    'mitre_techniques': self._map_to_mitre(threat_type)
                }
                
                detections.append(detection)
        
        return detections
    
    def _detect_behavioral_anomalies(self, grouped_events: Dict[str, List[LogEvent]]) -> List[Dict[str, Any]]:
        """Detect behavioral anomalies in event patterns."""
        detections = []
        
        # Detect unusual authentication patterns
        auth_anomalies = self._detect_auth_anomalies(grouped_events['by_user'])
        detections.extend(auth_anomalies)
        
        # Detect unusual host activity
        host_anomalies = self._detect_host_anomalies(grouped_events['by_host'])
        detections.extend(host_anomalies)
        
        return detections
    
    def _detect_auth_anomalies(self, events_by_user: Dict[str, List[LogEvent]]) -> List[Dict[str, Any]]:
        """Detect authentication anomalies."""
        anomalies = []
        
        for user, events in events_by_user.items():
            if len(events) < 3:  # Skip users with too few events
                continue
            
            # Check for rapid login attempts
            login_events = [e for e in events if 'login' in e.message.lower() or 'logon' in e.message.lower()]
            
            if len(login_events) >= 5:
                # Check time distribution
                times = [event.timestamp for event in login_events]
                times.sort()
                
                rapid_attempts = 0
                for i in range(1, len(times)):
                    if (times[i] - times[i-1]).total_seconds() < 60:  # Less than 1 minute apart
                        rapid_attempts += 1
                
                if rapid_attempts >= 3:
                    confidence = min(0.9, 0.5 + (rapid_attempts * 0.1))
                    
                    anomaly = {
                        'id': f'auth_anomaly_{user}_{int(time.time())}',
                        'type': 'authentication_anomaly',
                        'confidence': confidence,
                        'severity': self.get_severity_level(confidence),
                        'description': f'Rapid authentication attempts detected for user {user}',
                        'affected_users': [user],
                        'event_count': len(login_events),
                        'rapid_attempts': rapid_attempts,
                        'mitre_techniques': ['T1110']  # Brute Force
                    }
                    anomalies.append(anomaly)
        
        return anomalies
    
    def _detect_host_anomalies(self, events_by_host: Dict[str, List[LogEvent]]) -> List[Dict[str, Any]]:
        """Detect host-based anomalies."""
        anomalies = []
        
        # Calculate average events per host
        event_counts = [len(events) for events in events_by_host.values()]
        if not event_counts:
            return anomalies
        
        mean_count = sum(event_counts) / len(event_counts)
        
        # Detect hosts with unusually high activity
        for host, events in events_by_host.items():
            if len(events) > mean_count * 3:  # 3x average
                confidence = min(0.8, 0.4 + (len(events) / mean_count * 0.1))
                
                anomaly = {
                    'id': f'host_anomaly_{host}_{int(time.time())}',
                    'type': 'unusual_host_activity',
                    'confidence': confidence,
                    'severity': self.get_severity_level(confidence),
                    'description': f'Unusually high activity detected on host {host}',
                    'affected_hosts': [host],
                    'event_count': len(events),
                    'baseline_average': round(mean_count, 1)
                }
                anomalies.append(anomaly)
        
        return anomalies
    
    def _generate_insights(self, log_events: List[LogEvent], detections: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Generate analytical insights from log events and detections."""
        insights = []
        
        # User activity insights
        user_activity = Counter(event.user for event in log_events if event.user)
        if user_activity:
            top_user, top_count = user_activity.most_common(1)[0]
            
            insight = {
                'id': f'insight_user_activity_{int(time.time())}',
                'category': 'user_activity',
                'confidence': 0.7,
                'severity': 'indeterminate',
                'title': 'User Activity Analysis',
                'description': f'User {top_user} generated {top_count} events ({top_count/len(log_events)*100:.1f}% of total)',
                'recommendations': [
                    'Review user activity patterns for anomalies',
                    'Validate if high activity is expected for this user role'
                ]
            }
            insights.append(insight)
        
        # Error pattern insights
        error_events = [e for e in log_events if e.level.upper() in ['ERROR', 'CRITICAL', 'ALERT']]
        if error_events:
            error_rate = len(error_events) / len(log_events)
            confidence = min(0.9, error_rate * 2)  # Higher error rate = higher confidence
            
            insight = {
                'id': f'insight_error_rate_{int(time.time())}',
                'category': 'system_health',
                'confidence': confidence,
                'severity': self.get_severity_level(confidence),
                'title': 'Error Rate Analysis',
                'description': f'Error rate: {error_rate*100:.1f}% ({len(error_events)}/{len(log_events)} events)',
                'recommendations': [
                    'Investigate root cause of errors',
                    'Check system health and performance metrics'
                ]
            }
            insights.append(insight)
        
        return insights
    
    def _calculate_overall_confidence(self, detections: List[Dict[str, Any]], total_events: int) -> float:
        """Calculate overall confidence for the detection analysis."""
        if not detections:
            return 0.3  # Low confidence when no detections found
        
        # Use ensemble scoring from individual detection confidences
        detection_scores = [d['confidence'] for d in detections]
        
        # Weight scores by detection severity
        weights = []
        for detection in detections:
            severity = detection.get('severity', 'indeterminate')
            weight = {
                'malicious': 1.0,
                'suspicious': 0.8,
                'indeterminate': 0.5,
                'benign': 0.2
            }.get(severity, 0.5)
            weights.append(weight)
        
        ensemble_confidence = self.confidence_scorer.ensemble_score(detection_scores, weights)
        
        # Apply context adjustments
        context = {
            'evidence_count': len(detections),
            'event_count': total_events,
            'temporal_consistency': len(detections) > 1
        }
        
        return self.confidence_scorer.calibrate_score(ensemble_confidence, context)
    
    def _get_time_range(self, log_events: List[LogEvent]) -> Dict[str, str]:
        """Get time range of log events."""
        if not log_events:
            return {}
        
        timestamps = [event.timestamp for event in log_events]
        return {
            'start': min(timestamps).isoformat(),
            'end': max(timestamps).isoformat(),
            'duration_minutes': (max(timestamps) - min(timestamps)).total_seconds() / 60
        }
    
    def _map_to_mitre(self, threat_type: str) -> List[str]:
        """Map threat types to MITRE ATT&CK techniques."""
        mitre_mapping = {
            'lateral_movement': ['T1021', 'T1135'],
            'privilege_escalation': ['T1548', 'T1055'],
            'data_exfiltration': ['T1041', 'T1048'],
            'malware_execution': ['T1059', 'T1218'],
            'reconnaissance': ['T1087', 'T1016']
        }
        return mitre_mapping.get(threat_type, [])
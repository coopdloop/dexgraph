"""MITRE ATT&CK gap analysis module."""

import time
from typing import List, Dict, Any, Set
from collections import defaultdict

from .base import BaseAnalyzer, AnalysisResult
from ...parsers.base import LogEvent
from ..confidence import ConfidenceScorer


class MitreAnalyzer(BaseAnalyzer):
    """Analyzer for MITRE ATT&CK coverage gaps."""
    
    def __init__(self):
        """Initialize MITRE analyzer."""
        super().__init__()
        self.confidence_scorer = ConfidenceScorer()
        
        # MITRE ATT&CK technique mappings by environment
        self.environment_techniques = {
            'windows_enterprise': {
                'tactics': {
                    'initial_access': ['T1078', 'T1133', 'T1566'],
                    'execution': ['T1059', 'T1053', 'T1203'],
                    'persistence': ['T1053', 'T1547', 'T1078'],
                    'privilege_escalation': ['T1548', 'T1055', 'T1134'],
                    'defense_evasion': ['T1055', 'T1218', 'T1036'],
                    'credential_access': ['T1003', 'T1110', 'T1558'],
                    'discovery': ['T1087', 'T1082', 'T1135'],
                    'lateral_movement': ['T1021', 'T1563', 'T1210'],
                    'collection': ['T1005', 'T1039', 'T1115'],
                    'exfiltration': ['T1041', 'T1048', 'T1052'],
                    'impact': ['T1486', 'T1490', 'T1499']
                }
            },
            'linux_server': {
                'tactics': {
                    'initial_access': ['T1078', 'T1190', 'T1133'],
                    'execution': ['T1059', 'T1053', 'T1068'],
                    'persistence': ['T1053', 'T1078', 'T1136'],
                    'privilege_escalation': ['T1068', 'T1548', 'T1134'],
                    'defense_evasion': ['T1055', 'T1140', 'T1036'],
                    'credential_access': ['T1003', 'T1110', 'T1212'],
                    'discovery': ['T1087', 'T1082', 'T1057'],
                    'lateral_movement': ['T1021', 'T1563', 'T1210'],
                    'collection': ['T1005', 'T1039', 'T1025'],
                    'exfiltration': ['T1041', 'T1048', 'T1020'],
                    'impact': ['T1486', 'T1490', 'T1499']
                }
            },
            'cloud_environment': {
                'tactics': {
                    'initial_access': ['T1078', 'T1190', 'T1566'],
                    'execution': ['T1059', 'T1648', 'T1610'],
                    'persistence': ['T1078', 'T1136', 'T1525'],
                    'privilege_escalation': ['T1548', 'T1134', 'T1068'],
                    'defense_evasion': ['T1036', 'T1562', 'T1578'],
                    'credential_access': ['T1552', 'T1110', 'T1606'],
                    'discovery': ['T1580', 'T1526', 'T1613'],
                    'lateral_movement': ['T1021', 'T1550', 'T1563'],
                    'collection': ['T1530', 'T1039', 'T1213'],
                    'exfiltration': ['T1041', 'T1537', 'T1052'],
                    'impact': ['T1486', 'T1499', 'T1565']
                }
            }
        }
        
        # Technique detection patterns
        self.technique_patterns = {
            'T1078': {  # Valid Accounts
                'name': 'Valid Accounts',
                'tactic': 'Initial Access',
                'patterns': ['login', 'logon', 'authentication', 'credential'],
                'event_types': ['authentication', 'logon']
            },
            'T1059': {  # Command and Scripting Interpreter
                'name': 'Command and Scripting Interpreter',
                'tactic': 'Execution',
                'patterns': ['cmd', 'powershell', 'bash', 'shell', 'script'],
                'event_types': ['process_creation', 'command_execution']
            },
            'T1003': {  # OS Credential Dumping
                'name': 'OS Credential Dumping',
                'tactic': 'Credential Access',
                'patterns': ['lsass', 'sam', 'credential', 'dump', 'mimikatz'],
                'event_types': ['process_access', 'file_access']
            },
            'T1021': {  # Remote Services
                'name': 'Remote Services',
                'tactic': 'Lateral Movement',
                'patterns': ['rdp', 'ssh', 'smb', 'remote', 'psexec'],
                'event_types': ['network_connection', 'logon']
            },
            'T1055': {  # Process Injection
                'name': 'Process Injection',
                'tactic': 'Defense Evasion',
                'patterns': ['injection', 'hollowing', 'dll', 'thread'],
                'event_types': ['process_access', 'image_load']
            },
            'T1110': {  # Brute Force
                'name': 'Brute Force',
                'tactic': 'Credential Access',
                'patterns': ['failed', 'login', 'authentication', 'brute', 'password'],
                'event_types': ['authentication_failure', 'account_lockout']
            },
            'T1135': {  # Network Share Discovery
                'name': 'Network Share Discovery',
                'tactic': 'Discovery',
                'patterns': ['share', 'net use', 'smb', 'discovery'],
                'event_types': ['network_connection', 'file_access']
            },
            'T1486': {  # Data Encrypted for Impact
                'name': 'Data Encrypted for Impact',
                'tactic': 'Impact',
                'patterns': ['encrypt', 'ransom', 'crypto', 'cipher'],
                'event_types': ['file_modification', 'process_creation']
            },
            'T1548': {  # Abuse Elevation Control Mechanism
                'name': 'Abuse Elevation Control Mechanism',
                'tactic': 'Privilege Escalation',
                'patterns': ['uac', 'privilege', 'elevation', 'bypass'],
                'event_types': ['process_creation', 'token_elevation']
            },
            'T1087': {  # Account Discovery
                'name': 'Account Discovery',
                'tactic': 'Discovery',
                'patterns': ['whoami', 'net user', 'query user', 'account'],
                'event_types': ['process_creation', 'command_execution']
            }
        }
    
    async def analyze(self, 
                     log_events: List[LogEvent], 
                     project_config: Dict[str, Any]) -> AnalysisResult:
        """Analyze MITRE ATT&CK coverage gaps."""
        start_time = time.time()
        
        try:
            # Determine environment type from project config
            environment = project_config.get('mitre_environment', {})
            env_type = environment.get('type', 'windows_enterprise')
            
            # Get relevant techniques for environment
            relevant_techniques = self._get_relevant_techniques(env_type, environment)
            
            # Detect covered techniques from log events
            covered_techniques = self._detect_covered_techniques(log_events)
            
            # Identify gaps
            mitre_gaps = self._identify_mitre_gaps(relevant_techniques, covered_techniques)
            
            # Assess coverage quality
            coverage_assessment = self._assess_coverage_quality(covered_techniques, log_events)
            
            # Calculate overall confidence
            overall_confidence = self._calculate_mitre_confidence(mitre_gaps, covered_techniques)
            
            processing_time = time.time() - start_time
            
            return AnalysisResult(
                module_name=self.module_name,
                confidence=overall_confidence,
                data={
                    'mitre_gaps': mitre_gaps,
                    'covered_techniques': covered_techniques,
                    'coverage_assessment': coverage_assessment,
                    'environment_info': {
                        'type': env_type,
                        'relevant_techniques_count': len(relevant_techniques),
                        'covered_techniques_count': len(covered_techniques),
                        'coverage_percentage': (len(covered_techniques) / len(relevant_techniques) * 100) if relevant_techniques else 0
                    }
                },
                processing_time=processing_time
            )
            
        except Exception as e:
            print(f"MITRE analyzer error: {str(e)}")
            import traceback
            traceback.print_exc()
            return AnalysisResult(
                module_name=self.module_name,
                confidence=0.0,
                data={},
                processing_time=time.time() - start_time,
                error=str(e)
            )
    
    def _get_relevant_techniques(self, env_type: str, environment_config: Dict[str, Any]) -> Set[str]:
        """Get relevant MITRE techniques for the environment."""
        # Start with predefined techniques for environment type
        env_techniques = self.environment_techniques.get(env_type, {})
        relevant = set()
        
        for tactic, techniques in env_techniques.get('tactics', {}).items():
            relevant.update(techniques)
        
        # Add custom techniques from environment config
        custom_techniques = environment_config.get('additional_techniques', [])
        relevant.update(custom_techniques)
        
        # Remove excluded techniques
        excluded_techniques = environment_config.get('excluded_techniques', [])
        relevant -= set(excluded_techniques)
        
        return relevant
    
    def _detect_covered_techniques(self, log_events: List[LogEvent]) -> List[Dict[str, Any]]:
        """Detect which MITRE techniques are covered by log events."""
        covered = []
        
        # Combine all log messages for pattern matching
        all_messages = ' '.join(event.message.lower() for event in log_events)
        
        for technique_id, config in self.technique_patterns.items():
            matches = []
            pattern_matches = 0
            
            # Check for pattern matches
            for pattern in config['patterns']:
                if pattern.lower() in all_messages:
                    pattern_matches += 1
                    # Find specific events that match
                    for event in log_events:
                        if pattern.lower() in event.message.lower():
                            matches.append({
                                'timestamp': event.timestamp.isoformat(),
                                'source': event.source,
                                'host': event.host,
                                'pattern': pattern,
                                'message_snippet': event.message[:100]
                            })
            
            if pattern_matches > 0:
                # Calculate coverage confidence
                coverage_ratio = pattern_matches / len(config['patterns'])
                confidence = min(0.9, 0.3 + (coverage_ratio * 0.6))
                
                technique_coverage = {
                    'technique_id': technique_id,
                    'technique_name': config['name'],
                    'tactic': config['tactic'],
                    'confidence': confidence,
                    'coverage_quality': self.get_severity_level(confidence),
                    'pattern_matches': pattern_matches,
                    'total_patterns': len(config['patterns']),
                    'coverage_ratio': coverage_ratio,
                    'evidence_count': len(matches),
                    'sample_evidence': matches[:3]  # Limit sample size
                }
                covered.append(technique_coverage)
        
        return covered
    
    def _identify_mitre_gaps(self, 
                           relevant_techniques: Set[str], 
                           covered_techniques: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Identify gaps in MITRE ATT&CK coverage."""
        gaps = []
        
        covered_ids = set(tech['technique_id'] for tech in covered_techniques)
        missing_techniques = relevant_techniques - covered_ids
        
        for technique_id in missing_techniques:
            if technique_id in self.technique_patterns:
                config = self.technique_patterns[technique_id]
                
                # Assess gap severity based on technique importance
                importance = self._assess_technique_importance(technique_id, config['tactic'])
                confidence = importance * 0.8  # High confidence for important missing techniques
                
                gap = {
                    'technique_id': technique_id,
                    'technique_name': config['name'],
                    'tactic': config['tactic'],
                    'coverage_status': 'missing',
                    'confidence': confidence,
                    'severity': self.get_severity_level(confidence),
                    'missing_detection': f'No evidence of {config["name"]} monitoring',
                    'expected_patterns': config['patterns'],
                    'expected_event_types': config['event_types'],
                    'priority': self._calculate_priority(technique_id, config['tactic']),
                    'recommendation': f'Implement logging for {config["name"]} ({technique_id}) activities'
                }
                gaps.append(gap)
        
        # Check for partial coverage (low confidence techniques)
        for technique in covered_techniques:
            if technique['confidence'] < 0.5:
                gap = {
                    'technique_id': technique['technique_id'],
                    'technique_name': technique['technique_name'],
                    'tactic': technique['tactic'],
                    'coverage_status': 'partial',
                    'confidence': 0.7,  # Moderate confidence for partial coverage
                    'severity': 'suspicious',
                    'missing_detection': f'Incomplete coverage for {technique["technique_name"]}',
                    'current_coverage_ratio': technique['coverage_ratio'],
                    'priority': 'medium',
                    'recommendation': f'Improve logging coverage for {technique["technique_name"]} activities'
                }
                gaps.append(gap)
        
        return gaps
    
    def _assess_coverage_quality(self, 
                               covered_techniques: List[Dict[str, Any]], 
                               log_events: List[LogEvent]) -> Dict[str, Any]:
        """Assess the quality of MITRE technique coverage."""
        if not covered_techniques:
            return {
                'overall_quality': 'poor',
                'quality_score': 0.1,
                'recommendations': ['Implement basic security logging for MITRE technique detection']
            }
        
        # Calculate quality metrics
        avg_confidence = sum(tech['confidence'] for tech in covered_techniques) / len(covered_techniques)
        high_quality_count = len([tech for tech in covered_techniques if tech['confidence'] > 0.7])
        
        # Quality assessment
        quality_score = (avg_confidence + (high_quality_count / len(covered_techniques))) / 2
        
        if quality_score >= 0.8:
            quality_level = 'excellent'
        elif quality_score >= 0.6:
            quality_level = 'good'
        elif quality_score >= 0.4:
            quality_level = 'fair'
        else:
            quality_level = 'poor'
        
        # Generate recommendations
        recommendations = []
        if avg_confidence < 0.6:
            recommendations.append('Improve log detail and coverage for better technique detection')
        if high_quality_count < len(covered_techniques) * 0.5:
            recommendations.append('Enhance logging for techniques with low detection confidence')
        
        return {
            'overall_quality': quality_level,
            'quality_score': round(quality_score, 2),
            'average_confidence': round(avg_confidence, 2),
            'high_quality_techniques': high_quality_count,
            'total_covered_techniques': len(covered_techniques),
            'recommendations': recommendations
        }
    
    def _assess_technique_importance(self, technique_id: str, tactic: str) -> float:
        """Assess the importance of a MITRE technique."""
        # Critical techniques that should always be monitored
        critical_techniques = [
            'T1078',  # Valid Accounts
            'T1003',  # OS Credential Dumping
            'T1486',  # Data Encrypted for Impact
            'T1021',  # Remote Services
            'T1110'   # Brute Force
        ]
        
        # High importance tactics
        high_importance_tactics = [
            'Initial Access', 'Credential Access', 'Impact', 'Lateral Movement'
        ]
        
        if technique_id in critical_techniques:
            return 0.95
        elif tactic in high_importance_tactics:
            return 0.8
        else:
            return 0.6
    
    def _calculate_priority(self, technique_id: str, tactic: str) -> str:
        """Calculate priority for addressing technique gaps."""
        importance = self._assess_technique_importance(technique_id, tactic)
        
        if importance >= 0.9:
            return 'critical'
        elif importance >= 0.8:
            return 'high'
        elif importance >= 0.6:
            return 'medium'
        else:
            return 'low'
    
    def _calculate_mitre_confidence(self, 
                                  gaps: List[Dict[str, Any]], 
                                  covered_techniques: List[Dict[str, Any]]) -> float:
        """Calculate overall confidence for MITRE analysis."""
        if not gaps and not covered_techniques:
            return 0.3  # Low confidence with no data
        
        # High confidence when gaps are identified (analysis working)
        if gaps:
            gap_scores = [gap['confidence'] for gap in gaps]
            gap_confidence = self.confidence_scorer.ensemble_score(gap_scores)
        else:
            gap_confidence = 0.5
        
        # Moderate confidence from coverage detection
        if covered_techniques:
            coverage_scores = [tech['confidence'] for tech in covered_techniques]
            coverage_confidence = self.confidence_scorer.ensemble_score(coverage_scores)
        else:
            coverage_confidence = 0.3
        
        # Weighted combination
        overall_confidence = (gap_confidence * 0.6) + (coverage_confidence * 0.4)
        
        return overall_confidence
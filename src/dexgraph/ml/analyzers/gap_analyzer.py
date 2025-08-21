"""Logging coverage gap analyzer module."""

import time
from typing import List, Dict, Any, Set, Optional
from collections import defaultdict, Counter

from .base import BaseAnalyzer, AnalysisResult
from ...parsers.base import LogEvent
from ..confidence import ConfidenceScorer
from ...core.database import db


class GapAnalyzer(BaseAnalyzer):
    """Analyzer for identifying logging coverage gaps."""
    
    def __init__(self):
        """Initialize gap analyzer."""
        super().__init__()
        self.confidence_scorer = ConfidenceScorer()
        
        # Expected log sources for comprehensive security coverage
        self.expected_sources = {
            'network': {
                'description': 'Network security devices',
                'sources': ['firewall', 'ids', 'ips', 'proxy', 'dns'],
                'importance': 0.9
            },
            'authentication': {
                'description': 'Authentication and identity systems',
                'sources': ['active_directory', 'ldap', 'sso', 'auth_server'],
                'importance': 0.95
            },
            'endpoint': {
                'description': 'Endpoint security and monitoring',
                'sources': ['antivirus', 'edr', 'endpoint_agent', 'sysmon'],
                'importance': 0.85
            },
            'application': {
                'description': 'Application and web server logs',
                'sources': ['web_server', 'app_server', 'database', 'api_gateway'],
                'importance': 0.8
            },
            'infrastructure': {
                'description': 'Infrastructure and system logs',
                'sources': ['syslog', 'system', 'kernel', 'hardware'],
                'importance': 0.7
            },
            'cloud': {
                'description': 'Cloud platform and service logs',
                'sources': ['aws_cloudtrail', 'azure_activity', 'gcp_audit', 'cloud_security'],
                'importance': 0.8
            }
        }
        
        # Critical security events that should be logged
        self.critical_events = {
            'authentication_events': {
                'description': 'User authentication activities',
                'indicators': ['login', 'logon', 'authentication', 'credential'],
                'importance': 0.95
            },
            'privilege_events': {
                'description': 'Privilege escalation and changes',
                'indicators': ['privilege', 'elevation', 'sudo', 'runas', 'admin'],
                'importance': 0.9
            },
            'file_access': {
                'description': 'File and data access events',
                'indicators': ['file_access', 'read', 'write', 'delete', 'modify'],
                'importance': 0.8
            },
            'network_events': {
                'description': 'Network connection and traffic events',
                'indicators': ['connection', 'network', 'traffic', 'flow'],
                'importance': 0.85
            },
            'process_events': {
                'description': 'Process creation and execution',
                'indicators': ['process', 'execution', 'command', 'shell'],
                'importance': 0.9
            },
            'security_events': {
                'description': 'Security alerts and violations',
                'indicators': ['alert', 'violation', 'threat', 'malware', 'suspicious'],
                'importance': 0.95
            }
        }
    
    async def analyze(self, 
                     log_events: List[LogEvent], 
                     project_config: Dict[str, Any]) -> AnalysisResult:
        """Analyze logging coverage gaps."""
        start_time = time.time()
        
        try:
            # Check if this is a Splunk discovery analysis
            splunk_discovery_data = project_config.get('splunk_discovery_data')
            project_id = project_config.get('project_id')
            
            if splunk_discovery_data:
                # Analyze Splunk environment gaps
                source_gaps = self._analyze_splunk_source_coverage(splunk_discovery_data)
                event_gaps = self._analyze_splunk_event_coverage(splunk_discovery_data)
                temporal_gaps = self._analyze_splunk_temporal_coverage(splunk_discovery_data)
                quality_gaps = self._analyze_splunk_data_quality(splunk_discovery_data)
            else:
                # Traditional log event analysis
                source_gaps = self._analyze_source_coverage(log_events)
                event_gaps = self._analyze_event_coverage(log_events)
                temporal_gaps = self._analyze_temporal_coverage(log_events)
                quality_gaps = self._analyze_data_quality(log_events)
            
            # If project_id provided, also analyze stored Splunk sources
            if project_id:
                stored_gaps = self._analyze_stored_splunk_sources(project_id)
                source_gaps.extend(stored_gaps)
            
            # Combine all gaps
            all_gaps = source_gaps + event_gaps + temporal_gaps + quality_gaps
            
            # Calculate overall confidence
            overall_confidence = self._calculate_gap_confidence(all_gaps, log_events)
            
            processing_time = time.time() - start_time
            
            return AnalysisResult(
                module_name=self.module_name,
                confidence=overall_confidence,
                data={
                    'gaps': all_gaps,
                    'coverage_summary': self._generate_coverage_summary(log_events, all_gaps, splunk_discovery_data),
                    'recommendations': self._generate_recommendations(all_gaps),
                    'splunk_analysis': splunk_discovery_data is not None
                },
                processing_time=processing_time
            )
            
        except Exception as e:
            print(f"Gap analyzer error: {str(e)}")
            import traceback
            traceback.print_exc()
            return AnalysisResult(
                module_name=self.module_name,
                confidence=0.0,
                data={},
                processing_time=time.time() - start_time,
                error=str(e)
            )
    
    def _analyze_source_coverage(self, log_events: List[LogEvent]) -> List[Dict[str, Any]]:
        """Analyze coverage gaps in log sources."""
        gaps = []
        
        # Get unique sources from events
        observed_sources = set(event.source.lower() for event in log_events)
        
        # Check each expected source category
        for category, config in self.expected_sources.items():
            expected_sources = set(source.lower() for source in config['sources'])
            found_sources = observed_sources.intersection(expected_sources)
            missing_sources = expected_sources - found_sources
            
            if missing_sources:
                # Calculate confidence based on importance and missing coverage
                coverage_ratio = len(found_sources) / len(expected_sources)
                confidence = config['importance'] * (1 - coverage_ratio)
                
                gap = {
                    'gap_type': 'missing_source_category',
                    'category': category,
                    'confidence': confidence,
                    'severity': self.get_severity_level(confidence),
                    'description': f'Missing {config["description"].lower()}',
                    'missing_sources': list(missing_sources),
                    'found_sources': list(found_sources),
                    'coverage_ratio': coverage_ratio,
                    'impact': self._assess_source_impact(category, missing_sources),
                    'recommendation': f'Configure log forwarding for {", ".join(missing_sources)}'
                }
                gaps.append(gap)
        
        return gaps
    
    def _analyze_event_coverage(self, log_events: List[LogEvent]) -> List[Dict[str, Any]]:
        """Analyze coverage gaps in event types."""
        gaps = []
        
        # Analyze message content for event type indicators
        all_messages = ' '.join(event.message.lower() for event in log_events)
        
        for event_type, config in self.critical_events.items():
            indicators_found = []
            for indicator in config['indicators']:
                if indicator in all_messages:
                    indicators_found.append(indicator)
            
            coverage_ratio = len(indicators_found) / len(config['indicators'])
            
            if coverage_ratio < 0.5:  # Less than 50% coverage
                confidence = config['importance'] * (1 - coverage_ratio)
                
                gap = {
                    'gap_type': 'missing_event_type',
                    'event_type': event_type,
                    'confidence': confidence,
                    'severity': self.get_severity_level(confidence),
                    'description': f'Limited coverage for {config["description"].lower()}',
                    'coverage_ratio': coverage_ratio,
                    'missing_indicators': [ind for ind in config['indicators'] if ind not in indicators_found],
                    'found_indicators': indicators_found,
                    'impact': self._assess_event_impact(event_type),
                    'recommendation': f'Ensure {config["description"].lower()} are properly logged'
                }
                gaps.append(gap)
        
        return gaps
    
    def _analyze_temporal_coverage(self, log_events: List[LogEvent]) -> List[Dict[str, Any]]:
        """Analyze temporal coverage gaps."""
        gaps = []
        
        if not log_events:
            return gaps
        
        # Sort events by timestamp
        sorted_events = sorted(log_events, key=lambda e: e.timestamp)
        
        # Check for significant time gaps
        time_gaps = []
        for i in range(1, len(sorted_events)):
            time_diff = (sorted_events[i].timestamp - sorted_events[i-1].timestamp).total_seconds()
            if time_diff > 3600:  # More than 1 hour gap
                time_gaps.append({
                    'start': sorted_events[i-1].timestamp,
                    'end': sorted_events[i].timestamp,
                    'duration_hours': time_diff / 3600
                })
        
        if time_gaps:
            # Calculate confidence based on gap duration and frequency
            total_gap_time = sum(gap['duration_hours'] for gap in time_gaps)
            confidence = min(0.9, len(time_gaps) * 0.2 + (total_gap_time / 24) * 0.3)
            
            gap = {
                'gap_type': 'temporal_coverage',
                'confidence': confidence,
                'severity': self.get_severity_level(confidence),
                'description': f'Detected {len(time_gaps)} significant time gaps in logging',
                'time_gaps': [
                    {
                        'start': gap['start'].isoformat(),
                        'end': gap['end'].isoformat(),
                        'duration_hours': round(gap['duration_hours'], 2)
                    }
                    for gap in time_gaps
                ],
                'total_gap_hours': round(total_gap_time, 2),
                'impact': 'Potential blind spots during gap periods',
                'recommendation': 'Investigate log collection interruptions and ensure continuous logging'
            }
            gaps.append(gap)
        
        return gaps
    
    def _analyze_data_quality(self, log_events: List[LogEvent]) -> List[Dict[str, Any]]:
        """Analyze data quality issues that represent gaps."""
        gaps = []
        
        # Check for missing critical fields
        missing_hosts = sum(1 for event in log_events if not event.host)
        missing_users = sum(1 for event in log_events if not event.user)
        missing_timestamps = sum(1 for event in log_events if not event.timestamp)
        
        total_events = len(log_events)
        
        # Missing host information
        if missing_hosts > total_events * 0.3:  # More than 30% missing
            confidence = (missing_hosts / total_events) * 0.8
            
            gap = {
                'gap_type': 'missing_host_data',
                'confidence': confidence,
                'severity': self.get_severity_level(confidence),
                'description': f'Missing host information in {missing_hosts}/{total_events} events',
                'missing_ratio': missing_hosts / total_events,
                'impact': 'Reduced ability to correlate events by host',
                'recommendation': 'Configure log sources to include hostname/IP information'
            }
            gaps.append(gap)
        
        # Missing user information
        if missing_users > total_events * 0.5:  # More than 50% missing
            confidence = (missing_users / total_events) * 0.6
            
            gap = {
                'gap_type': 'missing_user_data',
                'confidence': confidence,
                'severity': self.get_severity_level(confidence),
                'description': f'Missing user information in {missing_users}/{total_events} events',
                'missing_ratio': missing_users / total_events,
                'impact': 'Limited ability to track user activities',
                'recommendation': 'Enable user context logging where applicable'
            }
            gaps.append(gap)
        
        # Check for duplicate or low-quality messages
        message_counts = Counter(event.message for event in log_events)
        duplicates = sum(count for count in message_counts.values() if count > 1)
        
        if duplicates > total_events * 0.4:  # More than 40% duplicates
            confidence = (duplicates / total_events) * 0.5
            
            gap = {
                'gap_type': 'low_message_quality',
                'confidence': confidence,
                'severity': self.get_severity_level(confidence),
                'description': f'High rate of duplicate/generic messages: {duplicates}/{total_events}',
                'duplicate_ratio': duplicates / total_events,
                'impact': 'Reduced signal-to-noise ratio in log analysis',
                'recommendation': 'Review log configuration to reduce noise and improve message quality'
            }
            gaps.append(gap)
        
        return gaps
    
    def _assess_source_impact(self, category: str, missing_sources: Set[str]) -> str:
        """Assess the security impact of missing sources."""
        impact_map = {
            'network': 'Reduced visibility into network threats and lateral movement',
            'authentication': 'Limited ability to detect credential abuse and unauthorized access',
            'endpoint': 'Decreased endpoint threat detection and response capabilities',
            'application': 'Reduced application security monitoring and attack detection',
            'infrastructure': 'Limited system-level security event visibility',
            'cloud': 'Decreased cloud security posture and compliance monitoring'
        }
        return impact_map.get(category, 'Reduced security monitoring capabilities')
    
    def _assess_event_impact(self, event_type: str) -> str:
        """Assess the security impact of missing event types."""
        impact_map = {
            'authentication_events': 'Reduced ability to detect unauthorized access attempts',
            'privilege_events': 'Limited detection of privilege escalation attacks',
            'file_access': 'Decreased data protection and exfiltration detection',
            'network_events': 'Reduced network threat and lateral movement visibility',
            'process_events': 'Limited malware and suspicious process detection',
            'security_events': 'Decreased overall security threat detection capabilities'
        }
        return impact_map.get(event_type, 'Reduced security monitoring effectiveness')
    
    def _generate_coverage_summary(self, 
                                  log_events: List[LogEvent], 
                                  gaps: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Generate a summary of logging coverage."""
        total_expected_sources = sum(len(config['sources']) for config in self.expected_sources.values())
        observed_sources = set(event.source.lower() for event in log_events)
        
        # Calculate overall coverage
        all_expected = set()
        for config in self.expected_sources.values():
            all_expected.update(source.lower() for source in config['sources'])
        
        coverage_ratio = len(observed_sources.intersection(all_expected)) / len(all_expected)
        
        return {
            'overall_coverage_ratio': round(coverage_ratio, 2),
            'total_gaps_identified': len(gaps),
            'high_priority_gaps': len([g for g in gaps if g['confidence'] > 0.7]),
            'unique_sources_observed': len(observed_sources),
            'total_expected_sources': total_expected_sources,
            'coverage_grade': self._calculate_coverage_grade(coverage_ratio, gaps)
        }
    
    def _calculate_coverage_grade(self, coverage_ratio: float, gaps: List[Dict[str, Any]]) -> str:
        """Calculate a letter grade for logging coverage."""
        # Adjust coverage based on gap severity
        high_severity_gaps = len([g for g in gaps if g['confidence'] > 0.8])
        adjusted_ratio = coverage_ratio - (high_severity_gaps * 0.1)
        
        if adjusted_ratio >= 0.9:
            return 'A'
        elif adjusted_ratio >= 0.8:
            return 'B'
        elif adjusted_ratio >= 0.7:
            return 'C'
        elif adjusted_ratio >= 0.6:
            return 'D'
        else:
            return 'F'
    
    def _generate_recommendations(self, gaps: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Generate prioritized recommendations for addressing gaps."""
        # Group recommendations by priority
        high_priority = [g for g in gaps if g['confidence'] > 0.8]
        medium_priority = [g for g in gaps if 0.5 < g['confidence'] <= 0.8]
        low_priority = [g for g in gaps if g['confidence'] <= 0.5]
        
        recommendations = []
        
        # High priority recommendations
        for gap in high_priority:
            rec = {
                'priority': 'high',
                'gap_type': gap['gap_type'],
                'recommendation': gap.get('recommendation', 'Address this gap immediately'),
                'impact': gap.get('impact', 'High security impact'),
                'confidence': gap['confidence']
            }
            recommendations.append(rec)
        
        # Add summary recommendations
        if high_priority:
            recommendations.append({
                'priority': 'high',
                'gap_type': 'summary',
                'recommendation': f'Address {len(high_priority)} high-priority logging gaps immediately',
                'impact': 'Critical security visibility improvements',
                'confidence': 0.9
            })
        
        return recommendations
    
    def _calculate_gap_confidence(self, 
                                 gaps: List[Dict[str, Any]], 
                                 log_events: List[LogEvent]) -> float:
        """Calculate overall confidence for gap analysis."""
        if not gaps:
            return 0.8  # High confidence when no gaps found (good coverage)
        
        # Use ensemble scoring from individual gap confidences
        gap_scores = [g['confidence'] for g in gaps]
        ensemble_confidence = self.confidence_scorer.ensemble_score(gap_scores)
        
        # Apply context adjustments
        context = {
            'evidence_count': len(gaps),
            'event_count': len(log_events),
            'temporal_consistency': len(log_events) > 50
        }
        
        return self.confidence_scorer.calibrate_score(ensemble_confidence, context)
    
    # Splunk-specific analysis methods
    
    def _analyze_splunk_source_coverage(self, discovery_data: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Analyze Splunk source coverage gaps."""
        gaps = []
        
        indexes = discovery_data.get('indexes', [])
        sourcetypes = discovery_data.get('sourcetypes', [])
        
        # Map Splunk sourcetypes to expected categories
        splunk_sourcetype_mapping = {
            'network': ['firewall', 'cisco', 'palo_alto', 'fortinet', 'juniper', 'proxy', 'bluecoat', 'dns'],
            'authentication': ['wineventlog', 'windows_security', 'active_directory', 'ldap', 'kerberos', 'ntlm'],
            'endpoint': ['sysmon', 'carbonblack', 'crowdstrike', 'defender', 'symantec', 'mcafee', 'windows'],
            'application': ['iis', 'apache', 'nginx', 'tomcat', 'websphere', 'database', 'oracle', 'mssql'],
            'infrastructure': ['linux', 'unix', 'syslog', 'vmware', 'esxi', 'linux_audit'],
            'cloud': ['aws', 'azure', 'gcp', 'cloudtrail', 'o365', 'okta', 'salesforce']
        }
        
        # Get observed sourcetypes
        observed_sourcetypes = set(st.get('name', '').lower() for st in sourcetypes)
        
        # Check each category
        for category, expected_patterns in splunk_sourcetype_mapping.items():
            found_patterns = []
            for pattern in expected_patterns:
                if any(pattern in st_name for st_name in observed_sourcetypes):
                    found_patterns.append(pattern)
            
            coverage_ratio = len(found_patterns) / len(expected_patterns)
            missing_patterns = [p for p in expected_patterns if p not in found_patterns]
            
            if coverage_ratio < 0.5:  # Less than 50% coverage
                category_config = self.expected_sources.get(category, {})
                importance = category_config.get('importance', 0.7)
                confidence = importance * (1 - coverage_ratio)
                
                gap = {
                    'gap_type': 'splunk_source_category_gap',
                    'category': category,
                    'confidence': confidence,
                    'severity': self.get_severity_level(confidence),
                    'description': f'Limited Splunk coverage for {category} data sources',
                    'coverage_ratio': coverage_ratio,
                    'missing_patterns': missing_patterns,
                    'found_patterns': found_patterns,
                    'total_sourcetypes_in_category': len([st for st in observed_sourcetypes 
                                                        if any(p in st for p in expected_patterns)]),
                    'impact': self._assess_source_impact(category, set(missing_patterns)),
                    'recommendation': f'Configure data inputs for {category} sources: {", ".join(missing_patterns[:3])}'
                }
                gaps.append(gap)
        
        # Check for completely missing critical sourcetypes
        critical_sourcetypes = [
            'wineventlog:security', 'sysmon', 'linux:audit', 'firewall', 
            'dns', 'proxy', 'active_directory', 'antivirus'
        ]
        
        missing_critical = []
        for critical in critical_sourcetypes:
            if not any(critical.lower() in st_name for st_name in observed_sourcetypes):
                missing_critical.append(critical)
        
        if missing_critical:
            gap = {
                'gap_type': 'missing_critical_sourcetypes',
                'confidence': 0.9,
                'severity': 'critical',
                'description': f'Missing {len(missing_critical)} critical Splunk sourcetypes',
                'missing_sourcetypes': missing_critical,
                'impact': 'Major gaps in security monitoring coverage',
                'recommendation': f'Prioritize configuring: {", ".join(missing_critical[:3])}'
            }
            gaps.append(gap)
        
        return gaps
    
    def _analyze_splunk_event_coverage(self, discovery_data: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Analyze Splunk event type coverage."""
        gaps = []
        
        sourcetypes = discovery_data.get('sourcetypes', [])
        
        # Analyze field coverage for security events
        security_fields = {
            'user_fields': ['user', 'username', 'account', 'logon_id'],
            'host_fields': ['host', 'hostname', 'computer', 'src_ip', 'dest_ip'],
            'process_fields': ['process', 'process_name', 'command_line', 'parent_process'],
            'network_fields': ['src_ip', 'dest_ip', 'src_port', 'dest_port', 'protocol'],
            'file_fields': ['file_name', 'file_path', 'file_hash', 'file_size']
        }
        
        for field_category, expected_fields in security_fields.items():
            total_sourcetypes_with_category = 0
            sourcetypes_with_fields = 0
            
            for st in sourcetypes:
                common_fields = st.get('common_fields', [])
                field_names = [f.lower() for f in common_fields]
                
                # Check if this sourcetype should have these fields
                st_name = st.get('name', '').lower()
                should_have_fields = any(keyword in st_name for keyword in [
                    'security', 'auth', 'login', 'process', 'network', 'firewall'
                ])
                
                if should_have_fields:
                    total_sourcetypes_with_category += 1
                    
                    # Check if it has any of the expected fields
                    has_fields = any(expected in field_names for expected in expected_fields)
                    if has_fields:
                        sourcetypes_with_fields += 1
            
            if total_sourcetypes_with_category > 0:
                field_coverage = sourcetypes_with_fields / total_sourcetypes_with_category
                
                if field_coverage < 0.6:  # Less than 60% have the fields
                    confidence = 0.7 * (1 - field_coverage)
                    
                    gap = {
                        'gap_type': 'splunk_field_coverage_gap',
                        'field_category': field_category,
                        'confidence': confidence,
                        'severity': self.get_severity_level(confidence),
                        'description': f'Poor {field_category.replace("_", " ")} coverage in Splunk data',
                        'field_coverage_ratio': field_coverage,
                        'sourcetypes_analyzed': total_sourcetypes_with_category,
                        'sourcetypes_with_fields': sourcetypes_with_fields,
                        'expected_fields': expected_fields,
                        'impact': f'Limited ability to correlate events by {field_category.replace("_", " ")}',
                        'recommendation': f'Ensure field extraction for {field_category.replace("_", " ")} in relevant sourcetypes'
                    }
                    gaps.append(gap)
        
        return gaps
    
    def _analyze_splunk_temporal_coverage(self, discovery_data: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Analyze Splunk temporal coverage."""
        gaps = []
        
        indexes = discovery_data.get('indexes', [])
        
        # Check for indexes with very old or very recent data only
        for index in indexes:
            earliest_time = index.get('earliest_time')
            latest_time = index.get('latest_time')
            
            if earliest_time and latest_time:
                try:
                    from datetime import datetime
                    
                    # Parse times (format may vary)
                    # This is a simplified check - real implementation would need proper parsing
                    if 'days' in str(earliest_time) or 'years' in str(earliest_time):
                        # Very old data only
                        gap = {
                            'gap_type': 'splunk_stale_data',
                            'index_name': index.get('name'),
                            'confidence': 0.6,
                            'severity': 'medium',
                            'description': f'Index {index.get("name")} appears to have only historical data',
                            'earliest_time': earliest_time,
                            'latest_time': latest_time,
                            'impact': 'May indicate stopped data collection',
                            'recommendation': f'Verify data is actively flowing to index {index.get("name")}'
                        }
                        gaps.append(gap)
                        
                except Exception:
                    # Skip temporal analysis if time parsing fails
                    pass
        
        return gaps
    
    def _analyze_splunk_data_quality(self, discovery_data: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Analyze Splunk data quality issues."""
        gaps = []
        
        indexes = discovery_data.get('indexes', [])
        sourcetypes = discovery_data.get('sourcetypes', [])
        
        # Check for indexes with very low event counts
        if indexes:
            total_events = sum(idx.get('total_event_count', 0) for idx in indexes)
            avg_events = total_events / len(indexes) if indexes else 0
            
            low_volume_indexes = []
            for index in indexes:
                event_count = index.get('total_event_count', 0)
                if event_count < avg_events * 0.1 and event_count > 0:  # Less than 10% of average
                    low_volume_indexes.append(index.get('name'))
            
            if low_volume_indexes:
                gap = {
                    'gap_type': 'splunk_low_volume_indexes',
                    'confidence': 0.5,
                    'severity': 'medium',
                    'description': f'{len(low_volume_indexes)} indexes have unusually low event volumes',
                    'low_volume_indexes': low_volume_indexes,
                    'impact': 'Potential data collection issues or underutilized indexes',
                    'recommendation': 'Review data inputs and retention policies for low-volume indexes'
                }
                gaps.append(gap)
        
        # Check for sourcetypes with very few fields
        low_field_sourcetypes = []
        for st in sourcetypes:
            field_count = len(st.get('common_fields', []))
            if field_count < 5:  # Less than 5 fields
                low_field_sourcetypes.append(st.get('name'))
        
        if low_field_sourcetypes:
            gap = {
                'gap_type': 'splunk_poor_field_extraction',
                'confidence': 0.6,
                'severity': 'medium',
                'description': f'{len(low_field_sourcetypes)} sourcetypes have limited field extraction',
                'poor_extraction_sourcetypes': low_field_sourcetypes[:10],  # Limit to 10
                'impact': 'Reduced searchability and correlation capabilities',
                'recommendation': 'Review and improve field extraction for under-parsed sourcetypes'
            }
            gaps.append(gap)
        
        return gaps
    
    def _analyze_stored_splunk_sources(self, project_id: int) -> List[Dict[str, Any]]:
        """Analyze gaps based on stored Splunk discovery results."""
        gaps = []
        
        try:
            # Get Splunk log sources from database
            splunk_sources = db.get_log_sources(project_id, source_type='splunk_index')
            splunk_sources.extend(db.get_log_sources(project_id, source_type='splunk_sourcetype'))
            
            if not splunk_sources:
                return gaps
            
            # Extract metadata from stored sources
            index_names = set()
            sourcetype_names = set()
            
            for source in splunk_sources:
                config_data = source.config_data or {}
                
                if source.source_type == 'splunk_index':
                    index_names.add(source.name.replace('splunk_index_', ''))
                elif source.source_type == 'splunk_sourcetype':
                    sourcetype_names.add(source.name.replace('splunk_sourcetype_', ''))
            
            # Check for missing critical indexes
            expected_indexes = ['main', 'security', 'windows', 'linux', 'network']
            missing_indexes = [idx for idx in expected_indexes if idx not in index_names]
            
            if missing_indexes:
                gap = {
                    'gap_type': 'missing_expected_indexes',
                    'confidence': 0.7,
                    'severity': 'medium',
                    'description': f'Missing {len(missing_indexes)} commonly expected indexes',
                    'missing_indexes': missing_indexes,
                    'found_indexes': list(index_names),
                    'impact': 'May indicate incomplete Splunk deployment',
                    'recommendation': f'Consider creating indexes: {", ".join(missing_indexes)}'
                }
                gaps.append(gap)
            
        except Exception as e:
            # If database access fails, return empty gaps
            pass
        
        return gaps
    
    def _generate_coverage_summary(self, 
                                  log_events: List[LogEvent], 
                                  gaps: List[Dict[str, Any]],
                                  splunk_discovery_data: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Generate a summary of logging coverage."""
        if splunk_discovery_data:
            # Splunk-specific summary
            indexes = splunk_discovery_data.get('indexes', [])
            sourcetypes = splunk_discovery_data.get('sourcetypes', [])
            
            total_data_gb = sum(idx.get('current_db_size_mb', 0) for idx in indexes) / 1024
            total_events = sum(idx.get('total_event_count', 0) for idx in indexes)
            
            return {
                'analysis_type': 'splunk_discovery',
                'total_indexes': len(indexes),
                'total_sourcetypes': len(sourcetypes),
                'total_data_gb': round(total_data_gb, 2),
                'total_events': total_events,
                'total_gaps_identified': len(gaps),
                'high_priority_gaps': len([g for g in gaps if g.get('confidence', 0) > 0.7]),
                'coverage_grade': self._calculate_splunk_coverage_grade(gaps, indexes, sourcetypes)
            }
        else:
            # Original log events summary
            total_expected_sources = sum(len(config['sources']) for config in self.expected_sources.values())
            observed_sources = set(event.source.lower() for event in log_events)
            
            # Calculate overall coverage
            all_expected = set()
            for config in self.expected_sources.values():
                all_expected.update(source.lower() for source in config['sources'])
            
            coverage_ratio = len(observed_sources.intersection(all_expected)) / len(all_expected)
            
            return {
                'analysis_type': 'log_events',
                'overall_coverage_ratio': round(coverage_ratio, 2),
                'total_gaps_identified': len(gaps),
                'high_priority_gaps': len([g for g in gaps if g.get('confidence', 0) > 0.7]),
                'unique_sources_observed': len(observed_sources),
                'total_expected_sources': total_expected_sources,
                'coverage_grade': self._calculate_coverage_grade(coverage_ratio, gaps)
            }
    
    def _calculate_splunk_coverage_grade(self, 
                                       gaps: List[Dict[str, Any]], 
                                       indexes: List[Dict], 
                                       sourcetypes: List[Dict]) -> str:
        """Calculate coverage grade for Splunk environment."""
        base_score = 70  # Start with C grade
        
        # Bonus for having many sourcetypes
        if len(sourcetypes) > 50:
            base_score += 15
        elif len(sourcetypes) > 20:
            base_score += 10
        
        # Bonus for having security-related sourcetypes
        security_sourcetypes = sum(1 for st in sourcetypes 
                                 if any(keyword in st.get('name', '').lower() 
                                       for keyword in ['security', 'auth', 'firewall', 'antivirus']))
        security_ratio = security_sourcetypes / max(1, len(sourcetypes))
        base_score += security_ratio * 20
        
        # Penalties for gaps
        critical_gaps = len([g for g in gaps if g.get('confidence', 0) > 0.8])
        high_gaps = len([g for g in gaps if 0.6 < g.get('confidence', 0) <= 0.8])
        
        base_score -= (critical_gaps * 15)
        base_score -= (high_gaps * 8)
        
        # Convert to letter grade
        if base_score >= 90:
            return 'A'
        elif base_score >= 80:
            return 'B'
        elif base_score >= 70:
            return 'C'
        elif base_score >= 60:
            return 'D'
        else:
            return 'F'
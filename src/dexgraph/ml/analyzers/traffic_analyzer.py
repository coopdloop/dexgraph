"""Network and system traffic analyzer module."""

import time
import re
from typing import List, Dict, Any, Set
from collections import defaultdict, Counter
from urllib.parse import urlparse

from .base import BaseAnalyzer, AnalysisResult
from ...parsers.base import LogEvent
from ..confidence import ConfidenceScorer


class TrafficAnalyzer(BaseAnalyzer):
    """Analyzer for network and system traffic patterns."""
    
    def __init__(self):
        """Initialize traffic analyzer."""
        super().__init__()
        self.confidence_scorer = ConfidenceScorer()
        
        # Network patterns to analyze
        self.network_patterns = {
            'http_requests': r'(GET|POST|PUT|DELETE)\s+(/\S*)\s+HTTP',
            'ip_addresses': r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b',
            'domain_names': r'\b[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?)*\b',
            'ports': r':(\d{1,5})\b',
            'protocols': r'\b(HTTP|HTTPS|FTP|SSH|SMTP|DNS|DHCP|TCP|UDP)\b'
        }
        
        # Suspicious indicators
        self.suspicious_indicators = {
            'suspicious_domains': [
                '.tk', '.ml', '.ga', '.cf', 'bit.ly', 'tinyurl',
                'suspicious-domain', 'malicious-site'
            ],
            'suspicious_ports': [4444, 5555, 6666, 8080, 9999],
            'suspicious_protocols': ['IRC', 'P2P'],
            'data_exfil_patterns': [
                r'(upload|download|transfer).*\d+\s*(mb|gb|kb)',
                r'(backup|archive|zip|rar).*external'
            ]
        }
    
    async def analyze(self, 
                     log_events: List[LogEvent], 
                     project_config: Dict[str, Any]) -> AnalysisResult:
        """Analyze network and system traffic patterns."""
        start_time = time.time()
        
        try:
            # Extract traffic patterns
            traffic_patterns = self._extract_traffic_patterns(log_events)
            
            # Analyze communication flows
            communication_flows = self._analyze_communication_flows(log_events)
            
            # Detect traffic anomalies
            anomalies = self._detect_traffic_anomalies(log_events, traffic_patterns)
            
            # Calculate overall confidence
            overall_confidence = self._calculate_traffic_confidence(traffic_patterns, anomalies)
            
            processing_time = time.time() - start_time
            
            return AnalysisResult(
                module_name=self.module_name,
                confidence=overall_confidence,
                data={
                    'patterns': traffic_patterns,
                    'communication_flows': communication_flows,
                    'anomalies': anomalies,
                    'summary': {
                        'total_connections': len(communication_flows),
                        'unique_destinations': len(set(flow['destination'] for flow in communication_flows)),
                        'protocols_seen': list(traffic_patterns.get('protocols', {}).keys()),
                        'anomaly_count': len(anomalies)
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
    
    def _extract_traffic_patterns(self, log_events: List[LogEvent]) -> Dict[str, Any]:
        """Extract network traffic patterns from log events."""
        patterns = {
            'protocols': Counter(),
            'destinations': Counter(),
            'ports': Counter(),
            'http_methods': Counter(),
            'domains': Counter(),
            'ip_addresses': Counter()
        }
        
        for event in log_events:
            message = event.message
            
            # Extract protocols
            protocol_matches = re.findall(self.network_patterns['protocols'], message, re.IGNORECASE)
            patterns['protocols'].update(protocol_matches)
            
            # Extract IP addresses
            ip_matches = re.findall(self.network_patterns['ip_addresses'], message)
            patterns['ip_addresses'].update(ip_matches)
            
            # Extract domain names (simple heuristic)
            domain_matches = re.findall(self.network_patterns['domain_names'], message)
            # Filter out likely false positives
            valid_domains = [d[0] for d in domain_matches if '.' in d[0] and len(d[0]) > 3]
            patterns['domains'].update(valid_domains)
            
            # Extract ports
            port_matches = re.findall(self.network_patterns['ports'], message)
            ports = [int(p) for p in port_matches if p.isdigit() and 1 <= int(p) <= 65535]
            patterns['ports'].update(ports)
            
            # Extract HTTP methods
            http_matches = re.findall(self.network_patterns['http_requests'], message, re.IGNORECASE)
            if http_matches:
                methods = [match[0].upper() for match in http_matches]
                patterns['http_methods'].update(methods)
        
        # Convert Counters to dictionaries for JSON serialization
        return {
            key: dict(counter.most_common(10))  # Top 10 for each category
            for key, counter in patterns.items()
        }
    
    def _analyze_communication_flows(self, log_events: List[LogEvent]) -> List[Dict[str, Any]]:
        """Analyze communication flows between hosts."""
        flows = []
        
        for event in log_events:
            message = event.message
            source_host = event.host or 'unknown'
            
            # Extract destination IPs
            ip_matches = re.findall(self.network_patterns['ip_addresses'], message)
            
            # Extract ports
            port_matches = re.findall(self.network_patterns['ports'], message)
            ports = [int(p) for p in port_matches if p.isdigit() and 1 <= int(p) <= 65535]
            
            # Extract protocols
            protocol_matches = re.findall(self.network_patterns['protocols'], message, re.IGNORECASE)
            
            # Create flow entries
            for ip in ip_matches:
                if ip != source_host:  # Don't include self-connections
                    flow = {
                        'source': source_host,
                        'destination': ip,
                        'timestamp': event.timestamp.isoformat(),
                        'protocols': protocol_matches,
                        'ports': ports,
                        'event_type': event.event_type or 'network'
                    }
                    flows.append(flow)
        
        return flows
    
    def _detect_traffic_anomalies(self, 
                                 log_events: List[LogEvent], 
                                 traffic_patterns: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Detect anomalies in network traffic."""
        anomalies = []
        
        # Detect suspicious domains
        domain_anomalies = self._detect_suspicious_domains(traffic_patterns.get('domains', {}))
        anomalies.extend(domain_anomalies)
        
        # Detect suspicious ports
        port_anomalies = self._detect_suspicious_ports(traffic_patterns.get('ports', {}))
        anomalies.extend(port_anomalies)
        
        # Detect volume anomalies
        volume_anomalies = self._detect_volume_anomalies(log_events)
        anomalies.extend(volume_anomalies)
        
        # Detect protocol anomalies
        protocol_anomalies = self._detect_protocol_anomalies(traffic_patterns.get('protocols', {}))
        anomalies.extend(protocol_anomalies)
        
        return anomalies
    
    def _detect_suspicious_domains(self, domains: Dict[str, int]) -> List[Dict[str, Any]]:
        """Detect suspicious domain activity."""
        anomalies = []
        
        for domain, count in domains.items():
            # Check against suspicious domain indicators
            for indicator in self.suspicious_indicators['suspicious_domains']:
                if indicator in domain.lower():
                    confidence = min(0.9, 0.6 + (count * 0.05))
                    
                    anomaly = {
                        'type': 'suspicious_domain',
                        'confidence': confidence,
                        'severity': self.get_severity_level(confidence),
                        'description': f'Communication with suspicious domain: {domain}',
                        'domain': domain,
                        'request_count': count,
                        'indicator': indicator,
                        'timeframe': 'analysis_period'
                    }
                    anomalies.append(anomaly)
                    break
        
        return anomalies
    
    def _detect_suspicious_ports(self, ports: Dict[str, int]) -> List[Dict[str, Any]]:
        """Detect suspicious port activity."""
        anomalies = []
        
        for port_str, count in ports.items():
            try:
                port = int(port_str)
                if port in self.suspicious_indicators['suspicious_ports']:
                    confidence = min(0.8, 0.5 + (count * 0.1))
                    
                    anomaly = {
                        'type': 'suspicious_port',
                        'confidence': confidence,
                        'severity': self.get_severity_level(confidence),
                        'description': f'Activity on suspicious port: {port}',
                        'port': port,
                        'connection_count': count,
                        'timeframe': 'analysis_period'
                    }
                    anomalies.append(anomaly)
            except ValueError:
                continue
        
        return anomalies
    
    def _detect_volume_anomalies(self, log_events: List[LogEvent]) -> List[Dict[str, Any]]:
        """Detect volume-based traffic anomalies."""
        anomalies = []
        
        # Group events by time windows (5-minute intervals)
        time_windows = defaultdict(int)
        
        for event in log_events:
            # Round to 5-minute intervals
            window = event.timestamp.replace(
                minute=(event.timestamp.minute // 5) * 5,
                second=0,
                microsecond=0
            )
            time_windows[window] += 1
        
        if len(time_windows) < 2:
            return anomalies
        
        # Calculate statistics
        volumes = list(time_windows.values())
        mean_volume = sum(volumes) / len(volumes)
        
        # Detect spikes (3x average)
        for window, volume in time_windows.items():
            if volume > mean_volume * 3:
                confidence = min(0.8, 0.4 + (volume / mean_volume * 0.1))
                
                anomaly = {
                    'type': 'volume_spike',
                    'confidence': confidence,
                    'severity': self.get_severity_level(confidence),
                    'description': f'Traffic volume spike detected',
                    'volume': volume,
                    'baseline_average': round(mean_volume, 1),
                    'spike_ratio': round(volume / mean_volume, 1),
                    'timeframe': window.strftime('%H:%M-%H:%M')
                }
                anomalies.append(anomaly)
        
        return anomalies
    
    def _detect_protocol_anomalies(self, protocols: Dict[str, int]) -> List[Dict[str, Any]]:
        """Detect protocol-based anomalies."""
        anomalies = []
        
        # Check for suspicious protocols
        for protocol, count in protocols.items():
            if protocol.upper() in self.suspicious_indicators['suspicious_protocols']:
                confidence = min(0.8, 0.6 + (count * 0.05))
                
                anomaly = {
                    'type': 'suspicious_protocol',
                    'confidence': confidence,
                    'severity': self.get_severity_level(confidence),
                    'description': f'Suspicious protocol detected: {protocol}',
                    'protocol': protocol,
                    'usage_count': count,
                    'timeframe': 'analysis_period'
                }
                anomalies.append(anomaly)
        
        return anomalies
    
    def _calculate_traffic_confidence(self, 
                                    traffic_patterns: Dict[str, Any], 
                                    anomalies: List[Dict[str, Any]]) -> float:
        """Calculate overall confidence for traffic analysis."""
        if not traffic_patterns and not anomalies:
            return 0.2  # Low confidence with no data
        
        # Base confidence from pattern richness
        pattern_richness = sum(len(patterns) for patterns in traffic_patterns.values())
        base_confidence = min(0.8, pattern_richness * 0.02)
        
        # Boost confidence if anomalies detected
        if anomalies:
            anomaly_scores = [a['confidence'] for a in anomalies]
            anomaly_confidence = self.confidence_scorer.ensemble_score(anomaly_scores)
            
            # Weighted combination
            confidence = (base_confidence * 0.3) + (anomaly_confidence * 0.7)
        else:
            confidence = base_confidence
        
        return confidence
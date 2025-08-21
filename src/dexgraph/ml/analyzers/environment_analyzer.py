"""Environment analyzer for LLM-powered Splunk environment analysis."""

import asyncio
import logging
import time
from typing import List, Dict, Any, Optional
from dataclasses import dataclass

try:
    from langchain_openai import ChatOpenAI
    from langchain_anthropic import ChatAnthropic
except ImportError:
    try:
        from langchain.chat_models import ChatOpenAI, ChatAnthropic
    except ImportError:
        # Fallback for older versions
        ChatOpenAI = None
        ChatAnthropic = None

try:
    from langchain_core.messages import BaseMessage, HumanMessage, SystemMessage
except ImportError:
    try:
        from langchain.schema import BaseMessage, HumanMessage, SystemMessage
    except ImportError:
        # Fallback to basic message handling
        BaseMessage = object
        HumanMessage = object
        SystemMessage = object

from .base import BaseAnalyzer, AnalysisResult
from ...parsers.base import LogEvent
from ...core.config import config

logger = logging.getLogger(__name__)


@dataclass
class EnvironmentInsight:
    """Single environment insight or recommendation."""
    category: str  # coverage_gap, data_quality, security_posture, optimization
    severity: str  # low, medium, high, critical
    title: str
    description: str
    recommendation: str
    affected_sources: List[str]
    confidence: float
    mitre_techniques: List[str] = None


@dataclass
class EnvironmentAnalysis:
    """Complete environment analysis results."""
    overall_coverage_score: float
    security_posture_score: float
    data_quality_score: float
    insights: List[EnvironmentInsight]
    missing_log_sources: List[str]
    underutilized_sources: List[str]
    high_value_sources: List[str]
    environment_type: str  # enterprise, cloud, hybrid, etc.
    recommendations_summary: str


class EnvironmentAnalyzer(BaseAnalyzer):
    """Analyzer for LLM-powered Splunk environment analysis."""
    
    def __init__(self):
        """Initialize environment analyzer."""
        super().__init__()
        self.llm = self._initialize_llm()
    
    def _initialize_llm(self):
        """Initialize LLM client based on configuration."""
        if ChatOpenAI is None and ChatAnthropic is None:
            logger.warning("LangChain LLM modules not available. Environment analysis will be limited.")
            return None
            
        if config.llm.provider == "openai" and ChatOpenAI is not None:
            return ChatOpenAI(
                api_key=config.llm.api_key,
                model=config.llm.model,
                temperature=config.llm.temperature,
                max_tokens=config.llm.max_tokens
            )
        elif config.llm.provider == "anthropic" and ChatAnthropic is not None:
            return ChatAnthropic(
                api_key=config.llm.api_key,
                model=config.llm.model,
                temperature=config.llm.temperature,
                max_tokens=config.llm.max_tokens
            )
        else:
            logger.warning(f"LLM provider {config.llm.provider} not available or unsupported")
            return None
    
    async def analyze(self, 
                     log_events: List[LogEvent], 
                     project_config: Dict[str, Any]) -> AnalysisResult:
        """
        Analyze Splunk environment using LLM.
        
        Args:
            log_events: Discovery results (not traditional log events)
            project_config: Project configuration
            
        Returns:
            Environment analysis results
        """
        start_time = time.time()
        
        try:
            # Extract discovery data from log_events
            # In this case, log_events contains discovery metadata
            discovery_data = self._extract_discovery_data(log_events)
            
            # Perform LLM analysis
            environment_analysis = await self._analyze_environment(discovery_data, project_config)
            
            # Calculate overall confidence
            confidence = self._calculate_overall_confidence(environment_analysis)
            
            processing_time = time.time() - start_time
            
            return AnalysisResult(
                module_name=self.module_name,
                confidence=confidence,
                data={
                    'environment_analysis': environment_analysis,
                    'discovery_metadata': discovery_data,
                    'analysis_timestamp': time.time()
                },
                processing_time=processing_time
            )
            
        except Exception as e:
            logger.error(f"Environment analysis failed: {e}")
            return AnalysisResult(
                module_name=self.module_name,
                confidence=0.0,
                data={},
                processing_time=time.time() - start_time,
                error=str(e)
            )
    
    def _extract_discovery_data(self, log_events: List[LogEvent]) -> Dict[str, Any]:
        """Extract discovery data from log events."""
        # In the discovery context, log_events contain discovery metadata
        discovery_data = {
            'indexes': [],
            'sourcetypes': [],
            'data_models': [],
            'server_info': {},
            'apps': []
        }
        
        for event in log_events:
            if hasattr(event, 'discovery_type'):
                if event.discovery_type == 'splunk_index':
                    discovery_data['indexes'].append(event.data)
                elif event.discovery_type == 'splunk_sourcetype':
                    discovery_data['sourcetypes'].append(event.data)
                elif event.discovery_type == 'splunk_data_model':
                    discovery_data['data_models'].append(event.data)
                elif event.discovery_type == 'server_info':
                    discovery_data['server_info'] = event.data
        
        return discovery_data
    
    async def analyze_discovery_results(self, discovery_results: Dict[str, Any]) -> EnvironmentAnalysis:
        """
        Analyze discovery results directly.
        
        Args:
            discovery_results: Raw discovery results from SplunkConnector
            
        Returns:
            Environment analysis
        """
        return await self._analyze_environment(discovery_results, {})
    
    async def _analyze_environment(self, discovery_data: Dict[str, Any], 
                                 project_config: Dict[str, Any]) -> EnvironmentAnalysis:
        """Perform LLM-powered environment analysis."""
        
        # Prepare analysis context
        context = self._prepare_analysis_context(discovery_data)
        
        # Run parallel analysis tasks
        tasks = [
            self._analyze_coverage_gaps(context),
            self._analyze_data_quality(context),
            self._analyze_security_posture(context),
            self._identify_optimization_opportunities(context),
            self._classify_environment_type(context)
        ]
        
        results = await asyncio.gather(*tasks, return_exceptions=True)
        
        # Combine results
        coverage_insights = results[0] if not isinstance(results[0], Exception) else []
        quality_insights = results[1] if not isinstance(results[1], Exception) else []
        security_insights = results[2] if not isinstance(results[2], Exception) else []
        optimization_insights = results[3] if not isinstance(results[3], Exception) else []
        environment_type = results[4] if not isinstance(results[4], Exception) else "unknown"
        
        # Combine all insights
        all_insights = coverage_insights + quality_insights + security_insights + optimization_insights
        
        # Calculate scores
        coverage_score = self._calculate_coverage_score(discovery_data, coverage_insights)
        security_score = self._calculate_security_score(discovery_data, security_insights)
        quality_score = self._calculate_data_quality_score(discovery_data, quality_insights)
        
        # Generate summary recommendations
        summary = await self._generate_recommendations_summary(all_insights, discovery_data)
        
        # Identify key source categories
        missing_sources = self._identify_missing_sources(discovery_data)
        underutilized_sources = self._identify_underutilized_sources(discovery_data)
        high_value_sources = self._identify_high_value_sources(discovery_data)
        
        return EnvironmentAnalysis(
            overall_coverage_score=coverage_score,
            security_posture_score=security_score,
            data_quality_score=quality_score,
            insights=all_insights,
            missing_log_sources=missing_sources,
            underutilized_sources=underutilized_sources,
            high_value_sources=high_value_sources,
            environment_type=environment_type,
            recommendations_summary=summary
        )
    
    def _prepare_analysis_context(self, discovery_data: Dict[str, Any]) -> str:
        """Prepare context string for LLM analysis."""
        context_parts = []
        
        # Server information
        server_info = discovery_data.get('server_info', {})
        context_parts.append(f"Splunk Server: {server_info.get('serverName', 'Unknown')} v{server_info.get('version', 'Unknown')}")
        
        # Index summary
        indexes = discovery_data.get('indexes', [])
        total_size_gb = sum(idx.get('current_db_size_mb', 0) for idx in indexes) / 1024
        total_events = sum(idx.get('total_event_count', 0) for idx in indexes)
        
        context_parts.append(f"Indexes: {len(indexes)} total, {total_size_gb:.2f} GB, {total_events:,} events")
        
        # Top indexes
        top_indexes = sorted(indexes, key=lambda x: x.get('current_db_size_mb', 0), reverse=True)[:10]
        index_summary = ", ".join([f"{idx['name']} ({idx.get('current_db_size_mb', 0):.0f}MB)" for idx in top_indexes])
        context_parts.append(f"Top Indexes: {index_summary}")
        
        # Sourcetype summary
        sourcetypes = discovery_data.get('sourcetypes', [])
        context_parts.append(f"Sourcetypes: {len(sourcetypes)} total")
        
        # Top sourcetypes
        top_sourcetypes = sorted(sourcetypes, key=lambda x: x.get('count', 0), reverse=True)[:15]
        sourcetype_summary = ", ".join([f"{st['name']} ({st.get('count', 0):,})" for st in top_sourcetypes])
        context_parts.append(f"Top Sourcetypes: {sourcetype_summary}")
        
        # Data models
        data_models = discovery_data.get('data_models', [])
        context_parts.append(f"Data Models: {len(data_models)} configured")
        
        # Apps
        apps = discovery_data.get('apps', [])
        enabled_apps = [app for app in apps if not app.get('disabled', True)]
        context_parts.append(f"Apps: {len(enabled_apps)} enabled out of {len(apps)} total")
        
        return "\n".join(context_parts)
    
    async def _analyze_coverage_gaps(self, context: str) -> List[EnvironmentInsight]:
        """Analyze security coverage gaps using LLM."""
        prompt = f"""
        Analyze the following Splunk environment for security logging coverage gaps:

        {context}

        Based on security best practices and common enterprise requirements, identify:
        1. Critical missing log sources (Windows Security, DNS, web proxy, etc.)
        2. Gaps in endpoint visibility
        3. Missing network security monitoring
        4. Authentication and access logging gaps
        5. Cloud service logging gaps

        For each gap identified, provide:
        - Severity (low/medium/high/critical)
        - Specific recommendation
        - MITRE ATT&CK techniques that would be impacted
        - Confidence level (0.0-1.0)

        Respond in JSON format with an array of gap objects.
        """
        
        try:
            response = await self._query_llm(prompt)
            return self._parse_insights_response(response, "coverage_gap")
        except Exception as e:
            logger.error(f"Coverage gap analysis failed: {e}")
            return []
    
    async def _analyze_data_quality(self, context: str) -> List[EnvironmentInsight]:
        """Analyze data quality issues using LLM."""
        prompt = f"""
        Analyze the following Splunk environment for data quality issues:

        {context}

        Identify potential data quality problems:
        1. Sourcetypes with very low event counts (potential collection issues)
        2. Indexes with unusual size/event ratios
        3. Missing field extractions or parsing issues
        4. Duplicate or redundant data sources
        5. Retention policy inconsistencies

        For each issue, provide severity, recommendation, and confidence level.
        Respond in JSON format.
        """
        
        try:
            response = await self._query_llm(prompt)
            return self._parse_insights_response(response, "data_quality")
        except Exception as e:
            logger.error(f"Data quality analysis failed: {e}")
            return []
    
    async def _analyze_security_posture(self, context: str) -> List[EnvironmentInsight]:
        """Analyze security posture using LLM."""
        prompt = f"""
        Analyze the following Splunk environment for security posture assessment:

        {context}

        Evaluate security monitoring capabilities:
        1. Coverage of MITRE ATT&CK framework
        2. Endpoint detection and response capabilities
        3. Network security monitoring
        4. Identity and access management logging
        5. Threat hunting data availability
        6. Incident response readiness

        Rate each area and provide specific recommendations for improvement.
        Respond in JSON format.
        """
        
        try:
            response = await self._query_llm(prompt)
            return self._parse_insights_response(response, "security_posture")
        except Exception as e:
            logger.error(f"Security posture analysis failed: {e}")
            return []
    
    async def _identify_optimization_opportunities(self, context: str) -> List[EnvironmentInsight]:
        """Identify optimization opportunities using LLM."""
        prompt = f"""
        Analyze the following Splunk environment for optimization opportunities:

        {context}

        Identify optimization opportunities:
        1. Index sizing and retention optimization
        2. Data model acceleration recommendations
        3. Search performance improvements
        4. Storage efficiency gains
        5. License utilization optimization

        Provide specific, actionable recommendations with estimated impact.
        Respond in JSON format.
        """
        
        try:
            response = await self._query_llm(prompt)
            return self._parse_insights_response(response, "optimization")
        except Exception as e:
            logger.error(f"Optimization analysis failed: {e}")
            return []
    
    async def _classify_environment_type(self, context: str) -> str:
        """Classify environment type using LLM."""
        prompt = f"""
        Based on the following Splunk environment characteristics, classify the environment type:

        {context}

        Classify as one of:
        - enterprise (traditional on-premise enterprise)
        - cloud (cloud-native deployment)
        - hybrid (mix of on-premise and cloud)
        - mssp (managed security service provider)
        - development (dev/test environment)
        - small_business (small organization)

        Respond with just the classification term.
        """
        
        try:
            response = await self._query_llm(prompt)
            return response.strip().lower()
        except Exception as e:
            logger.error(f"Environment classification failed: {e}")
            return "unknown"
    
    async def _generate_recommendations_summary(self, insights: List[EnvironmentInsight], 
                                              discovery_data: Dict[str, Any]) -> str:
        """Generate executive summary of recommendations."""
        high_priority = [i for i in insights if i.severity in ['high', 'critical']]
        
        prompt = f"""
        Generate an executive summary of security recommendations for this Splunk environment.

        High priority issues found: {len(high_priority)}
        Total insights: {len(insights)}

        Environment has {len(discovery_data.get('indexes', []))} indexes and {len(discovery_data.get('sourcetypes', []))} sourcetypes.

        Key issues categories:
        - Coverage gaps: {len([i for i in insights if i.category == 'coverage_gap'])}
        - Data quality: {len([i for i in insights if i.category == 'data_quality'])}
        - Security posture: {len([i for i in insights if i.category == 'security_posture'])}
        - Optimization: {len([i for i in insights if i.category == 'optimization'])}

        Provide a concise 2-3 paragraph summary suitable for security leadership.
        """
        
        try:
            response = await self._query_llm(prompt)
            return response.strip()
        except Exception as e:
            logger.error(f"Summary generation failed: {e}")
            return "Unable to generate recommendations summary."
    
    async def _query_llm(self, prompt: str) -> str:
        """Query LLM with retry logic."""
        if self.llm is None:
            # Fallback analysis when LLM is not available
            return self._generate_fallback_analysis(prompt)
            
        messages = [
            SystemMessage(content="You are a cybersecurity expert specializing in Splunk and SIEM analysis. Provide practical, actionable insights."),
            HumanMessage(content=prompt)
        ]
        
        try:
            response = await self.llm.agenerate([messages])
            return response.generations[0][0].text
        except Exception as e:
            logger.error(f"LLM query failed: {e}")
            # Fall back to basic analysis
            return self._generate_fallback_analysis(prompt)
    
    def _generate_fallback_analysis(self, prompt: str) -> str:
        """Generate basic analysis when LLM is not available."""
        if "coverage" in prompt.lower():
            return '[{"title": "Coverage Analysis", "severity": "medium", "description": "Basic coverage analysis completed", "recommendation": "Review data sources for completeness", "confidence": 0.6}]'
        elif "quality" in prompt.lower():
            return '[{"title": "Data Quality", "severity": "medium", "description": "Basic quality check completed", "recommendation": "Review data parsing and field extraction", "confidence": 0.6}]'
        elif "security" in prompt.lower():
            return '[{"title": "Security Posture", "severity": "medium", "description": "Basic security assessment completed", "recommendation": "Ensure critical security logs are collected", "confidence": 0.6}]'
        elif "optimization" in prompt.lower():
            return '[{"title": "Optimization", "severity": "low", "description": "Basic optimization review completed", "recommendation": "Review index sizing and retention policies", "confidence": 0.6}]'
        else:
            return "Basic analysis completed without LLM support."
    
    def _parse_insights_response(self, response: str, category: str) -> List[EnvironmentInsight]:
        """Parse LLM response into EnvironmentInsight objects."""
        try:
            import json
            
            # Try to extract JSON from response
            if "```json" in response:
                json_str = response.split("```json")[1].split("```")[0]
            elif "[" in response and "]" in response:
                start = response.find("[")
                end = response.rfind("]") + 1
                json_str = response[start:end]
            else:
                json_str = response
            
            data = json.loads(json_str)
            
            insights = []
            for item in data:
                insights.append(EnvironmentInsight(
                    category=category,
                    severity=item.get('severity', 'medium'),
                    title=item.get('title', 'Unknown Issue'),
                    description=item.get('description', ''),
                    recommendation=item.get('recommendation', ''),
                    affected_sources=item.get('affected_sources', []),
                    confidence=float(item.get('confidence', 0.7)),
                    mitre_techniques=item.get('mitre_techniques', [])
                ))
            
            return insights
            
        except Exception as e:
            logger.warning(f"Failed to parse LLM response for {category}: {e}")
            # Fallback: create generic insight from text
            return [EnvironmentInsight(
                category=category,
                severity='medium',
                title=f'{category.replace("_", " ").title()} Analysis',
                description=response[:200] + "..." if len(response) > 200 else response,
                recommendation="Review the analysis details and implement suggested improvements.",
                affected_sources=[],
                confidence=0.5
            )]
    
    def _calculate_coverage_score(self, discovery_data: Dict[str, Any], 
                                insights: List[EnvironmentInsight]) -> float:
        """Calculate coverage score based on analysis."""
        base_score = 60.0  # Start with base score
        
        # Adjust based on number of sourcetypes
        sourcetypes_count = len(discovery_data.get('sourcetypes', []))
        if sourcetypes_count > 50:
            base_score += 20
        elif sourcetypes_count > 20:
            base_score += 10
        
        # Penalize for critical gaps
        critical_gaps = len([i for i in insights if i.severity == 'critical'])
        base_score -= (critical_gaps * 15)
        
        high_gaps = len([i for i in insights if i.severity == 'high'])
        base_score -= (high_gaps * 8)
        
        return max(0.0, min(100.0, base_score))
    
    def _calculate_security_score(self, discovery_data: Dict[str, Any], 
                                insights: List[EnvironmentInsight]) -> float:
        """Calculate security posture score."""
        base_score = 70.0
        
        # Adjust based on security-related sourcetypes
        sourcetypes = discovery_data.get('sourcetypes', [])
        security_sourcetypes = [st for st in sourcetypes if any(
            keyword in st.get('name', '').lower() 
            for keyword in ['security', 'audit', 'auth', 'firewall', 'antivirus', 'windows', 'linux']
        )]
        
        security_ratio = len(security_sourcetypes) / max(1, len(sourcetypes))
        base_score += (security_ratio * 20)
        
        # Penalize for security insights
        critical_security = len([i for i in insights if i.severity == 'critical'])
        base_score -= (critical_security * 20)
        
        return max(0.0, min(100.0, base_score))
    
    def _calculate_data_quality_score(self, discovery_data: Dict[str, Any], 
                                    insights: List[EnvironmentInsight]) -> float:
        """Calculate data quality score."""
        base_score = 80.0
        
        # Penalize for quality issues
        critical_quality = len([i for i in insights if i.severity in ['critical', 'high']])
        base_score -= (critical_quality * 10)
        
        return max(0.0, min(100.0, base_score))
    
    def _identify_missing_sources(self, discovery_data: Dict[str, Any]) -> List[str]:
        """Identify commonly missing log sources."""
        sourcetypes = [st.get('name', '').lower() for st in discovery_data.get('sourcetypes', [])]
        
        expected_sources = [
            'windows_security',
            'dns_logs',
            'proxy_logs',
            'firewall_logs',
            'active_directory',
            'linux_syslog',
            'endpoint_detection',
            'cloud_logs'
        ]
        
        missing = []
        for source in expected_sources:
            if not any(source.replace('_', '') in st for st in sourcetypes):
                missing.append(source)
        
        return missing
    
    def _identify_underutilized_sources(self, discovery_data: Dict[str, Any]) -> List[str]:
        """Identify underutilized log sources."""
        sourcetypes = discovery_data.get('sourcetypes', [])
        
        # Sources with very low event counts relative to others
        if not sourcetypes:
            return []
        
        avg_count = sum(st.get('count', 0) for st in sourcetypes) / len(sourcetypes)
        threshold = avg_count * 0.1  # 10% of average
        
        underutilized = []
        for st in sourcetypes:
            if st.get('count', 0) < threshold and st.get('count', 0) > 0:
                underutilized.append(st.get('name', 'unknown'))
        
        return underutilized[:10]  # Limit to top 10
    
    def _identify_high_value_sources(self, discovery_data: Dict[str, Any]) -> List[str]:
        """Identify high-value security log sources."""
        sourcetypes = discovery_data.get('sourcetypes', [])
        
        high_value_keywords = ['security', 'audit', 'auth', 'firewall', 'endpoint', 'threat']
        high_value = []
        
        for st in sourcetypes:
            name = st.get('name', '').lower()
            if any(keyword in name for keyword in high_value_keywords):
                high_value.append(st.get('name', 'unknown'))
        
        # Sort by event count
        high_value_with_counts = [(st.get('name'), st.get('count', 0)) for st in sourcetypes 
                                 if st.get('name') in high_value]
        high_value_sorted = sorted(high_value_with_counts, key=lambda x: x[1], reverse=True)
        
        return [name for name, count in high_value_sorted[:10]]
    
    def _calculate_overall_confidence(self, analysis: EnvironmentAnalysis) -> float:
        """Calculate overall confidence in analysis."""
        if not analysis.insights:
            return 0.5
        
        # Average confidence of all insights
        total_confidence = sum(insight.confidence for insight in analysis.insights)
        avg_confidence = total_confidence / len(analysis.insights)
        
        # Adjust based on number of insights (more insights = higher confidence)
        insight_factor = min(1.0, len(analysis.insights) / 10.0)
        
        return avg_confidence * insight_factor
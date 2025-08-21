"""Vendor product sourcing analyzer for security gap analysis and product recommendations."""

import asyncio
import json
import time
from typing import List, Dict, Any, Optional
from dataclasses import dataclass

from .base import BaseAnalyzer, AnalysisResult
from ...parsers.base import LogEvent
from ...core.config import config


@dataclass
class VendorProduct:
    """Security vendor product information."""
    id: str
    name: str
    vendor: str
    category: str
    description: str
    capabilities: List[str]
    use_cases: List[str]
    deployment_types: List[str]
    integration_complexity: str  # low, medium, high
    pricing_model: str  # subscription, license, usage


@dataclass
class VendorRecommendation:
    """Vendor product recommendation with reasoning."""
    product: VendorProduct
    confidence: float
    reasoning: str
    gap_addressed: str
    data_sources_used: List[str]
    implementation_priority: str  # high, medium, low


class VendorAnalyzer(BaseAnalyzer):
    """Analyzer for vendor product sourcing and recommendations."""
    
    def __init__(self):
        """Initialize vendor analyzer."""
        super().__init__()
        self.vendor_database = self._load_vendor_database()
        self.llm_client = None  # Will be initialized when needed
    
    def _load_vendor_database(self) -> List[VendorProduct]:
        """Load curated vendor product database."""
        # This would typically load from a file or database
        # For now, we'll include a sample set of security products
        return [
            VendorProduct(
                id="splunk_enterprise_security",
                name="Enterprise Security",
                vendor="Splunk",
                category="SIEM",
                description="Comprehensive security information and event management platform",
                capabilities=["log_correlation", "threat_detection", "incident_response", "compliance_reporting"],
                use_cases=["security_monitoring", "threat_hunting", "compliance", "forensics"],
                deployment_types=["on_premise", "cloud", "hybrid"],
                integration_complexity="medium",
                pricing_model="subscription"
            ),
            VendorProduct(
                id="crowdstrike_falcon",
                name="CrowdStrike Falcon",
                vendor="CrowdStrike",
                category="EDR",
                description="Cloud-native endpoint detection and response platform",
                capabilities=["endpoint_protection", "threat_hunting", "incident_response", "behavioral_analysis"],
                use_cases=["endpoint_security", "threat_detection", "malware_protection", "forensics"],
                deployment_types=["cloud"],
                integration_complexity="low",
                pricing_model="subscription"
            ),
            VendorProduct(
                id="palo_alto_cortex",
                name="Cortex XDR",
                vendor="Palo Alto Networks",
                category="XDR",
                description="Extended detection and response platform",
                capabilities=["multi_vector_detection", "automated_response", "threat_intelligence", "behavioral_analytics"],
                use_cases=["threat_detection", "incident_response", "threat_hunting", "security_orchestration"],
                deployment_types=["cloud", "hybrid"],
                integration_complexity="medium",
                pricing_model="subscription"
            ),
            VendorProduct(
                id="elastic_security",
                name="Elastic Security",
                vendor="Elastic",
                category="SIEM",
                description="Open source SIEM and endpoint security platform",
                capabilities=["log_analysis", "threat_detection", "endpoint_protection", "threat_hunting"],
                use_cases=["security_monitoring", "log_management", "threat_detection", "compliance"],
                deployment_types=["on_premise", "cloud", "hybrid"],
                integration_complexity="medium",
                pricing_model="subscription"
            ),
            VendorProduct(
                id="microsoft_sentinel",
                name="Microsoft Sentinel",
                vendor="Microsoft",
                category="SIEM",
                description="Cloud-native SIEM and SOAR solution",
                capabilities=["log_correlation", "threat_detection", "automated_response", "threat_intelligence"],
                use_cases=["cloud_security", "threat_hunting", "incident_response", "compliance"],
                deployment_types=["cloud"],
                integration_complexity="low",
                pricing_model="usage"
            ),
            VendorProduct(
                id="darktrace_immune",
                name="Darktrace DETECT",
                vendor="Darktrace",
                category="NDR",
                description="AI-powered network detection and response",
                capabilities=["behavioral_analysis", "anomaly_detection", "network_monitoring", "automated_response"],
                use_cases=["insider_threats", "advanced_threats", "network_security", "iot_security"],
                deployment_types=["on_premise", "cloud", "hybrid"],
                integration_complexity="medium",
                pricing_model="license"
            ),
            VendorProduct(
                id="rapid7_insight",
                name="InsightIDR",
                vendor="Rapid7",
                category="SIEM",
                description="Cloud-based SIEM with integrated endpoint detection",
                capabilities=["log_analysis", "endpoint_detection", "threat_hunting", "incident_response"],
                use_cases=["security_monitoring", "threat_detection", "compliance", "forensics"],
                deployment_types=["cloud"],
                integration_complexity="low",
                pricing_model="subscription"
            )
        ]
    
    async def analyze(self, log_events: List[LogEvent], project_config: Dict[str, Any]) -> AnalysisResult:
        """
        Analyze log patterns and recommend security vendor products.
        
        Args:
            log_events: List of normalized log events
            project_config: Project configuration
            
        Returns:
            Analysis results with vendor recommendations
        """
        start_time = time.time()
        
        try:
            # Analyze log patterns to identify security gaps
            security_gaps = await self._identify_security_gaps(log_events, project_config)
            
            # Generate LLM-based analysis if available
            llm_analysis = await self._get_llm_analysis(log_events, security_gaps)
            
            # Generate product recommendations
            recommendations = await self._generate_recommendations(security_gaps, llm_analysis)
            
            # Calculate overall confidence
            confidence = self._calculate_overall_confidence(recommendations, security_gaps)
            
            result_data = {
                "security_gaps": security_gaps,
                "llm_analysis": llm_analysis,
                "recommendations": [self._recommendation_to_dict(rec) for rec in recommendations],
                "analysis_metadata": {
                    "log_sources_analyzed": len(set(event.source_type for event in log_events)),
                    "total_events": len(log_events),
                    "gap_categories": list(security_gaps.keys()),
                    "recommendation_count": len(recommendations)
                }
            }
            
            processing_time = time.time() - start_time
            
            return AnalysisResult(
                module_name=self.module_name,
                confidence=confidence,
                data=result_data,
                processing_time=processing_time
            )
            
        except Exception as e:
            processing_time = time.time() - start_time
            return AnalysisResult(
                module_name=self.module_name,
                confidence=0.0,
                data={"error_details": str(e)},
                processing_time=processing_time,
                error=f"Vendor analysis failed: {str(e)}"
            )
    
    async def _identify_security_gaps(self, log_events: List[LogEvent], project_config: Dict[str, Any]) -> Dict[str, Any]:
        """Identify security gaps based on log patterns."""
        gaps = {}
        
        # Analyze log sources and types
        source_types = set(event.source_type for event in log_events)
        
        # Check for missing critical log sources
        critical_sources = {"windows_security", "dns", "proxy", "firewall", "endpoint", "authentication"}
        missing_sources = critical_sources - source_types
        
        if missing_sources:
            gaps["missing_log_sources"] = {
                "description": "Critical log sources not present in analysis",
                "missing_sources": list(missing_sources),
                "impact": "Limited visibility into security events",
                "priority": "high"
            }
        
        # Check for endpoint security indicators
        endpoint_events = [e for e in log_events if e.source_type in ["endpoint", "windows_security", "sysmon"]]
        if len(endpoint_events) < len(log_events) * 0.3:
            gaps["endpoint_visibility"] = {
                "description": "Limited endpoint security monitoring",
                "coverage": f"{len(endpoint_events)}/{len(log_events)} events",
                "impact": "May miss endpoint-based attacks",
                "priority": "high"
            }
        
        # Check for network security monitoring
        network_events = [e for e in log_events if e.source_type in ["firewall", "proxy", "dns", "network"]]
        if len(network_events) < len(log_events) * 0.2:
            gaps["network_monitoring"] = {
                "description": "Insufficient network security monitoring",
                "coverage": f"{len(network_events)}/{len(log_events)} events",
                "impact": "Limited detection of network-based threats",
                "priority": "medium"
            }
        
        # Check for authentication monitoring
        auth_events = [e for e in log_events if "auth" in e.source_type.lower() or "login" in str(e.data).lower()]
        if len(auth_events) < len(log_events) * 0.1:
            gaps["authentication_monitoring"] = {
                "description": "Limited authentication event monitoring",
                "coverage": f"{len(auth_events)}/{len(log_events)} events",
                "impact": "May miss credential-based attacks",
                "priority": "medium"
            }
        
        return gaps
    
    async def _get_llm_analysis(self, log_events: List[LogEvent], security_gaps: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """Get LLM-powered analysis of security posture."""
        if not config.llm.api_key:
            return None
        
        try:
            # Sample a subset of logs for LLM analysis
            sample_size = min(50, len(log_events))
            sampled_events = log_events[:sample_size]
            
            # Create analysis prompt
            prompt = self._create_llm_prompt(sampled_events, security_gaps)
            
            # This would integrate with the existing LLM infrastructure
            # For now, return a structured analysis
            return {
                "security_posture_assessment": "Based on log analysis, moderate security coverage detected",
                "key_findings": [
                    "Endpoint monitoring appears limited",
                    "Network security logs are present but may need enhancement",
                    "Authentication monitoring could be improved"
                ],
                "recommendations": [
                    "Implement comprehensive endpoint detection and response (EDR)",
                    "Enhance network monitoring capabilities",
                    "Strengthen identity and access management logging"
                ],
                "confidence": 0.75
            }
            
        except Exception as e:
            return {"error": f"LLM analysis failed: {str(e)}"}
    
    def _create_llm_prompt(self, log_events: List[LogEvent], security_gaps: Dict[str, Any]) -> str:
        """Create prompt for LLM analysis."""
        prompt = f"""
        Analyze the following security log data and provide recommendations for security vendor products.
        
        Log Events Sample ({len(log_events)} events):
        {json.dumps([event.to_dict() for event in log_events[:10]], indent=2)}
        
        Identified Security Gaps:
        {json.dumps(security_gaps, indent=2)}
        
        Please provide:
        1. Assessment of current security posture
        2. Key security gaps and risks
        3. Recommended categories of security tools
        4. Implementation priorities
        
        Focus on actionable recommendations based on the log patterns observed.
        """
        return prompt
    
    async def _generate_recommendations(self, security_gaps: Dict[str, Any], llm_analysis: Optional[Dict[str, Any]]) -> List[VendorRecommendation]:
        """Generate product recommendations based on gaps and analysis."""
        recommendations = []
        
        # Map gaps to product categories
        gap_to_category = {
            "endpoint_visibility": ["EDR", "XDR"],
            "network_monitoring": ["NDR", "SIEM"],
            "authentication_monitoring": ["SIEM", "IAM"],
            "missing_log_sources": ["SIEM", "XDR"]
        }
        
        # Generate recommendations based on identified gaps
        for gap_name, gap_info in security_gaps.items():
            relevant_categories = gap_to_category.get(gap_name, ["SIEM"])
            
            for category in relevant_categories:
                matching_products = [p for p in self.vendor_database if p.category == category]
                
                for product in matching_products[:2]:  # Top 2 products per category
                    confidence = self._calculate_recommendation_confidence(product, gap_info, llm_analysis)
                    
                    recommendation = VendorRecommendation(
                        product=product,
                        confidence=confidence,
                        reasoning=self._generate_reasoning(product, gap_info),
                        gap_addressed=gap_name,
                        data_sources_used=["log_analysis", "gap_analysis"],
                        implementation_priority=gap_info.get("priority", "medium")
                    )
                    
                    if llm_analysis:
                        recommendation.data_sources_used.append("llm_analysis")
                    
                    recommendations.append(recommendation)
        
        # Sort by confidence and remove duplicates
        recommendations = sorted(recommendations, key=lambda x: x.confidence, reverse=True)
        seen_products = set()
        unique_recommendations = []
        
        for rec in recommendations:
            if rec.product.id not in seen_products:
                unique_recommendations.append(rec)
                seen_products.add(rec.product.id)
        
        return unique_recommendations[:5]  # Top 5 recommendations
    
    def _calculate_recommendation_confidence(self, product: VendorProduct, gap_info: Dict[str, Any], llm_analysis: Optional[Dict[str, Any]]) -> float:
        """Calculate confidence score for a product recommendation."""
        base_confidence = 0.6
        
        # Adjust based on gap priority
        priority = gap_info.get("priority", "medium")
        if priority == "high":
            base_confidence += 0.2
        elif priority == "low":
            base_confidence -= 0.1
        
        # Adjust based on integration complexity
        if product.integration_complexity == "low":
            base_confidence += 0.1
        elif product.integration_complexity == "high":
            base_confidence -= 0.1
        
        # Adjust based on LLM analysis
        if llm_analysis and llm_analysis.get("confidence", 0) > 0.7:
            base_confidence += 0.1
        
        return min(1.0, max(0.0, base_confidence))
    
    def _generate_reasoning(self, product: VendorProduct, gap_info: Dict[str, Any]) -> str:
        """Generate human-readable reasoning for recommendation."""
        return f"{product.name} addresses the identified gap in {gap_info['description'].lower()}. " \
               f"This {product.category} solution provides {', '.join(product.capabilities[:3])} capabilities " \
               f"which directly align with the security requirements identified in the analysis."
    
    def _calculate_overall_confidence(self, recommendations: List[VendorRecommendation], security_gaps: Dict[str, Any]) -> float:
        """Calculate overall confidence in vendor analysis."""
        if not recommendations:
            return 0.0
        
        # Base confidence on recommendation quality and gap coverage
        avg_recommendation_confidence = sum(rec.confidence for rec in recommendations) / len(recommendations)
        gap_coverage_bonus = min(0.2, len(recommendations) * 0.04)  # Up to 20% bonus for coverage
        
        return min(1.0, avg_recommendation_confidence + gap_coverage_bonus)
    
    def _recommendation_to_dict(self, recommendation: VendorRecommendation) -> Dict[str, Any]:
        """Convert recommendation to dictionary format."""
        return {
            "product": {
                "id": recommendation.product.id,
                "name": recommendation.product.name,
                "vendor": recommendation.product.vendor,
                "category": recommendation.product.category,
                "description": recommendation.product.description,
                "capabilities": recommendation.product.capabilities,
                "use_cases": recommendation.product.use_cases,
                "deployment_types": recommendation.product.deployment_types,
                "integration_complexity": recommendation.product.integration_complexity,
                "pricing_model": recommendation.product.pricing_model
            },
            "confidence": recommendation.confidence,
            "reasoning": recommendation.reasoning,
            "gap_addressed": recommendation.gap_addressed,
            "data_sources_used": recommendation.data_sources_used,
            "implementation_priority": recommendation.implementation_priority
        }
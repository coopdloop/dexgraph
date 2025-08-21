"""Production LangGraph workflow for multi-step threat analysis with LangSmith tracing."""

import json
import time
import uuid
from typing import List, Dict, Any, TypedDict
from datetime import datetime

from langsmith import traceable
from langgraph.graph import StateGraph, END

from .llm_client import traced_llm_client
from ..core.exceptions import AnalysisError


class ThreatAnalysisState(TypedDict):
    """State object for threat analysis workflow."""
    events: List[Dict[str, Any]]
    analysis_id: str
    analysis_run_id: int
    initial_analysis: str
    threat_classification: Dict[str, Any]
    refined_analysis: str
    detections: List[Dict[str, Any]]
    sigma_rules: List[str]
    confidence_score: float
    iteration: int
    recommendations: List[str]
    mitre_techniques: List[str]
    processing_time: float


class ThreatAnalysisWorkflow:
    """Production LangGraph workflow for multi-step threat analysis with comprehensive tracing."""
    
    def __init__(self):
        """Initialize the threat analysis workflow."""
        self.llm_client = traced_llm_client
        self.workflow = self._build_workflow()
    
    def _build_workflow(self):
        """Build the LangGraph workflow with tracing."""
        # Create StateGraph
        workflow = StateGraph(ThreatAnalysisState)
        
        # Add nodes (analysis steps)
        workflow.add_node("step_initial_analysis", self.initial_analysis)
        workflow.add_node("step_classify_threats", self.classify_threats)
        workflow.add_node("step_refine_analysis", self.refine_analysis)
        workflow.add_node("step_generate_detections", self.generate_detections)
        workflow.add_node("step_create_sigma_rules", self.create_sigma_rules)
        workflow.add_node("step_final_recommendations", self.final_recommendations)
        
        # Set entry point
        workflow.set_entry_point("step_initial_analysis")
        
        # Define workflow edges (execution flow)
        workflow.add_edge("step_initial_analysis", "step_classify_threats")
        workflow.add_edge("step_classify_threats", "step_refine_analysis")
        workflow.add_edge("step_refine_analysis", "step_generate_detections")
        workflow.add_edge("step_generate_detections", "step_create_sigma_rules")
        workflow.add_edge("step_create_sigma_rules", "step_final_recommendations")
        workflow.add_edge("step_final_recommendations", END)
        
        return workflow.compile()
    
    @traceable(name="threat_analysis_workflow_execution")
    async def analyze(self, 
                     events: List[Dict[str, Any]], 
                     analysis_run_id: int,
                     project_config: Dict[str, Any] = None) -> ThreatAnalysisState:
        """
        Execute the complete threat analysis workflow.
        
        Args:
            events: Security events to analyze
            analysis_run_id: Database analysis run ID
            project_config: Project configuration
        
        Returns:
            Complete analysis results with tracing
        """
        start_time = time.time()
        analysis_id = str(uuid.uuid4())
        
        # Initialize workflow state with tracing metadata
        initial_state = ThreatAnalysisState(
            events=events,
            analysis_id=analysis_id,
            analysis_run_id=analysis_run_id,
            initial_analysis="",
            threat_classification={},
            refined_analysis="",
            detections=[],
            sigma_rules=[],
            confidence_score=0.0,
            iteration=0,
            recommendations=[],
            mitre_techniques=[],
            processing_time=0.0
        )
        
        try:
            # Execute the workflow with tracing
            result = await self.workflow.ainvoke(initial_state, config={
                "metadata": {
                    "analysis_id": analysis_id,
                    "analysis_run_id": analysis_run_id,
                    "event_count": len(events),
                    "project_name": project_config.get("name", "unknown") if project_config else "unknown"
                }
            })
            
            # Update processing time
            result["processing_time"] = time.time() - start_time
            
            return result
            
        except Exception as e:
            raise AnalysisError(f"Threat analysis workflow failed: {e}")
    
    @traceable(name="initial_threat_analysis")
    async def initial_analysis(self, state: ThreatAnalysisState) -> ThreatAnalysisState:
        """Step 1: Initial threat analysis with tracing."""
        system_prompt = """You are an expert cybersecurity analyst specializing in threat detection and incident response."""
        
        prompt = """Analyze these security log events and provide an initial threat assessment:

Tasks:
1. Identify the types of security events present
2. Assess potential threat indicators
3. Note any suspicious patterns or anomalies
4. Provide initial severity assessment (LOW/MEDIUM/HIGH/CRITICAL)
5. Identify any obvious attack patterns

Be thorough but concise in your analysis."""
        
        # Custom metadata for this step
        metadata = {
            "step": "initial_analysis",
            "analysis_id": state["analysis_id"],
            "analysis_run_id": state["analysis_run_id"],
            "event_count": len(state["events"])
        }
        
        analysis = await self.llm_client.analyze_events(
            state["events"], 
            prompt, 
            system_prompt,
            metadata=metadata
        )
        
        state["initial_analysis"] = analysis
        state["iteration"] = 1
        return state
    
    @traceable(name="classify_threat_types")
    async def classify_threats(self, state: ThreatAnalysisState) -> ThreatAnalysisState:
        """Step 2: Detailed threat classification with tracing."""
        prompt = f"""Based on the initial analysis, classify and categorize the threats:

Initial Analysis:
{state['initial_analysis']}

Tasks:
1. Map events to MITRE ATT&CK techniques (provide technique IDs)
2. Classify attack types (e.g., credential stuffing, lateral movement, data exfiltration)
3. Identify kill chain stages present
4. Assess threat actor behavior patterns
5. Determine if this appears to be automated or human-driven

Provide structured output with specific technique IDs and classifications."""
        
        metadata = {
            "step": "classify_threats",
            "analysis_id": state["analysis_id"],
            "previous_analysis_length": len(state["initial_analysis"])
        }
        
        classification = await self.llm_client.analyze_events(
            state["events"], 
            prompt,
            metadata=metadata
        )
        
        # Extract structured data
        mitre_techniques = self._extract_mitre_techniques(classification)
        
        state["threat_classification"] = {
            "analysis": classification,
            "mitre_techniques": mitre_techniques,
            "attack_types": self._extract_attack_types(classification)
        }
        state["mitre_techniques"] = mitre_techniques
        state["iteration"] = 2
        return state
    
    @traceable(name="refine_threat_analysis")
    async def refine_analysis(self, state: ThreatAnalysisState) -> ThreatAnalysisState:
        """Step 3: Refine analysis with additional context and tracing."""
        prompt = f"""Refine the threat analysis with deeper investigation:

Initial Analysis:
{state['initial_analysis']}

Threat Classification:
{state['threat_classification']['analysis']}

Tasks:
1. Build timeline of attack progression
2. Identify indicators of compromise (IOCs)
3. Assess business impact and urgency
4. Determine containment priorities
5. Identify potential attribution or campaign indicators
6. Calculate overall confidence score (0-100)

Provide a comprehensive refined analysis."""
        
        metadata = {
            "step": "refine_analysis",
            "analysis_id": state["analysis_id"],
            "mitre_techniques_found": len(state["mitre_techniques"]),
            "attack_types_found": len(state["threat_classification"].get("attack_types", []))
        }
        
        refined = await self.llm_client.analyze_events(
            state["events"], 
            prompt,
            metadata=metadata
        )
        
        state["refined_analysis"] = refined
        state["confidence_score"] = self._extract_confidence(refined)
        state["iteration"] = 3
        return state
    
    @traceable(name="generate_structured_detections")
    async def generate_detections(self, state: ThreatAnalysisState) -> ThreatAnalysisState:
        """Step 4: Generate structured detection objects with tracing."""
        prompt = f"""Generate structured threat detections based on the analysis:

Refined Analysis:
{state['refined_analysis']}

Create detections in this JSON format for each threat found:
{{
  "id": "unique_detection_id",
  "title": "Detection Title",
  "description": "Detailed description",
  "severity": "LOW|MEDIUM|HIGH|CRITICAL",
  "confidence": 0.0-1.0,
  "mitre_techniques": ["T1234"],
  "affected_assets": ["hostnames"],
  "iocs": ["indicators"],
  "recommended_actions": ["action1", "action2"]
}}

Generate multiple detections if multiple threats are present."""
        
        metadata = {
            "step": "generate_detections",
            "analysis_id": state["analysis_id"],
            "confidence_score": state["confidence_score"],
            "mitre_techniques": state["mitre_techniques"]
        }
        
        detections_text = await self.llm_client.analyze_events(
            state["events"], 
            prompt,
            metadata=metadata
        )
        
        # Parse detections
        detections = self._parse_detections(detections_text)
        
        state["detections"] = detections
        state["iteration"] = 4
        return state
    
    @traceable(name="create_sigma_detection_rules")
    async def create_sigma_rules(self, state: ThreatAnalysisState) -> ThreatAnalysisState:
        """Step 5: Generate SIGMA rules for detections with tracing."""
        prompt = f"""Create SIGMA detection rules for the identified threats:

Detections:
{json.dumps(state['detections'], indent=2)}

Generate valid SIGMA rules in YAML format for each major threat.
Include proper metadata, detection logic, and false positive considerations.
Focus on the most critical detections first.

Format each rule properly with title, id, description, detection logic, etc."""
        
        metadata = {
            "step": "create_sigma_rules",
            "analysis_id": state["analysis_id"],
            "detection_count": len(state["detections"]),
            "high_severity_detections": len([d for d in state["detections"] if d.get("severity") in ["HIGH", "CRITICAL"]])
        }
        
        sigma_rules_text = await self.llm_client.analyze_events(
            state["events"], 
            prompt,
            metadata=metadata
        )
        
        # Split into individual rules
        rules = self._parse_sigma_rules(sigma_rules_text)
        
        state["sigma_rules"] = rules
        state["iteration"] = 5
        return state
    
    @traceable(name="generate_final_recommendations")
    async def final_recommendations(self, state: ThreatAnalysisState) -> ThreatAnalysisState:
        """Step 6: Generate final recommendations and summary with tracing."""
        prompt = f"""Provide final recommendations based on the complete analysis:

Analysis Summary:
- Confidence Score: {state['confidence_score']}
- Detections Generated: {len(state['detections'])}
- SIGMA Rules Created: {len(state['sigma_rules'])}
- MITRE Techniques: {', '.join(state['mitre_techniques'])}

Provide:
1. Immediate containment actions
2. Investigation priorities
3. Long-term security improvements
4. Monitoring recommendations
5. Communication plan for stakeholders

Keep recommendations specific and actionable."""
        
        metadata = {
            "step": "final_recommendations",
            "analysis_id": state["analysis_id"],
            "final_confidence": state["confidence_score"],
            "total_detections": len(state["detections"]),
            "total_sigma_rules": len(state["sigma_rules"]),
            "mitre_technique_count": len(state["mitre_techniques"])
        }
        
        recommendations_text = await self.llm_client.analyze_events(
            state["events"], 
            prompt,
            metadata=metadata
        )
        
        state["recommendations"] = self._parse_recommendations(recommendations_text)
        state["iteration"] = 6
        return state
    
    def _extract_mitre_techniques(self, text: str) -> List[str]:
        """Extract MITRE technique IDs from text."""
        import re
        techniques = re.findall(r'T\d{4}(?:\.\d{3})?', text)
        return list(set(techniques))  # Remove duplicates
    
    def _extract_attack_types(self, text: str) -> List[str]:
        """Extract attack types from classification."""
        attack_keywords = ['brute force', 'lateral movement', 'privilege escalation', 
                          'data exfiltration', 'reconnaissance', 'persistence']
        found_attacks = []
        for keyword in attack_keywords:
            if keyword.lower() in text.lower():
                found_attacks.append(keyword.title())
        return found_attacks
    
    def _extract_confidence(self, text: str) -> float:
        """Extract confidence score from text."""
        import re
        confidence_pattern = r'confidence.*?([0-9]+(?:\.[0-9]+)?)'
        match = re.search(confidence_pattern, text.lower())
        if match:
            score = float(match.group(1))
            return score / 100 if score > 1 else score
        return 0.75  # Default confidence
    
    def _parse_detections(self, text: str) -> List[Dict[str, Any]]:
        """Parse detection objects from LLM response."""
        try:
            # Try to find JSON objects in the text
            import re
            json_matches = re.findall(r'\{[^{}]*\}', text, re.DOTALL)
            detections = []
            for match in json_matches[:5]:  # Limit to first 5
                try:
                    det = json.loads(match)
                    detections.append(det)
                except:
                    continue
            return detections if detections else self._create_default_detections()
        except:
            return self._create_default_detections()
    
    def _create_default_detections(self) -> List[Dict[str, Any]]:
        """Create default detections when parsing fails."""
        return [
            {
                "id": f"workflow_detection_{uuid.uuid4().hex[:8]}",
                "title": "Security Event Analysis",
                "description": "Security events requiring investigation based on workflow analysis",
                "severity": "MEDIUM",
                "confidence": 0.75,
                "mitre_techniques": [],
                "affected_assets": [],
                "recommended_actions": ["Review security events", "Investigate patterns"]
            }
        ]
    
    def _parse_sigma_rules(self, text: str) -> List[str]:
        """Parse SIGMA rules from text."""
        rules = text.split('---')
        return [rule.strip() for rule in rules if 'title:' in rule]
    
    def _parse_recommendations(self, text: str) -> List[str]:
        """Parse recommendations from text."""
        lines = text.split('\n')
        recommendations = []
        for line in lines:
            line = line.strip()
            if line and (line.startswith('-') or line.startswith('•') or line[0].isdigit()):
                recommendations.append(line.lstrip('-•0123456789. '))
        return recommendations[:15]  # Limit to 15 recommendations


# Global workflow instance
threat_analysis_workflow = ThreatAnalysisWorkflow()
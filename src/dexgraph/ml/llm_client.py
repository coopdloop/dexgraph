"""Traced LLM client for DexGraph threat analysis."""

import os
from typing import List, Dict, Any, Optional
from langsmith import traceable
from langchain_openai import ChatOpenAI
from langchain_anthropic import ChatAnthropic
from langchain_core.messages import HumanMessage, SystemMessage

from ..core.config import config


class TracedLLMClient:
    """Enhanced LLM client with LangSmith tracing for DexGraph threat analysis."""
    
    def __init__(self):
        """Initialize traced LLM client with configured provider."""
        self.provider = config.llm.provider
        self.model = config.llm.model
        self.api_key = config.llm.api_key
        
        # Initialize LangSmith tracing
        self._setup_langsmith()
        
        if not self.api_key:
            raise ValueError("No API key configured. Set OPENAI_API_KEY or ANTHROPIC_API_KEY")
        
        # Initialize LangChain LLM clients with tracing
        if self.provider == 'openai':
            self.client = ChatOpenAI(
                model=self.model,
                api_key=self.api_key,
                temperature=config.llm.temperature,
                max_tokens=config.llm.max_tokens
            )
        elif self.provider == 'anthropic':
            self.client = ChatAnthropic(
                model=self.model,
                api_key=self.api_key,
                temperature=config.llm.temperature,
                max_tokens=config.llm.max_tokens
            )
        else:
            raise ValueError(f"Unsupported provider: {self.provider}")
    
    def _setup_langsmith(self):
        """Setup LangSmith environment variables for tracing."""
        if config.langsmith.tracing and config.langsmith.api_key:
            os.environ["LANGSMITH_TRACING"] = "true"
            os.environ["LANGSMITH_ENDPOINT"] = config.langsmith.endpoint
            os.environ["LANGSMITH_API_KEY"] = config.langsmith.api_key
            os.environ["LANGSMITH_PROJECT"] = config.langsmith.project
    
    @traceable(name="analyze_security_events")
    async def analyze_events(self, 
                           events: List[Dict], 
                           prompt: str, 
                           system_prompt: str = None,
                           metadata: Optional[Dict[str, Any]] = None) -> str:
        """
        Send events to LLM for analysis with tracing.
        
        Args:
            events: List of security events to analyze
            prompt: Analysis prompt
            system_prompt: Optional system prompt
            metadata: Optional metadata for tracing (confidence scores, MITRE techniques, etc.)
        
        Returns:
            LLM analysis response
        """
        try:
            # Prepare messages
            messages = []
            if system_prompt:
                messages.append(SystemMessage(content=system_prompt))
            
            # Format events and create user message
            events_text = self._format_events_for_llm(events)
            user_content = f"{prompt}\n\nSecurity Events to Analyze:\n{events_text}"
            messages.append(HumanMessage(content=user_content))
            
            # Add tracing metadata
            trace_metadata = {
                "provider": self.provider,
                "model": self.model,
                "event_count": len(events),
                "has_system_prompt": bool(system_prompt),
                "prompt_length": len(prompt)
            }
            
            # Include custom metadata if provided
            if metadata:
                trace_metadata.update(metadata)
            
            # Invoke LLM with automatic tracing
            response = await self.client.ainvoke(messages, config={
                "metadata": trace_metadata
            })
            
            return response.content
            
        except Exception as e:
            # Log error and re-raise with context
            error_msg = f"❌ LLM Analysis Failed: {str(e)}"
            print(error_msg)
            return error_msg
    
    def _format_events_for_llm(self, events: List[Dict]) -> str:
        """Format events for LLM consumption."""
        import json
        return json.dumps(events, indent=2, default=str)
    
    @traceable(name="bulk_llm_analysis")
    async def analyze_bulk_events(self,
                                events: List[Dict],
                                analysis_type: str,
                                custom_metadata: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """
        Perform bulk analysis with comprehensive tracing.
        
        Args:
            events: List of events to analyze
            analysis_type: Type of analysis being performed
            custom_metadata: Custom metadata for tracing
        
        Returns:
            Structured analysis results
        """
        metadata = {
            "analysis_type": analysis_type,
            "event_count": len(events),
            "provider": self.provider,
            "model": self.model
        }
        
        if custom_metadata:
            metadata.update(custom_metadata)
        
        # System prompt for threat analysis
        system_prompt = """You are an expert cybersecurity analyst specializing in threat detection and incident response. 
        Analyze the provided security events and provide structured, actionable insights."""
        
        # Analysis prompt based on type
        prompts = {
            "threat_detection": """Identify potential threats and security incidents in these events. Focus on:
            1. Attack patterns and techniques
            2. Indicators of compromise (IOCs)
            3. Threat severity and confidence levels
            4. MITRE ATT&CK technique mapping
            5. Recommended actions""",
            
            "anomaly_detection": """Identify anomalous patterns in these security events. Look for:
            1. Unusual user behavior
            2. Abnormal network traffic
            3. Suspicious system activities
            4. Timing anomalies
            5. Statistical outliers""",
            
            "mitre_mapping": """Map these security events to MITRE ATT&CK framework. Provide:
            1. Specific technique IDs (T1234)
            2. Tactic categories
            3. Kill chain stages
            4. Attack progression analysis
            5. Coverage gap identification"""
        }
        
        prompt = prompts.get(analysis_type, prompts["threat_detection"])
        
        # Perform analysis with tracing
        analysis_result = await self.analyze_events(
            events=events,
            prompt=prompt,
            system_prompt=system_prompt,
            metadata=metadata
        )
        
        return {
            "analysis_type": analysis_type,
            "result": analysis_result,
            "metadata": metadata,
            "event_count": len(events)
        }


# Global traced LLM client instance
traced_llm_client = TracedLLMClient()
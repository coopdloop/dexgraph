"""
DexGraph: AI-powered security log analysis tool.

A Python CLI tool with TUI that leverages ML/AI and LLM technologies 
to provide automated security log analysis, gap detection, and 
intelligent SIGMA rule generation.
"""

__version__ = "0.1.0"
__author__ = "coopdloop"
__email__ = "coopdevsec@proton.me"

from .core.config import Config
from .core.database import Database

__all__ = ["Config", "Database"]

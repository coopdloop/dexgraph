#!/usr/bin/env python3
"""Development installation script for DexGraph."""

import os
import sys
import subprocess
from pathlib import Path


def run_command(cmd, cwd=None):
    """Run a command and return the result."""
    print(f"Running: {cmd}")
    result = subprocess.run(cmd, shell=True, cwd=cwd)
    return result.returncode == 0


def main():
    """Install DexGraph in development mode."""
    project_root = Path(__file__).parent.parent
    
    print("Installing DexGraph in development mode...")
    
    # Change to project root
    os.chdir(project_root)
    
    # Install in editable mode
    success = run_command("uv pip install -e .")
    
    if success:
        print("\n✓ DexGraph installed successfully in development mode")
        print("You can now run: uv run dexgraph --help")
    else:
        print("\n✗ Installation failed")
        sys.exit(1)


if __name__ == "__main__":
    main()
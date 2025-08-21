#!/usr/bin/env python3
"""Build script for DexGraph frontend integration."""

import os
import sys
import subprocess
import shutil
from pathlib import Path


def run_command(cmd, cwd=None, check=True):
    """Run a shell command and return the result."""
    print(f"Running: {cmd}")
    if isinstance(cmd, str):
        cmd = cmd.split()
    
    result = subprocess.run(
        cmd, 
        cwd=cwd, 
        capture_output=True, 
        text=True, 
        check=False
    )
    
    if result.stdout:
        print(result.stdout)
    if result.stderr:
        print(result.stderr, file=sys.stderr)
    
    if check and result.returncode != 0:
        raise subprocess.CalledProcessError(result.returncode, cmd)
    
    return result


def check_node_installed():
    """Check if Node.js and npm are installed."""
    try:
        result = run_command("node --version", check=False)
        if result.returncode != 0:
            return False
        
        result = run_command("npm --version", check=False)
        if result.returncode != 0:
            return False
        
        return True
    except FileNotFoundError:
        return False


def build_frontend():
    """Build the React frontend."""
    # Get project root
    project_root = Path(__file__).parent.parent
    frontend_dir = project_root / "src" / "dexgraph" / "frontend"
    
    if not frontend_dir.exists():
        print("Frontend directory not found, skipping frontend build")
        return True
    
    package_json = frontend_dir / "package.json"
    if not package_json.exists():
        print("package.json not found, skipping frontend build")
        return True
    
    print(f"Building frontend in {frontend_dir}")
    
    # Check if Node.js is installed
    if not check_node_installed():
        print("WARNING: Node.js/npm not found. Frontend will not be built.")
        print("Install Node.js to enable frontend integration.")
        return True  # Don't fail the build, just skip frontend
    
    try:
        # Check if node_modules exists, if not run npm install
        node_modules = frontend_dir / "node_modules"
        if not node_modules.exists():
            print("Installing frontend dependencies...")
            run_command("npm install", cwd=frontend_dir)
        
        # Build the frontend
        print("Building frontend...")
        run_command("npm run build", cwd=frontend_dir)
        
        # Verify build output
        dist_dir = frontend_dir / "dist"
        if not dist_dir.exists():
            print("ERROR: Frontend build did not create dist/ directory")
            return False
        
        # Check for index.html
        index_file = dist_dir / "index.html"
        if not index_file.exists():
            print("ERROR: Frontend build did not create index.html")
            return False
        
        print("Frontend build completed successfully")
        return True
        
    except subprocess.CalledProcessError as e:
        print(f"ERROR: Frontend build failed: {e}")
        print("This may be due to missing dependencies or build errors.")
        print("You can run 'cd src/dexgraph/frontend && npm install && npm run build' manually.")
        return False
    except Exception as e:
        print(f"ERROR: Unexpected error during frontend build: {e}")
        return False


def main():
    """Main build function."""
    print("Building DexGraph frontend...")
    
    success = build_frontend()
    
    if success:
        print("Frontend build completed successfully")
        sys.exit(0)
    else:
        print("Frontend build failed")
        sys.exit(1)


if __name__ == "__main__":
    main()
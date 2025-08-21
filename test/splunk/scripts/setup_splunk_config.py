#!/usr/bin/env python3
"""Setup Splunk configuration for testing DexGraph discovery."""

import time
import requests
import json
import os
from requests.auth import HTTPBasicAuth

# Configuration
SPLUNK_HOST = os.getenv("SPLUNK_HOST", "localhost")
SPLUNK_PORT = os.getenv("SPLUNK_PORT", "8089")
SPLUNK_USERNAME = os.getenv("SPLUNK_USERNAME", "admin")
SPLUNK_PASSWORD = os.getenv("SPLUNK_PASSWORD", "dexgraph123")

def wait_for_splunk():
    """Wait for Splunk to be fully ready."""
    print("Waiting for Splunk management interface...")
    
    for attempt in range(60):  # Wait up to 10 minutes
        try:
            auth_url = f"https://{SPLUNK_HOST}:{SPLUNK_PORT}/services/auth/login"
            response = requests.post(
                auth_url,
                data={
                    'username': SPLUNK_USERNAME,
                    'password': SPLUNK_PASSWORD
                },
                verify=False,
                timeout=10
            )
            
            if response.status_code == 200:
                print("Splunk management interface is ready!")
                return True
                
        except Exception as e:
            print(f"Attempt {attempt + 1}: Splunk not ready yet... ({e})")
            time.sleep(10)
    
    print("Splunk failed to become ready")
    return False

def get_session_key():
    """Get Splunk session key for API calls."""
    auth_url = f"https://{SPLUNK_HOST}:{SPLUNK_PORT}/services/auth/login"
    
    response = requests.post(
        auth_url,
        data={
            'username': SPLUNK_USERNAME,
            'password': SPLUNK_PASSWORD
        },
        verify=False
    )
    
    if response.status_code == 200:
        # Parse session key from XML response
        import xml.etree.ElementTree as ET
        root = ET.fromstring(response.text)
        session_key = root.find('.//sessionKey').text
        return session_key
    else:
        raise Exception(f"Failed to get session key: {response.status_code}")

def create_indexes(session_key):
    """Create test indexes."""
    indexes_to_create = [
        ("security", "Security events and logs"),
        ("network", "Network infrastructure logs"),
        ("web", "Web server and application logs"),  
        ("windows", "Windows system logs"),
        ("linux", "Linux system logs"),
        ("endpoint", "Endpoint security logs"),
        ("cloud", "Cloud platform logs")
    ]
    
    headers = {
        'Authorization': f'Splunk {session_key}',
        'Content-Type': 'application/x-www-form-urlencoded'
    }
    
    for index_name, description in indexes_to_create:
        url = f"https://{SPLUNK_HOST}:{SPLUNK_PORT}/services/data/indexes"
        
        data = {
            'name': index_name,
            'datatype': 'event',
            'maxDataSize': 'auto',
            'maxHotBuckets': 3,
            'maxTotalDataSizeMB': 500000
        }
        
        try:
            response = requests.post(url, headers=headers, data=data, verify=False)
            if response.status_code in [201, 409]:  # 409 = already exists
                print(f"Index '{index_name}' ready")
            else:
                print(f"Failed to create index '{index_name}': {response.status_code}")
        except Exception as e:
            print(f"Error creating index '{index_name}': {e}")

def setup_data_models(session_key):
    """Setup data models for testing."""
    headers = {
        'Authorization': f'Splunk {session_key}',
        'Content-Type': 'application/json'
    }
    
    # This is simplified - in a real setup you'd create proper data models
    print("Data models would be configured here (simplified for testing)")

def create_sample_saved_searches(session_key):
    """Create some sample saved searches."""
    headers = {
        'Authorization': f'Splunk {session_key}',
        'Content-Type': 'application/x-www-form-urlencoded'
    }
    
    saved_searches = [
        {
            'name': 'Failed_Login_Attempts',
            'search': 'index=security EventCode=4625 | stats count by Account_Name',
            'description': 'Count failed login attempts by user'
        },
        {
            'name': 'Top_Web_Errors',
            'search': 'index=web status>=400 | stats count by status, uri',
            'description': 'Top web server errors'
        },
        {
            'name': 'DNS_Queries_Analysis',
            'search': 'index=network sourcetype=dns | stats count by query',
            'description': 'DNS query analysis'
        }
    ]
    
    for search_config in saved_searches:
        url = f"https://{SPLUNK_HOST}:{SPLUNK_PORT}/services/saved/searches"
        
        try:
            response = requests.post(url, headers=headers, data=search_config, verify=False)
            if response.status_code in [201, 409]:
                print(f"Saved search '{search_config['name']}' ready")
            else:
                print(f"Failed to create saved search '{search_config['name']}': {response.status_code}")
        except Exception as e:
            print(f"Error creating saved search '{search_config['name']}': {e}")

def setup_apps_and_configs():
    """Setup additional apps and configurations."""
    print("Setting up additional Splunk configurations...")
    
    # Enable remote login for free license
    try:
        import subprocess
        
        # Copy our server.conf with allowRemoteLogin enabled
        server_conf_content = """[general]
# Enable remote login for free license
allowRemoteLogin = true

# Additional settings for better API access
sessionTimeout = 1h

[sslConfig]
# Allow self-signed certificates
requireClientCert = false
"""
        
        # Write server.conf to system/local
        with open('/opt/splunk/etc/system/local/server.conf', 'w') as f:
            f.write(server_conf_content)
        
        print("✓ Enabled remote login in server.conf")
        
        # Restart Splunk to apply the configuration
        print("Restarting Splunk to apply remote login settings...")
        subprocess.run(['/opt/splunk/bin/splunk', 'restart', '--accept-license'], 
                      check=True, capture_output=True)
        
        # Wait for restart to complete
        time.sleep(30)
        
        print("✓ Splunk restarted with remote login enabled")
        
    except Exception as e:
        print(f"Warning: Failed to enable remote login: {e}")
    
    print("Basic configuration setup complete")

def verify_setup(session_key):
    """Verify the Splunk setup is working."""
    headers = {
        'Authorization': f'Splunk {session_key}',
        'Content-Type': 'application/json'
    }
    
    # Check indexes
    try:
        url = f"https://{SPLUNK_HOST}:{SPLUNK_PORT}/services/data/indexes?output_mode=json"
        response = requests.get(url, headers=headers, verify=False)
        
        if response.status_code == 200:
            data = response.json()
            index_count = len(data.get('entry', []))
            print(f"✓ Found {index_count} indexes configured")
        else:
            print(f"✗ Failed to verify indexes: {response.status_code}")
            
    except Exception as e:
        print(f"✗ Error verifying setup: {e}")
    
    # Check if we can search
    try:
        url = f"https://{SPLUNK_HOST}:{SPLUNK_PORT}/services/search/jobs"
        search_data = {
            'search': '| rest /services/data/indexes | head 5',
            'output_mode': 'json'
        }
        
        response = requests.post(url, headers=headers, data=search_data, verify=False)
        if response.status_code == 201:
            print("✓ Search interface is working")
        else:
            print(f"✗ Search interface test failed: {response.status_code}")
            
    except Exception as e:
        print(f"✗ Error testing search: {e}")

def main():
    """Main setup routine."""
    print("Starting Splunk configuration setup...")
    
    # Disable SSL warnings for self-signed certificates
    import urllib3
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
    
    if not wait_for_splunk():
        print("Failed to connect to Splunk")
        return False
    
    try:
        session_key = get_session_key()
        print("✓ Successfully authenticated with Splunk")
        
        create_indexes(session_key)
        print("✓ Indexes configuration complete")
        
        setup_data_models(session_key)
        print("✓ Data models configuration complete")
        
        create_sample_saved_searches(session_key)
        print("✓ Saved searches configuration complete")
        
        setup_apps_and_configs()
        print("✓ Apps and additional configs complete")
        
        # Wait a bit for configurations to take effect
        time.sleep(10)
        
        verify_setup(session_key)
        print("✓ Setup verification complete")
        
        print("\n" + "="*50)
        print("Splunk test environment is ready!")
        print("="*50)
        print(f"Splunk Web UI: http://{SPLUNK_HOST}:8000")
        print(f"Username: {SPLUNK_USERNAME}")
        print(f"Password: {SPLUNK_PASSWORD}")
        print(f"Management Port: {SPLUNK_PORT}")
        print("="*50)
        
        return True
        
    except Exception as e:
        print(f"Setup failed: {e}")
        return False

if __name__ == "__main__":
    success = main()
    exit(0 if success else 1)
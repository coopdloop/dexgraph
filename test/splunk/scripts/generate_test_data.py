#!/usr/bin/env python3
"""Generate realistic test data for Splunk testing."""

import json
import random
import time
from datetime import datetime, timedelta
from faker import Faker
import os
import requests

fake = Faker()

# Configuration
DATA_DIR = "/data"
SPLUNK_HOST = os.getenv("SPLUNK_HOST", "localhost")
HEC_TOKEN = os.getenv("HEC_TOKEN", "12345678-1234-1234-1234-123456789012")

def generate_windows_security_events(count=1000):
    """Generate Windows Security Event Log data."""
    events = []
    
    event_codes = [
        4624,  # Successful logon
        4625,  # Failed logon
        4648,  # Logon using explicit credentials
        4672,  # Admin rights assigned
        4720,  # User account created
        4726,  # User account deleted
        4768,  # Kerberos authentication ticket
        4769,  # Kerberos service ticket
    ]
    
    for i in range(count):
        event_code = random.choice(event_codes)
        timestamp = datetime.now() - timedelta(days=random.randint(0, 30))
        
        event = {
            "timestamp": timestamp.isoformat(),
            "source": "WinEventLog:Security",
            "sourcetype": "wineventlog:security",
            "index": "security",
            "host": f"WIN-{fake.lexify('????????').upper()}",
            "EventCode": event_code,
            "ComputerName": f"WIN-{fake.lexify('????????').upper()}",
            "Account_Name": fake.user_name(),
            "Account_Domain": fake.company().replace(" ", "").upper(),
            "Logon_Process": random.choice(["Kerberos", "NTLM", "Negotiate"]),
            "Authentication_Package": random.choice(["Kerberos", "NTLM", "Negotiate"]),
            "Workstation_Name": f"WS-{fake.lexify('??????').upper()}",
            "Source_Network_Address": fake.ipv4(),
            "Source_Port": random.randint(1024, 65535),
            "Process_Name": random.choice([
                "C:\\Windows\\System32\\winlogon.exe",
                "C:\\Windows\\System32\\lsass.exe",
                "C:\\Windows\\System32\\svchost.exe"
            ])
        }
        
        # Add event-specific fields
        if event_code == 4625:  # Failed logon
            event["Failure_Reason"] = random.choice([
                "Unknown user name or bad password",
                "User logon with misspelled or bad password",
                "Account locked out"
            ])
            event["Status"] = "0xC000006D"
            
        events.append(event)
    
    return events

def generate_firewall_logs(count=2000):
    """Generate firewall log data."""
    events = []
    
    actions = ["ALLOW", "DENY", "DROP"]
    protocols = ["TCP", "UDP", "ICMP"]
    
    for i in range(count):
        timestamp = datetime.now() - timedelta(days=random.randint(0, 30))
        
        event = {
            "timestamp": timestamp.isoformat(),
            "source": "firewall",
            "sourcetype": "cisco:asa",
            "index": "network",
            "host": f"FW-{fake.lexify('????').upper()}",
            "action": random.choice(actions),
            "protocol": random.choice(protocols),
            "src_ip": fake.ipv4(),
            "dest_ip": fake.ipv4(),
            "src_port": random.randint(1, 65535),
            "dest_port": random.choice([22, 23, 53, 80, 135, 139, 443, 445, 993, 995, 3389]),
            "bytes_in": random.randint(100, 10000),
            "bytes_out": random.randint(100, 10000),
            "duration": random.randint(1, 3600),
            "rule_name": f"RULE_{random.randint(1, 100)}",
            "interface_in": random.choice(["inside", "outside", "dmz"]),
            "interface_out": random.choice(["inside", "outside", "dmz"])
        }
        
        events.append(event)
    
    return events

def generate_web_access_logs(count=3000):
    """Generate web server access logs."""
    events = []
    
    user_agents = [
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36",
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36"
    ]
    
    methods = ["GET", "POST", "PUT", "DELETE"]
    status_codes = [200, 201, 301, 302, 400, 401, 403, 404, 500, 502, 503]
    
    for i in range(count):
        timestamp = datetime.now() - timedelta(days=random.randint(0, 30))
        
        event = {
            "timestamp": timestamp.isoformat(),
            "source": "web_server",
            "sourcetype": "access_combined",
            "index": "web",
            "host": f"WEB-{fake.lexify('????').upper()}",
            "clientip": fake.ipv4(),
            "method": random.choice(methods),
            "uri": f"/{fake.uri_path()}",
            "status": random.choice(status_codes),
            "bytes": random.randint(100, 50000),
            "referer": fake.url() if random.random() > 0.3 else "-",
            "useragent": random.choice(user_agents),
            "response_time": random.randint(10, 5000),
            "user": fake.user_name() if random.random() > 0.7 else "-"
        }
        
        events.append(event)
    
    return events

def generate_dns_logs(count=1500):
    """Generate DNS query logs."""
    events = []
    
    query_types = ["A", "AAAA", "CNAME", "MX", "PTR", "TXT"]
    domains = [
        "google.com", "microsoft.com", "amazon.com", "github.com",
        "stackoverflow.com", "reddit.com", "facebook.com", "twitter.com",
        "malicious-domain.evil", "suspicious-site.bad", "phishing.fake"
    ]
    
    for i in range(count):
        timestamp = datetime.now() - timedelta(days=random.randint(0, 30))
        
        event = {
            "timestamp": timestamp.isoformat(),
            "source": "dns_server",
            "sourcetype": "dns",
            "index": "network",
            "host": f"DNS-{fake.lexify('????').upper()}",
            "client_ip": fake.ipv4(),
            "query": random.choice(domains),
            "query_type": random.choice(query_types),
            "response_code": random.choice(["NOERROR", "NXDOMAIN", "SERVFAIL"]),
            "answer": fake.ipv4() if random.random() > 0.2 else "",
            "response_time": random.randint(1, 1000)
        }
        
        events.append(event)
    
    return events

def generate_sysmon_events(count=800):
    """Generate Sysmon process creation events."""
    events = []
    
    processes = [
        "powershell.exe", "cmd.exe", "notepad.exe", "chrome.exe", 
        "firefox.exe", "winword.exe", "excel.exe", "calc.exe",
        "suspicious.exe", "encoded.bat", "malware.exe"
    ]
    
    for i in range(count):
        timestamp = datetime.now() - timedelta(days=random.randint(0, 30))
        
        event = {
            "timestamp": timestamp.isoformat(),
            "source": "WinEventLog:Microsoft-Windows-Sysmon/Operational",
            "sourcetype": "xmlwineventlog:microsoft-windows-sysmon-operational",
            "index": "windows",
            "host": f"WIN-{fake.lexify('????????').upper()}",
            "EventID": 1,  # Process creation
            "ProcessId": random.randint(1000, 9999),
            "Image": f"C:\\Windows\\System32\\{random.choice(processes)}",
            "CommandLine": f"{random.choice(processes)} {fake.text(max_nb_chars=50)}",
            "User": f"{fake.company().replace(' ', '')}\\{fake.user_name()}",
            "ParentProcessId": random.randint(100, 999),
            "ParentImage": "C:\\Windows\\System32\\explorer.exe",
            "MD5": fake.md5(),
            "SHA256": fake.sha256()
        }
        
        events.append(event)
    
    return events

def generate_linux_auth_logs(count=600):
    """Generate Linux authentication logs."""
    events = []
    
    services = ["sshd", "sudo", "su", "login", "gdm"]
    
    for i in range(count):
        timestamp = datetime.now() - timedelta(days=random.randint(0, 30))
        
        event = {
            "timestamp": timestamp.isoformat(),
            "source": "/var/log/auth.log",
            "sourcetype": "linux:auth",
            "index": "linux",
            "host": f"linux-{fake.lexify('??????').lower()}",
            "facility": "auth",
            "priority": "info",
            "program": random.choice(services),
            "user": fake.user_name(),
            "src_ip": fake.ipv4() if random.random() > 0.5 else "localhost",
            "status": random.choice(["success", "failure", "invalid"]),
            "message": f"Authentication {random.choice(['succeeded', 'failed'])} for {fake.user_name()}"
        }
        
        events.append(event)
    
    return events

def save_events_to_files():
    """Save all generated events to JSON files."""
    os.makedirs(DATA_DIR, exist_ok=True)
    
    datasets = {
        "windows_security.json": generate_windows_security_events(1000),
        "firewall_logs.json": generate_firewall_logs(2000),
        "web_access.json": generate_web_access_logs(3000),
        "dns_logs.json": generate_dns_logs(1500),
        "sysmon_events.json": generate_sysmon_events(800),
        "linux_auth.json": generate_linux_auth_logs(600)
    }
    
    for filename, events in datasets.items():
        filepath = os.path.join(DATA_DIR, filename)
        with open(filepath, 'w') as f:
            for event in events:
                f.write(json.dumps(event) + '\n')
        
        print(f"Generated {len(events)} events in {filepath}")

def send_to_splunk_hec():
    """Send generated data to Splunk via HTTP Event Collector."""
    hec_url = f"https://{SPLUNK_HOST}:8088/services/collector"
    headers = {
        "Authorization": f"Splunk {HEC_TOKEN}",
        "Content-Type": "application/json"
    }
    
    # Wait for Splunk to be ready
    print("Waiting for Splunk to be ready...")
    for attempt in range(30):
        try:
            response = requests.get(f"http://{SPLUNK_HOST}:8000", timeout=5)
            if response.status_code == 200:
                print("Splunk is ready!")
                break
        except:
            time.sleep(10)
    else:
        print("Splunk not ready, but continuing...")
    
    # Send each dataset
    datasets = [
        ("windows_security.json", "wineventlog:security", "security"),
        ("firewall_logs.json", "cisco:asa", "network"),
        ("web_access.json", "access_combined", "web"),
        ("dns_logs.json", "dns", "network"),
        ("sysmon_events.json", "xmlwineventlog:microsoft-windows-sysmon-operational", "windows"),
        ("linux_auth.json", "linux:auth", "linux")
    ]
    
    for filename, sourcetype, index in datasets:
        filepath = os.path.join(DATA_DIR, filename)
        if os.path.exists(filepath):
            print(f"Sending {filename} to Splunk...")
            
            with open(filepath, 'r') as f:
                events_sent = 0
                batch = []
                
                for line in f:
                    try:
                        event_data = json.loads(line.strip())
                        
                        # Format for HEC
                        hec_event = {
                            "time": int(datetime.fromisoformat(event_data["timestamp"].replace('Z', '+00:00')).timestamp()),
                            "host": event_data.get("host", "unknown"),
                            "source": event_data.get("source", "test"),
                            "sourcetype": sourcetype,
                            "index": index,
                            "event": event_data
                        }
                        
                        batch.append(hec_event)
                        
                        # Send in batches of 100
                        if len(batch) >= 100:
                            try:
                                response = requests.post(
                                    hec_url, 
                                    headers=headers, 
                                    data='\n'.join(json.dumps(event) for event in batch),
                                    timeout=30,
                                    verify=False  # Disable SSL verification for self-signed cert
                                )
                                if response.status_code == 200:
                                    events_sent += len(batch)
                                else:
                                    print(f"HEC error: {response.status_code} - {response.text}")
                            except Exception as e:
                                print(f"Failed to send batch: {e}")
                            
                            batch = []
                            time.sleep(0.1)  # Rate limiting
                    
                    except Exception as e:
                        print(f"Error processing event: {e}")
                        continue
                
                # Send remaining events
                if batch:
                    try:
                        response = requests.post(
                            hec_url, 
                            headers=headers, 
                            data='\n'.join(json.dumps(event) for event in batch),
                            timeout=30,
                            verify=False  # Disable SSL verification for self-signed cert
                        )
                        if response.status_code == 200:
                            events_sent += len(batch)
                    except Exception as e:
                        print(f"Failed to send final batch: {e}")
                
                print(f"Sent {events_sent} events from {filename}")

if __name__ == "__main__":
    print("Generating test data...")
    save_events_to_files()
    
    print("Sending data to Splunk...")
    send_to_splunk_hec()
    
    print("Test data generation complete!")
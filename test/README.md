# DexGraph Splunk Test Environment

This directory contains a complete Docker-based test environment for validating DexGraph's Splunk discovery functionality.

## Quick Start

### 1. Start the Test Environment

```bash
cd test
make start
```

This will:
- Start a Splunk Enterprise instance
- Generate realistic test data (8,900+ events across multiple sourcetypes)
- Configure indexes, sourcetypes, and sample searches
- Pre-load data via HTTP Event Collector

### 2. Wait for Initialization

The first startup takes 5-10 minutes. Monitor progress:

```bash
# Wait for full startup
make wait

# Monitor logs
make logs

# Check status
make status
```

### 3. Access Splunk

- **Web UI**: http://localhost:8000
- **Username**: `admin`
- **Password**: `dexgraph123`
- **Management Port**: 8089

### 4. Test DexGraph Discovery

```bash
# Run the test suite
make test

# Or test manually via CLI
make cli-test

# Or run individual commands
cd ..
uv run dexgraph project create --name "Test Project"
uv run dexgraph discover splunk --project 1
```

## Test Environment Details

### Generated Data

The test environment includes realistic security data:

| Data Type | Events | Sourcetype | Index |
|-----------|--------|------------|-------|
| Windows Security | 1,000 | `wineventlog:security` | `security` |
| Firewall Logs | 2,000 | `cisco:asa` | `network` |
| Web Access | 3,000 | `access_combined` | `web` |
| DNS Queries | 1,500 | `dns` | `network` |
| Sysmon Events | 800 | `xmlwineventlog:microsoft-windows-sysmon-operational` | `windows` |
| Linux Auth | 600 | `linux:auth` | `linux` |

**Total: 8,900+ events across 6 sourcetypes and 5 indexes**

### Pre-configured Indexes

- `security` - Security events and authentication logs
- `network` - Network infrastructure and firewall logs
- `web` - Web server and application logs
- `windows` - Windows system and application logs
- `linux` - Linux system logs
- `endpoint` - Endpoint security logs (empty, for gap testing)
- `cloud` - Cloud platform logs (empty, for gap testing)

### Test Data Characteristics

The generated data includes:

**Windows Security Events:**
- Successful/failed logons (EventCode 4624/4625)
- Privilege escalation events
- Kerberos authentication
- Various source IPs and workstations

**Firewall Logs:**
- Allow/deny/drop actions
- TCP/UDP/ICMP protocols
- Common ports (22, 80, 443, 3389, etc.)
- Internal/external traffic patterns

**Web Access Logs:**
- Multiple HTTP methods and status codes
- Realistic user agents and referrers
- Error conditions and successful requests
- Response times and byte counts

**DNS Queries:**
- Legitimate domains (google.com, microsoft.com)
- Suspicious domains (malicious-domain.evil)
- Various query types (A, AAAA, CNAME, MX)

**Sysmon Process Events:**
- Process creation events (EventID 1)
- Legitimate processes (powershell.exe, chrome.exe)
- Suspicious processes (malware.exe, encoded.bat)
- Command line arguments and hashes

**Linux Authentication:**
- SSH, sudo, and login events
- Success/failure status
- Local and remote authentication attempts

### Configuration Files

```
test/
├── Makefile                    # Environment management
├── docker-compose.yml          # Main orchestration
├── splunk/
│   ├── config/                 # Splunk configuration files
│   ├── data/                   # Generated test data
│   ├── scripts/
│   │   ├── generate_test_data.py      # Data generation script
│   │   └── setup_splunk_config.py    # Splunk configuration
│   └── apps/                   # Custom Splunk apps
├── test_splunk_discovery.py    # Validation test suite
└── README.md                   # This file
```

## Validation Tests

### Automated Test Suite

Run the comprehensive test suite:

```bash
cd test
python test_splunk_discovery.py
```

The test suite validates:

1. **Connection Test**: Verify Splunk API connectivity
2. **Database Integration**: Test project and data storage
3. **Environment Discovery**: Full index/sourcetype discovery
4. **Gap Analysis**: Splunk-aware gap detection
5. **LLM Analysis**: AI-powered environment assessment

### Manual Testing

Test individual components:

```bash
# Test connection only
cd test
python -c "
import asyncio
from test_splunk_discovery import test_splunk_connection
asyncio.run(test_splunk_connection())
"

# Test discovery only
cd test
python -c "
import asyncio
from test_splunk_discovery import test_environment_discovery
asyncio.run(test_environment_discovery())
"
```

### CLI Testing

Test via DexGraph CLI:

```bash
# Create project
uv run dexgraph project create --name "Test Environment"

# Basic discovery
uv run dexgraph discover splunk --project 1

# Discovery with options
uv run dexgraph discover splunk --project 1 \
  --environment test \
  --max-sourcetypes 10 \
  --sample-events 2 \
  --output test_results.json

# View status
uv run dexgraph discover status --project 1

# Export results
uv run dexgraph discover splunk --project 1 \
  --output discovery_export.csv --format csv
```

## Expected Discovery Results

When discovery runs successfully, you should see:

```
✓ Connected to: splunk-test (v9.1.0+)
✓ Discovery complete
✓ Results stored

Environment Discovery Summary
├── Server: splunk-test
├── Version: 9.1.0+
├── Total Indexes: 7
├── Total Sourcetypes: 6+
├── Total Data Size: <1 GB
├── Total Events: 8,900+
└── Discovery Time: [timestamp]

Top Indexes by Size
├── web: ~150 MB, 3,000 events, 1 sourcetype
├── network: ~100 MB, 3,500 events, 2 sourcetypes
├── security: ~50 MB, 1,000 events, 1 sourcetype
└── windows: ~30 MB, 800 events, 1 sourcetype
```

## Gap Analysis Results

The test environment is designed to show realistic gap analysis:

**Expected Gaps:**
- Missing critical sourcetypes (antivirus, proxy logs)
- Limited endpoint coverage
- No cloud platform logs
- Sparse field extraction in some sourcetypes

**Expected Insights:**
- Coverage gaps in authentication monitoring
- Missing network security visibility
- Data quality issues with field extraction
- Optimization opportunities for index sizing

## Troubleshooting

### Common Issues

**Splunk not starting:**
```bash
# Check container status
docker-compose ps

# View logs
docker-compose logs splunk

# Restart if needed
docker-compose restart splunk
```

**Data generation failed:**
```bash
# Check data generator logs
docker-compose logs data-generator

# Manual data generation
docker-compose exec data-generator python /scripts/generate_test_data.py
```

**Connection timeouts:**
```bash
# Wait longer for Splunk to start
sleep 300

# Check port accessibility
nc -zv localhost 8089
```

**Memory issues:**
```bash
# Increase Docker memory allocation
# Docker Desktop -> Settings -> Resources -> Memory (4GB+)

# Or reduce test data size
# Edit generate_test_data.py and reduce event counts
```

### Debugging Discovery

**Enable verbose logging:**
```bash
# Add debug environment variable
export DEBUG=true
uv run dexgraph discover splunk --project 1 -v
```

**Check Splunk directly:**
```bash
# Test Splunk REST API
curl -k -u admin:dexgraph123 https://localhost:8089/services/data/indexes

# Check HEC endpoint
curl -H "Authorization: Splunk 12345678-1234-1234-1234-123456789012" \
     http://localhost:8088/services/collector/health
```

**Manual discovery test:**
```python
import asyncio
from src.dexgraph.connectors.splunk_connector import SplunkConnector
from src.dexgraph.core.config import SplunkConfig

async def test():
    config = SplunkConfig(
        host="localhost",
        username="admin", 
        password="dexgraph123"
    )
    connector = SplunkConnector(config)
    result = await connector.test_connection()
    print(result)

asyncio.run(test())
```

## Environment Management

### Start/Stop

```bash
# Start environment
docker-compose up -d

# Stop environment
docker-compose down

# Reset environment (removes data)
docker-compose down -v
docker-compose up -d
```

### Data Management

```bash
# View generated data files
ls -la splunk/data/

# Regenerate data
docker-compose restart data-generator

# Manual data upload
docker-compose exec data-generator python /scripts/generate_test_data.py
```

### Scaling for Large Tests

For testing with larger datasets:

```python
# Edit test/splunk/scripts/generate_test_data.py
# Increase event counts:
generate_windows_security_events(10000)  # Instead of 1000
generate_firewall_logs(20000)           # Instead of 2000
# etc.
```

## Production Considerations

This test environment is for development only:

- Uses default passwords
- Self-signed certificates
- Minimal security configuration
- Limited resource allocation
- No data persistence guarantees

For production Splunk testing:
- Use proper authentication
- Configure SSL certificates
- Implement proper network security
- Use persistent volumes
- Scale resources appropriately

## Next Steps

After successful testing:

1. Configure DexGraph for production Splunk environments
2. Customize gap analysis rules for your environment
3. Set up scheduled discovery runs
4. Integrate with your CI/CD pipeline
5. Export discovery results for compliance reporting
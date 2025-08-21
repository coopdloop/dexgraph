# Splunk Data Source Discovery and Analysis

This guide demonstrates the new Splunk data source discovery and LLM-powered analysis capabilities in DexGraph.

## Overview

The Splunk discovery feature automatically:
- Connects to Splunk environments via API
- Discovers all indexes, sourcetypes, and data models
- Analyzes coverage gaps using LLM intelligence
- Provides actionable security recommendations
- Tracks historical changes across environments

## Prerequisites

1. **Splunk Access**: Administrative or search access to target Splunk instance
2. **LLM Configuration**: OpenAI or Anthropic API key configured
3. **Network Connectivity**: Access to Splunk management port (default: 8089)

## Configuration

### 1. Configure Splunk Connection

Set environment variables:
```bash
export SPLUNK_HOST=splunk.company.com
export SPLUNK_USERNAME=admin
export SPLUNK_PASSWORD=your_password
# OR use token authentication:
export SPLUNK_TOKEN=your_splunk_token
```

Or configure via CLI:
```bash
uv run dexgraph config splunk --host splunk.company.com --username admin
```

### 2. Configure LLM Provider

```bash
# For OpenAI
export OPENAI_API_KEY=sk-your-openai-key

# For Anthropic
export ANTHROPIC_API_KEY=sk-ant-your-anthropic-key
```

## Basic Usage

### 1. Initialize DexGraph

```bash
uv run dexgraph init
```

### 2. Create a Project

```bash
uv run dexgraph project create --name "Security Analysis" --description "Primary security environment analysis"
```

### 3. Run Splunk Discovery

```bash
# Basic discovery
uv run dexgraph discover splunk --project 1

# Discovery with environment name
uv run dexgraph discover splunk --project 1 --environment prod

# Limit analysis scope for faster results
uv run dexgraph discover splunk --project 1 --max-sourcetypes 50 --sample-events 3

# Export results
uv run dexgraph discover splunk --project 1 --output discovery_results.json --format json
```

### 4. View Discovery Status

```bash
uv run dexgraph discover status --project 1
```

## Advanced Usage

### Multi-Environment Analysis

Compare multiple Splunk environments:

```bash
# Discover production environment
uv run dexgraph discover splunk --project 1 --environment prod --name "Prod Discovery"

# Discover development environment  
uv run dexgraph discover splunk --project 1 --environment dev --name "Dev Discovery"

# Compare environments (view results in database or exports)
```

### Large Environment Optimization

For large Splunk deployments:

```bash
# Limit sourcetypes for faster discovery
uv run dexgraph discover splunk --project 1 --max-sourcetypes 100

# Reduce sample events per sourcetype
uv run dexgraph discover splunk --project 1 --sample-events 2
```

### Automated Reporting

Generate comprehensive reports:

```bash
# JSON export for programmatic processing
uv run dexgraph discover splunk --project 1 --output report.json --format json

# CSV exports for spreadsheet analysis
uv run dexgraph discover splunk --project 1 --output report.csv --format csv
```

## Output Examples

### CLI Output

```
✓ Connected to: splunk-prod (v9.1.0)
✓ Discovery complete
✓ Results stored

┏━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┓
║                Environment Discovery Summary         ║
┗━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┛
│ Server          │ splunk-prod                        │
│ Version         │ 9.1.0                             │
│ Total Indexes   │ 23                                │
│ Total Sourcetypes │ 156                             │
│ Total Data Size │ 2.4 TB                           │
│ Total Events    │ 15,234,567,890                   │
│ Discovery Time  │ 2024-08-19 14:30:15              │

┏━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┓
║                    Top Indexes by Size               ║
┗━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┛
│ Index      │ Size (MB)  │ Events      │ Sourcetypes │
│ main       │ 1,245,678  │ 8,234,567   │ 45         │
│ security   │ 856,432    │ 4,123,890   │ 23         │
│ network    │ 445,123    │ 2,234,456   │ 12         │
```

### JSON Export Structure

```json
{
  "discovery_metadata": {
    "timestamp": "2024-08-19T14:30:15",
    "server_info": {
      "serverName": "splunk-prod",
      "version": "9.1.0"
    },
    "total_data_size_gb": 2400.5,
    "total_event_count": 15234567890
  },
  "indexes": [
    {
      "name": "main",
      "current_db_size_mb": 1245678,
      "total_event_count": 8234567,
      "sourcetypes": ["access_combined", "syslog", "windows:security"],
      "hosts": ["web-01", "web-02", "dc-01"]
    }
  ],
  "sourcetypes": [
    {
      "name": "windows:security",
      "count": 4123890,
      "indexes": ["security", "windows"],
      "common_fields": ["EventCode", "ComputerName", "user", "timestamp"]
    }
  ]
}
```

## LLM-Powered Analysis Features

The system provides intelligent analysis including:

### Coverage Gap Analysis
- Missing critical log sources (Windows Security, DNS, etc.)
- Endpoint visibility gaps
- Network security monitoring gaps
- Authentication logging deficiencies

### Security Posture Assessment
- MITRE ATT&CK framework coverage
- Threat hunting data availability
- Incident response readiness
- Identity and access management logging

### Data Quality Analysis
- Sourcetypes with parsing issues
- Duplicate or redundant data sources
- Field extraction completeness
- Retention policy consistency

### Optimization Recommendations
- Index sizing optimization
- Data model acceleration opportunities
- Storage efficiency improvements
- License utilization optimization

## Integration with Existing Analysis

The discovered data integrates with DexGraph's existing analysis capabilities:

```bash
# Run comprehensive analysis on discovered environment
uv run dexgraph analyze bulk --project 1 --modules detection,gap,mitre

# Generate SIGMA rules based on environment understanding
uv run dexgraph analyze bulk --project 1 --modules detection --confidence-threshold 0.7
```

## Troubleshooting

### Connection Issues

```bash
# Test Splunk connectivity
uv run python -c "
from src.dexgraph.connectors.splunk_connector import SplunkConnector
import asyncio

async def test():
    connector = SplunkConnector()
    result = await connector.test_connection()
    print(result)

asyncio.run(test())
"
```

### Authentication Problems

1. **Username/Password**: Verify credentials have search permissions
2. **Token Authentication**: Ensure token has appropriate capabilities
3. **Network Access**: Confirm Splunk management port (8089) is accessible

### Performance Optimization

For large environments:
- Use `--max-sourcetypes` to limit scope
- Reduce `--sample-events` for faster discovery
- Run discovery during off-peak hours
- Consider targeting specific indexes first

### LLM Analysis Issues

If LLM analysis fails:
- Verify API keys are configured correctly
- Check network connectivity to LLM providers
- The system will fall back to basic analysis without LLM

## Database Storage

Discovery results are stored in the database for:
- Historical tracking and comparison
- Integration with other DexGraph modules
- Trend analysis over time
- Multi-environment comparison

Query stored results:
```sql
-- View discovery runs
SELECT * FROM analysis_runs WHERE analysis_type = 'discovery';

-- View discovered log sources
SELECT * FROM log_sources WHERE source_type LIKE 'splunk_%';
```

## API Integration

Access discovery results programmatically:

```python
from src.dexgraph.core.database import db

# Get discovery runs for a project
discovery_runs = db.get_analysis_runs(project_id=1, analysis_type='discovery')

# Get discovered Splunk sources
splunk_sources = db.get_log_sources(project_id=1, source_type='splunk_index')
```

## Best Practices

1. **Regular Discovery**: Run discovery weekly or monthly to track changes
2. **Environment Naming**: Use consistent environment names (prod, dev, test)
3. **Baseline Establishment**: Create initial baseline for comparison
4. **Gap Prioritization**: Focus on high-confidence, high-impact gaps first
5. **Documentation**: Export results for compliance and audit purposes

## Security Considerations

- Store Splunk credentials securely (environment variables recommended)
- Use least-privilege access for Splunk service accounts
- Audit discovery activities in Splunk logs
- Protect exported discovery data appropriately
- Consider using Splunk tokens instead of passwords

## Next Steps

After discovery:
1. Review high-priority coverage gaps
2. Implement recommended log sources
3. Configure field extractions for better parsing
4. Set up regular discovery scheduling
5. Integrate with incident response workflows
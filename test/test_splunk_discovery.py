#!/usr/bin/env python3
"""Test script to validate Splunk discovery functionality."""

import asyncio
import sys
from pathlib import Path

import requests

# Add src to path for imports
sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

from dexgraph.connectors.splunk_connector import SplunkConnector
from dexgraph.core.database import db
from dexgraph.ml.analyzers.environment_analyzer import EnvironmentAnalyzer
from dexgraph.ml.analyzers.gap_analyzer import GapAnalyzer

# Test configuration
TEST_CONFIG = {
    "splunk_host": "localhost",
    "splunk_port": 8089,
    "splunk_username": "admin",
    "splunk_password": "dexgraph123",
    "test_project_name": "Splunk Discovery Test"
}

async def test_splunk_connection():
    """Test basic Splunk connectivity."""
    print("🔍 Testing Splunk Connection...")

    # Create a test config object
    from dexgraph.core.config import SplunkConfig
    splunk_config = SplunkConfig(
        host=TEST_CONFIG["splunk_host"],
        port=TEST_CONFIG["splunk_port"],
        username=TEST_CONFIG["splunk_username"],
        password=TEST_CONFIG["splunk_password"]
    )

    connector = SplunkConnector(splunk_config)

    try:
        result = await connector.test_connection()
        print(f"✅ Connection successful: {result['server_name']} v{result['version']}")
        return True
    except Exception as e:
        print(f"❌ Connection failed: {e}")
        return False
    finally:
        connector.close()

async def test_environment_discovery():
    """Test full environment discovery."""
    print("\n🔍 Testing Environment Discovery...")

    from dexgraph.core.config import SplunkConfig
    splunk_config = SplunkConfig(
        host=TEST_CONFIG["splunk_host"],
        port=TEST_CONFIG["splunk_port"],
        username=TEST_CONFIG["splunk_username"],
        password=TEST_CONFIG["splunk_password"]
    )

    connector = SplunkConnector(splunk_config)

    try:
        # Run discovery with limited scope for testing
        environment_data = await connector.discover_environment(
            sample_events_per_sourcetype=2,
            max_sourcetypes=20
        )

        print("✅ Discovery completed:")
        print(f"   - Indexes: {len(environment_data.indexes)}")
        print(f"   - Sourcetypes: {len(environment_data.sourcetypes)}")
        print(f"   - Data Models: {len(environment_data.data_models)}")
        print(f"   - Apps: {len(environment_data.apps)}")
        print(f"   - Total Data: {environment_data.total_data_size_gb:.2f} GB")
        print(f"   - Total Events: {environment_data.total_event_count:,}")

        # Show some sample data
        if environment_data.indexes:
            print("\n📊 Sample Indexes:")
            for idx in environment_data.indexes[:3]:
                print(f"   - {idx.name}: {idx.current_db_size_mb:.1f} MB, {idx.total_event_count:,} events")

        if environment_data.sourcetypes:
            print("\n📝 Sample Sourcetypes:")
            for st in environment_data.sourcetypes[:5]:
                print(f"   - {st.name}: {st.count:,} events, {len(st.common_fields)} fields")

        return environment_data

    except Exception as e:
        print(f"❌ Discovery failed: {e}")
        return None
    finally:
        connector.close()

async def test_llm_analysis(environment_data):
    """Test LLM-powered environment analysis."""
    print("\n🤖 Testing LLM Analysis...")

    try:
        analyzer = EnvironmentAnalyzer()
        analysis = await analyzer.analyze_discovery_results({
            'indexes': [
                {
                    'name': idx.name,
                    'current_db_size_mb': idx.current_db_size_mb,
                    'total_event_count': idx.total_event_count,
                    'sourcetypes': idx.sourcetypes,
                    'hosts': idx.hosts
                }
                for idx in environment_data.indexes
            ],
            'sourcetypes': [
                {
                    'name': st.name,
                    'count': st.count,
                    'indexes': st.indexes,
                    'common_fields': st.common_fields,
                    'field_summary': st.field_summary
                }
                for st in environment_data.sourcetypes
            ],
            'data_models': [],
            'apps': environment_data.apps,
            'server_info': environment_data.server_info
        })

        print("✅ LLM Analysis completed:")
        print(f"   - Coverage Score: {analysis.overall_coverage_score:.1f}/100")
        print(f"   - Security Score: {analysis.security_posture_score:.1f}/100")
        print(f"   - Quality Score: {analysis.data_quality_score:.1f}/100")
        print(f"   - Total Insights: {len(analysis.insights)}")
        print(f"   - Environment Type: {analysis.environment_type}")

        # Show sample insights
        if analysis.insights:
            print("\n💡 Sample Insights:")
            for insight in analysis.insights[:3]:
                print(f"   - [{insight.severity.upper()}] {insight.title}")
                print(f"     {insight.description[:100]}...")

        if analysis.missing_log_sources:
            print(f"\n⚠️  Missing Log Sources: {', '.join(analysis.missing_log_sources[:5])}")

        return analysis

    except Exception as e:
        print(f"❌ LLM Analysis failed: {e}")
        return None

def test_gap_analysis(environment_data):
    """Test gap analysis functionality."""
    print("\n🔍 Testing Gap Analysis...")

    try:
        gap_analyzer = GapAnalyzer()

        # Convert environment data to format expected by gap analyzer
        project_config = {
            'splunk_discovery_data': {
                'indexes': [
                    {
                        'name': idx.name,
                        'current_db_size_mb': idx.current_db_size_mb,
                        'total_event_count': idx.total_event_count,
                        'sourcetypes': idx.sourcetypes
                    }
                    for idx in environment_data.indexes
                ],
                'sourcetypes': [
                    {
                        'name': st.name,
                        'count': st.count,
                        'common_fields': st.common_fields
                    }
                    for st in environment_data.sourcetypes
                ]
            }
        }

        # Run analysis (synchronous call)
        result = asyncio.run(gap_analyzer.analyze([], project_config))

        print("✅ Gap Analysis completed:")
        print(f"   - Confidence: {result.confidence:.2f}")
        print(f"   - Total Gaps: {len(result.data.get('gaps', []))}")

        gaps = result.data.get('gaps', [])
        if gaps:
            print("\n🔍 Sample Gaps:")
            for gap in gaps[:3]:
                print(f"   - [{gap.get('severity', 'unknown').upper()}] {gap.get('description', 'No description')}")

        coverage_summary = result.data.get('coverage_summary', {})
        if coverage_summary:
            print("\n📊 Coverage Summary:")
            for key, value in coverage_summary.items():
                print(f"   - {key}: {value}")

        return result

    except Exception as e:
        print(f"❌ Gap Analysis failed: {e}")
        return None

def test_database_integration():
    """Test database operations."""
    print("\n💾 Testing Database Integration...")

    try:
        # Create test project
        project = db.create_project(
            name=TEST_CONFIG["test_project_name"],
            description="Test project for Splunk discovery validation"
        )
        print(f"✅ Created test project: {project.name} (ID: {project.id})")

        # Create test analysis run
        analysis_run = db.create_analysis_run(
            project_id=project.id,
            name="Test Discovery Run",
            config_data={
                'analysis_type': 'discovery',
                'source_type': 'splunk',
                'environment': 'test'
            }
        )
        print(f"✅ Created analysis run: {analysis_run.name} (ID: {analysis_run.id})")

        # Create sample log source
        log_source = db.create_log_source(
            project_id=project.id,
            name="splunk_index_security",
            source_type="splunk_index",
            config_data={
                'discovery_type': 'splunk_index',
                'index_metadata': {
                    'current_db_size_mb': 1000,
                    'total_event_count': 500000
                }
            }
        )
        print(f"✅ Created log source: {log_source.name}")

        return project.id

    except Exception as e:
        print(f"❌ Database integration failed: {e}")
        return None

def cleanup_test_data(project_id):
    """Clean up test data from database."""
    if project_id:
        print("\n🧹 Cleaning up test data...")
        try:
            # Get and delete log sources
            log_sources = db.get_log_sources(project_id)
            for source in log_sources:
                db.session.delete(source)

            # Get and delete analysis runs
            analysis_runs = db.get_analysis_runs(project_id)
            for run in analysis_runs:
                db.session.delete(run)

            # Delete project
            project = db.get_project(project_id)
            if project:
                db.session.delete(project)

            db.session.commit()
            print("✅ Test data cleaned up")

        except Exception as e:
            print(f"❌ Cleanup failed: {e}")

async def run_comprehensive_test():
    """Run all tests in sequence."""
    print("🚀 Starting Comprehensive Splunk Discovery Test")
    print("=" * 60)

    project_id = None

    try:
        # Test 1: Connection
        if not await test_splunk_connection():
            print("❌ Aborting tests - connection failed")
            return False

        # Test 2: Database
        project_id = test_database_integration()
        if not project_id:
            print("❌ Aborting tests - database integration failed")
            return False

        # Test 3: Discovery
        environment_data = await test_environment_discovery()
        if not environment_data:
            print("❌ Aborting tests - discovery failed")
            return False

        # Test 4: Gap Analysis
        gap_result = test_gap_analysis(environment_data)
        if not gap_result:
            print("⚠️  Gap analysis failed, but continuing...")

        # Test 5: LLM Analysis
        llm_result = await test_llm_analysis(environment_data)
        if not llm_result:
            print("⚠️  LLM analysis failed, but continuing...")

        print("\n" + "=" * 60)
        print("🎉 All core tests completed successfully!")
        print("✅ Splunk discovery functionality is working")

        return True

    except Exception as e:
        print(f"\n❌ Test suite failed with error: {e}")
        return False

    finally:
        # Always cleanup
        if project_id:
            cleanup_test_data(project_id)

def check_prerequisites():
    """Check if test prerequisites are met."""
    print("🔍 Checking Prerequisites...")

    # Check if Splunk is running
    try:
        response = requests.get("http://localhost:8000", timeout=5)
        print("✅ Splunk Web UI is accessible")
    except:
        print("❌ Splunk Web UI not accessible - is Docker running?")
        return False

    # Check if management port is accessible
    try:
        import socket
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        result = sock.connect_ex(('localhost', 8089))
        sock.close()
        if result == 0:
            print("✅ Splunk management port is accessible")
        else:
            print("❌ Splunk management port not accessible")
            return False
    except:
        print("❌ Cannot test Splunk management port")
        return False

    print("✅ Prerequisites check passed")
    return True

if __name__ == "__main__":
    print("DexGraph Splunk Discovery Test Suite")
    print("=" * 60)

    if not check_prerequisites():
        print("\n❌ Prerequisites not met. Please ensure:")
        print("   1. Docker is running")
        print("   2. Run: cd test && docker-compose up -d")
        print("   3. Wait for Splunk to be ready (~5-10 minutes)")
        sys.exit(1)

    # Run the comprehensive test
    success = asyncio.run(run_comprehensive_test())

    if success:
        print("\n🎉 Test suite completed successfully!")
        print("\nNext steps:")
        print("1. Try CLI: uv run dexgraph project create --name 'Test Project'")
        print("2. Run discovery: uv run dexgraph discover splunk --project 1")
        print("3. View results: uv run dexgraph discover status --project 1")
        sys.exit(0)
    else:
        print("\n❌ Test suite failed!")
        sys.exit(1)

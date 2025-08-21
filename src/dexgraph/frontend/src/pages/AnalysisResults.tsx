import React, { useEffect, useState } from 'react';
import { useParams, Link, useNavigate } from 'react-router-dom';
import { analysisApi, exportApi, downloadBlob } from '../services/api';
import { useWebSocket } from '../hooks/useWebSocket';
import { ConfidenceBreakdownChart, SeverityBreakdownChart, DetectionTypeBreakdownChart } from '../components/Charts';
import { MitreMatrix } from '../components/MitreMatrix';
import LogEntriesTable from '../components/LogEntriesTable';
import RawLogEntriesTable from '../components/RawLogEntriesTable';
import EnhancedDetectionsTable from '../components/EnhancedDetectionsTable';
import type { AnalysisSummary, Detection, MitreMapping, WebSocketMessage, ExportFormat } from '../types';

const AnalysisResults: React.FC = () => {
  const { runId } = useParams<{ runId: string }>();
  const runIdNum = runId ? parseInt(runId, 10) : null;
  const navigate = useNavigate();
  
  const [summary, setSummary] = useState<AnalysisSummary | null>(null);
  const [detections, setDetections] = useState<Detection[]>([]);
  const [mitreMappings, setMitreMappings] = useState<MitreMapping[]>([]);
  const [exportFormats, setExportFormats] = useState<ExportFormat[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [activeTab, setActiveTab] = useState<'overview' | 'detections' | 'mitre' | 'logs' | 'raw-data' | 'exports'>('overview');
  const [exportLoading, setExportLoading] = useState<string | null>(null);

  // WebSocket for real-time updates
  const { isConnected, lastMessage } = useWebSocket(runIdNum, {
    onMessage: (message: WebSocketMessage) => {
      if (message.type === 'analysis_completed' || message.type === 'analysis_progress') {
        // Refresh data when analysis completes or progresses
        loadAnalysisData();
      }
    },
  });

  useEffect(() => {
    if (runIdNum) {
      loadAnalysisData();
    }
  }, [runIdNum]);

  const loadAnalysisData = async () => {
    if (!runIdNum) return;

    try {
      setLoading(true);
      setError(null);

      // Load all data in parallel
      const [summaryData, detectionsData, mitreData, exportData] = await Promise.allSettled([
        analysisApi.getSummary(runIdNum),
        analysisApi.getDetections(runIdNum),
        analysisApi.getMitreMapping(runIdNum),
        exportApi.getFormats(runIdNum),
      ]);

      // Handle summary
      if (summaryData.status === 'fulfilled') {
        setSummary(summaryData.value);
      } else {
        console.error('Failed to load summary:', summaryData.reason);
      }

      // Handle detections
      if (detectionsData.status === 'fulfilled') {
        setDetections(detectionsData.value);
      } else {
        console.error('Failed to load detections:', detectionsData.reason);
      }

      // Handle MITRE mappings
      if (mitreData.status === 'fulfilled') {
        setMitreMappings(mitreData.value);
      } else {
        console.error('Failed to load MITRE mappings:', mitreData.reason);
      }

      // Handle export formats
      if (exportData.status === 'fulfilled') {
        setExportFormats(exportData.value.available_formats);
      } else {
        console.error('Failed to load export formats:', exportData.reason);
      }

    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load analysis data');
    } finally {
      setLoading(false);
    }
  };

  const handleExport = async (format: string) => {
    if (!runIdNum) return;

    try {
      setExportLoading(format);
      let blob: Blob;
      let filename: string;

      switch (format) {
        case 'json':
          blob = await exportApi.downloadJson(runIdNum);
          filename = `analysis_${runIdNum}_results.json`;
          break;
        case 'csv_summary':
          blob = await exportApi.downloadCsvSummary(runIdNum);
          filename = `analysis_${runIdNum}_summary.csv`;
          break;
        case 'csv_detections':
          blob = await exportApi.downloadCsvDetections(runIdNum);
          filename = `analysis_${runIdNum}_detections.csv`;
          break;
        case 'csv_gaps':
          blob = await exportApi.downloadCsvGaps(runIdNum);
          filename = `analysis_${runIdNum}_gaps.csv`;
          break;
        case 'html':
          blob = await exportApi.downloadHtml(runIdNum);
          filename = `analysis_${runIdNum}_report.html`;
          break;
        default:
          throw new Error(`Unknown export format: ${format}`);
      }

      downloadBlob(blob, filename);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to export data');
    } finally {
      setExportLoading(null);
    }
  };

  const getStatusBadge = (status: string) => {
    const badgeClasses = {
      completed: 'badge badge-success',
      running: 'badge badge-info',
      pending: 'badge badge-warning',
      failed: 'badge badge-error',
    };
    
    return (
      <span className={badgeClasses[status as keyof typeof badgeClasses] || 'badge'}>
        {status}
      </span>
    );
  };

  const getSeverityBadge = (severity: string) => {
    const badgeClasses = {
      critical: 'badge badge-error',
      high: 'badge badge-error',
      medium: 'badge badge-warning',
      low: 'badge badge-success',
    };
    
    return (
      <span className={badgeClasses[severity as keyof typeof badgeClasses] || 'badge'}>
        {severity}
      </span>
    );
  };

  const formatDate = (dateString: string) => {
    return new Date(dateString).toLocaleString();
  };

  const handleDeleteAnalysis = async () => {
    if (!runIdNum || !summary) return;
    
    if (!confirm(`Are you sure you want to delete "${summary.analysis_run.name}"? This action cannot be undone.`)) {
      return;
    }

    try {
      await analysisApi.delete(runIdNum);
      alert('Analysis run deleted successfully');
      navigate('/projects');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to delete analysis run');
    }
  };

  if (loading) {
    return (
      <div className="flex justify-center items-center h-64">
        <div className="text-lg">Loading analysis results...</div>
      </div>
    );
  }

  if (error) {
    return (
      <div className="card">
        <div className="text-red-400">Error: {error}</div>
        <button
          onClick={() => window.location.reload()}
          className="btn-primary mt-4"
        >
          Retry
        </button>
      </div>
    );
  }

  if (!summary) {
    return (
      <div className="card">
        <div className="text-center py-8">
          <p className="text-gray-400">Analysis results not found</p>
          <Link to="/projects" className="btn-primary mt-4">
            Back to Projects
          </Link>
        </div>
      </div>
    );
  }

  const tabs = [
    { id: 'overview', label: 'Overview', icon: '📊' },
    { id: 'detections', label: 'Detections', icon: '🔍', count: detections.length },
    { id: 'mitre', label: 'MITRE ATT&CK', icon: '🛡️', count: mitreMappings.length },
    { id: 'logs', label: 'Analysis Logs', icon: '📝' },
    { id: 'raw-data', label: 'Raw Data', icon: '📄', count: summary?.analysis_run.log_entry_count },
    { id: 'exports', label: 'Exports', icon: '💾' },
  ];

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex justify-between items-start">
        <div>
          <div className="flex items-center space-x-4 mb-2">
            <h1 className="text-3xl font-bold text-white">{summary.analysis_run.name}</h1>
            {getStatusBadge(summary.analysis_run.status)}
            {isConnected && (
              <span className="text-green-400 text-sm">🟢 Live</span>
            )}
          </div>
          <p className="text-gray-400">
            Analysis Run #{summary.analysis_run.id} • Started {formatDate(summary.analysis_run.start_time)}
            {summary.analysis_run.processing_time && (
              <> • Duration: {summary.analysis_run.processing_time.toFixed(1)}s</>
            )}
          </p>
        </div>
        
        <div className="flex space-x-3">
          <button
            onClick={handleDeleteAnalysis}
            className="btn bg-red-900 text-red-300 border-red-600 hover:bg-red-800"
          >
            Delete Analysis
          </button>
          <Link to="/projects" className="btn-secondary">
            ← Back to Projects
          </Link>
        </div>
      </div>

      {/* Real-time status */}
      {lastMessage && lastMessage.type === 'analysis_progress' && (
        <div className="bg-blue-900 border border-blue-600 rounded-lg p-4">
          <p className="text-blue-300">
            Analysis in progress... {lastMessage.message}
          </p>
        </div>
      )}

      {/* Tabs */}
      <div className="border-b border-gray-600">
        <nav className="flex space-x-8">
          {tabs.map((tab) => (
            <button
              key={tab.id}
              onClick={() => setActiveTab(tab.id as typeof activeTab)}
              className={`flex items-center space-x-2 py-2 px-1 border-b-2 font-medium text-sm transition-colors ${
                activeTab === tab.id
                  ? 'border-dex-blue text-dex-blue'
                  : 'border-transparent text-gray-400 hover:text-gray-300 hover:border-gray-300'
              }`}
            >
              <span>{tab.icon}</span>
              <span>{tab.label}</span>
              {tab.count !== undefined && (
                <span className="bg-gray-600 text-gray-300 rounded-full px-2 py-0.5 text-xs">
                  {tab.count}
                </span>
              )}
            </button>
          ))}
        </nav>
      </div>

      {/* Tab Content */}
      {activeTab === 'overview' && (
        <div className="space-y-6">
          {/* Summary Stats */}
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-6">
            <div className="card">
              <div className="flex items-center justify-between">
                <div>
                  <p className="text-gray-400 text-sm">Input Events</p>
                  <p className="text-2xl font-bold text-white">
                    {summary.analysis_run.log_entry_count?.toLocaleString() || 0}
                  </p>
                </div>
                <div className="text-3xl">📄</div>
              </div>
            </div>

            <div className="card">
              <div className="flex items-center justify-between">
                <div>
                  <p className="text-gray-400 text-sm">Total Detections</p>
                  <p className="text-2xl font-bold text-white">
                    {summary.detection_summary.total_detections}
                  </p>
                </div>
                <div className="text-3xl">🔍</div>
              </div>
            </div>

            <div className="card">
              <div className="flex items-center justify-between">
                <div>
                  <p className="text-gray-400 text-sm">High Confidence</p>
                  <p className="text-2xl font-bold text-green-400">
                    {summary.detection_summary.confidence_breakdown.high}
                  </p>
                </div>
                <div className="text-3xl">✅</div>
              </div>
            </div>

            <div className="card">
              <div className="flex items-center justify-between">
                <div>
                  <p className="text-gray-400 text-sm">MITRE Techniques</p>
                  <p className="text-2xl font-bold text-blue-400">
                    {new Set(mitreMappings.map(m => m.technique_id)).size}
                  </p>
                </div>
                <div className="text-3xl">🛡️</div>
              </div>
            </div>
          </div>

          {/* Charts */}
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
            <div className="card">
              <h3 className="text-lg font-semibold text-white mb-4">Confidence Breakdown</h3>
              <ConfidenceBreakdownChart data={summary.detection_summary.confidence_breakdown} />
            </div>

            <div className="card">
              <h3 className="text-lg font-semibold text-white mb-4">Severity Distribution</h3>
              <SeverityBreakdownChart data={summary.detection_summary.severity_breakdown} />
            </div>

            <div className="card">
              <h3 className="text-lg font-semibold text-white mb-4">Detection Types</h3>
              <DetectionTypeBreakdownChart data={summary.detection_summary.type_breakdown} />
            </div>
          </div>
        </div>
      )}

      {activeTab === 'detections' && (
        <EnhancedDetectionsTable detections={detections} />
      )}

      {activeTab === 'mitre' && (
        <MitreMatrix mitreMappings={mitreMappings} detections={detections} />
      )}

      {activeTab === 'logs' && runIdNum && (
        <div className="space-y-4">
          <div className="flex justify-between items-center">
            <div>
              <h3 className="text-lg font-semibold text-white">Analysis Log Entries</h3>
              <p className="text-gray-400 text-sm">
                Detailed log entries from the analysis process, including debug information, warnings, and errors.
              </p>
            </div>
          </div>
          <LogEntriesTable runId={runIdNum} />
        </div>
      )}

      {activeTab === 'raw-data' && runIdNum && (
        <div className="space-y-4">
          <div className="flex justify-between items-center">
            <div>
              <h3 className="text-lg font-semibold text-white">Raw Log Data</h3>
              <p className="text-gray-400 text-sm">
                The original raw log entries that were processed during analysis. This is the actual data from your Splunk, files, or other sources.
              </p>
            </div>
          </div>
          <RawLogEntriesTable runId={runIdNum} />
        </div>
      )}

      {activeTab === 'exports' && (
        <div className="card">
          <h3 className="text-lg font-semibold text-white mb-4">Export Analysis Results</h3>
          
          {exportFormats.length === 0 ? (
            <div className="text-center py-8">
              <p className="text-gray-400">No export formats available</p>
            </div>
          ) : (
            <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
              {exportFormats.map((format) => (
                <div key={format.format} className="bg-gray-800 rounded-lg p-4">
                  <h4 className="font-medium text-white mb-2">{format.format.toUpperCase()}</h4>
                  <p className="text-gray-400 text-sm mb-4">{format.description}</p>
                  <button
                    onClick={() => handleExport(format.format)}
                    disabled={exportLoading === format.format}
                    className="btn-primary w-full"
                  >
                    {exportLoading === format.format ? 'Downloading...' : 'Download'}
                  </button>
                </div>
              ))}
            </div>
          )}
        </div>
      )}
    </div>
  );
};

export default AnalysisResults;
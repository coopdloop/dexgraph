import React, { useState, useEffect, useMemo } from 'react';
import { logsApi } from '../services/api';
import type { AnalysisLogEntry } from '../types';

interface LogEntriesTableProps {
  runId: number;
}

interface LogLevel {
  level: string;
  count: number;
  color: string;
}

const LogEntriesTable: React.FC<LogEntriesTableProps> = ({ runId }) => {
  const [logs, setLogs] = useState<AnalysisLogEntry[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  
  // Filters and search
  const [searchQuery, setSearchQuery] = useState('');
  const [selectedLevel, setSelectedLevel] = useState('');
  const [selectedModule, setSelectedModule] = useState('');
  const [currentPage, setCurrentPage] = useState(1);
  const [itemsPerPage, setItemsPerPage] = useState(50);

  useEffect(() => {
    loadLogs();
  }, [runId]);

  const loadLogs = async () => {
    try {
      setLoading(true);
      setError(null);
      const logEntries = await logsApi.getAnalysisLogs(runId);
      setLogs(logEntries);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load logs');
    } finally {
      setLoading(false);
    }
  };

  // Filter and search logic
  const filteredLogs = useMemo(() => {
    return logs.filter(log => {
      const matchesSearch = searchQuery === '' || 
        log.message.toLowerCase().includes(searchQuery.toLowerCase()) ||
        log.module?.toLowerCase().includes(searchQuery.toLowerCase()) ||
        JSON.stringify(log.metadata || {}).toLowerCase().includes(searchQuery.toLowerCase());
      
      const matchesLevel = selectedLevel === '' || log.level === selectedLevel;
      const matchesModule = selectedModule === '' || log.module === selectedModule;
      
      return matchesSearch && matchesLevel && matchesModule;
    });
  }, [logs, searchQuery, selectedLevel, selectedModule]);

  // Pagination
  const totalPages = Math.ceil(filteredLogs.length / itemsPerPage);
  const paginatedLogs = filteredLogs.slice(
    (currentPage - 1) * itemsPerPage,
    currentPage * itemsPerPage
  );

  // Get unique levels and modules for filters
  const logLevels: LogLevel[] = useMemo(() => {
    const levelCounts = logs.reduce((acc, log) => {
      acc[log.level] = (acc[log.level] || 0) + 1;
      return acc;
    }, {} as Record<string, number>);

    const levelColors: Record<string, string> = {
      ERROR: 'text-red-400',
      WARNING: 'text-yellow-400', 
      WARN: 'text-yellow-400',
      INFO: 'text-blue-400',
      DEBUG: 'text-gray-400',
    };

    return Object.entries(levelCounts).map(([level, count]) => ({
      level,
      count,
      color: levelColors[level.toUpperCase()] || 'text-gray-300'
    }));
  }, [logs]);

  const uniqueModules = useMemo(() => {
    return Array.from(new Set(logs.map(log => log.module).filter(Boolean))).sort();
  }, [logs]);

  const getLevelBadgeClass = (level: string) => {
    const classes = {
      ERROR: 'bg-red-900 text-red-300 border-red-600',
      WARNING: 'bg-yellow-900 text-yellow-300 border-yellow-600',
      WARN: 'bg-yellow-900 text-yellow-300 border-yellow-600', 
      INFO: 'bg-blue-900 text-blue-300 border-blue-600',
      DEBUG: 'bg-gray-900 text-gray-400 border-gray-600',
    };
    return classes[level.toUpperCase() as keyof typeof classes] || 'bg-gray-800 text-gray-300 border-gray-600';
  };

  const formatTimestamp = (timestamp: string) => {
    return new Date(timestamp).toLocaleString('en-US', {
      month: '2-digit',
      day: '2-digit',
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
      fractionalSecondDigits: 3
    });
  };

  const clearFilters = () => {
    setSearchQuery('');
    setSelectedLevel('');
    setSelectedModule('');
    setCurrentPage(1);
  };

  if (loading) {
    return (
      <div className="flex justify-center items-center py-12">
        <div className="text-lg text-gray-400">Loading log entries...</div>
      </div>
    );
  }

  if (error) {
    return (
      <div className="bg-red-900 border border-red-600 rounded-lg p-4">
        <p className="text-red-300">Error loading logs: {error}</p>
        <button
          onClick={loadLogs}
          className="mt-2 text-red-400 hover:text-red-300 underline"
        >
          Retry
        </button>
      </div>
    );
  }

  return (
    <div className="space-y-4">
      {/* Search and Filters */}
      <div className="bg-gray-800 rounded-lg p-4">
        <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
          {/* Search */}
          <div className="md:col-span-2">
            <label className="block text-sm font-medium text-gray-300 mb-2">
              Search Messages
            </label>
            <input
              type="text"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Search messages, modules, or metadata..."
              className="w-full px-3 py-2 bg-gray-700 border border-gray-600 rounded-lg text-white placeholder-gray-400 focus:outline-none focus:border-dex-blue"
            />
          </div>

          {/* Level Filter */}
          <div>
            <label className="block text-sm font-medium text-gray-300 mb-2">
              Log Level
            </label>
            <select
              value={selectedLevel}
              onChange={(e) => setSelectedLevel(e.target.value)}
              className="w-full px-3 py-2 bg-gray-700 border border-gray-600 rounded-lg text-white focus:outline-none focus:border-dex-blue"
            >
              <option value="">All Levels</option>
              {logLevels.map((levelInfo) => (
                <option key={levelInfo.level} value={levelInfo.level}>
                  {levelInfo.level} ({levelInfo.count})
                </option>
              ))}
            </select>
          </div>

          {/* Module Filter */}
          <div>
            <label className="block text-sm font-medium text-gray-300 mb-2">
              Module
            </label>
            <select
              value={selectedModule}
              onChange={(e) => setSelectedModule(e.target.value)}
              className="w-full px-3 py-2 bg-gray-700 border border-gray-600 rounded-lg text-white focus:outline-none focus:border-dex-blue"
            >
              <option value="">All Modules</option>
              {uniqueModules.map((module) => (
                <option key={module} value={module}>
                  {module}
                </option>
              ))}
            </select>
          </div>
        </div>

        {/* Filter Actions */}
        <div className="flex justify-between items-center mt-4">
          <div className="text-sm text-gray-400">
            Showing {filteredLogs.length} of {logs.length} log entries
          </div>
          <div className="flex space-x-2">
            <button
              onClick={clearFilters}
              className="px-3 py-1 bg-gray-700 text-gray-300 rounded hover:bg-gray-600 transition-colors text-sm"
              disabled={!searchQuery && !selectedLevel && !selectedModule}
            >
              Clear Filters
            </button>
            <button
              onClick={loadLogs}
              className="px-3 py-1 bg-dex-blue text-white rounded hover:bg-blue-600 transition-colors text-sm"
            >
              Refresh
            </button>
          </div>
        </div>
      </div>

      {/* Results Info */}
      {filteredLogs.length === 0 ? (
        <div className="text-center py-8">
          <p className="text-gray-400">
            {logs.length === 0 ? 'No log entries found' : 'No entries match your filters'}
          </p>
        </div>
      ) : (
        <>
          {/* Log Table */}
          <div className="bg-gray-800 rounded-lg overflow-hidden">
            <div className="overflow-x-auto">
              <table className="w-full text-sm">
                <thead className="bg-gray-900">
                  <tr>
                    <th className="px-4 py-3 text-left font-medium text-gray-300 w-32">Timestamp</th>
                    <th className="px-4 py-3 text-left font-medium text-gray-300 w-20">Level</th>
                    <th className="px-4 py-3 text-left font-medium text-gray-300 w-24">Module</th>
                    <th className="px-4 py-3 text-left font-medium text-gray-300">Message</th>
                    <th className="px-4 py-3 text-left font-medium text-gray-300 w-20">Details</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-gray-700">
                  {paginatedLogs.map((log, index) => (
                    <tr 
                      key={log.id || index} 
                      className="hover:bg-gray-750 transition-colors"
                    >
                      <td className="px-4 py-3 text-gray-400 font-mono text-xs">
                        {formatTimestamp(log.timestamp)}
                      </td>
                      <td className="px-4 py-3">
                        <span className={`px-2 py-1 rounded text-xs border ${getLevelBadgeClass(log.level)}`}>
                          {log.level}
                        </span>
                      </td>
                      <td className="px-4 py-3 text-gray-300 text-xs">
                        {log.module || '-'}
                      </td>
                      <td className="px-4 py-3 text-gray-100">
                        <div className="max-w-lg">
                          {log.message}
                        </div>
                      </td>
                      <td className="px-4 py-3">
                        {log.metadata && Object.keys(log.metadata).length > 0 && (
                          <details className="cursor-pointer">
                            <summary className="text-dex-blue hover:text-blue-400 text-xs">
                              metadata
                            </summary>
                            <pre className="mt-2 p-2 bg-gray-900 rounded text-xs text-gray-300 overflow-auto max-w-xs">
                              {JSON.stringify(log.metadata, null, 2)}
                            </pre>
                          </details>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>

          {/* Pagination */}
          <div className="flex justify-between items-center">
            <div className="flex items-center space-x-2">
              <span className="text-sm text-gray-400">Rows per page:</span>
              <select
                value={itemsPerPage}
                onChange={(e) => {
                  setItemsPerPage(Number(e.target.value));
                  setCurrentPage(1);
                }}
                className="px-2 py-1 bg-gray-700 border border-gray-600 rounded text-white text-sm focus:outline-none focus:border-dex-blue"
              >
                <option value={25}>25</option>
                <option value={50}>50</option>
                <option value={100}>100</option>
                <option value={500}>500</option>
              </select>
            </div>

            <div className="flex items-center space-x-2">
              <button
                onClick={() => setCurrentPage(Math.max(1, currentPage - 1))}
                disabled={currentPage === 1}
                className="px-3 py-1 bg-gray-700 text-gray-300 rounded hover:bg-gray-600 disabled:opacity-50 disabled:cursor-not-allowed"
              >
                Previous
              </button>
              
              <span className="text-sm text-gray-400">
                Page {currentPage} of {totalPages} ({filteredLogs.length} entries)
              </span>
              
              <button
                onClick={() => setCurrentPage(Math.min(totalPages, currentPage + 1))}
                disabled={currentPage === totalPages}
                className="px-3 py-1 bg-gray-700 text-gray-300 rounded hover:bg-gray-600 disabled:opacity-50 disabled:cursor-not-allowed"
              >
                Next
              </button>
            </div>
          </div>
        </>
      )}
    </div>
  );
};

export default LogEntriesTable;
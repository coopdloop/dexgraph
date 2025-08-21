import React, { useState, useEffect, useMemo } from 'react';
import { logsApi } from '../services/api';
import type { RawLogEntry } from '../types';

interface RawLogEntriesTableProps {
  runId: number;
}

const RawLogEntriesTable: React.FC<RawLogEntriesTableProps> = ({ runId }) => {
  const [rawLogs, setRawLogs] = useState<RawLogEntry[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [totalCount, setTotalCount] = useState(0);
  
  // Pagination and filtering
  const [searchQuery, setSearchQuery] = useState('');
  const [selectedSourceType, setSelectedSourceType] = useState('');
  const [selectedHost, setSelectedHost] = useState('');
  const [currentPage, setCurrentPage] = useState(1);
  const [itemsPerPage, setItemsPerPage] = useState(50);

  useEffect(() => {
    loadRawLogs();
  }, [runId, currentPage, itemsPerPage]);

  const loadRawLogs = async () => {
    try {
      setLoading(true);
      setError(null);
      const offset = (currentPage - 1) * itemsPerPage;
      const response = await logsApi.getRawLogEntries(runId, itemsPerPage, offset);
      setRawLogs(response.entries);
      setTotalCount(response.total_count);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load raw logs');
    } finally {
      setLoading(false);
    }
  };

  // Client-side filtering (for loaded entries)
  const filteredLogs = useMemo(() => {
    return rawLogs.filter(log => {
      const matchesSearch = searchQuery === '' || 
        log.raw_message.toLowerCase().includes(searchQuery.toLowerCase()) ||
        log.source_host?.toLowerCase().includes(searchQuery.toLowerCase());
      
      const matchesSourceType = selectedSourceType === '' || log.source_type === selectedSourceType;
      const matchesHost = selectedHost === '' || log.source_host === selectedHost;
      
      return matchesSearch && matchesSourceType && matchesHost;
    });
  }, [rawLogs, searchQuery, selectedSourceType, selectedHost]);

  // Get unique values for filters
  const uniqueSourceTypes = useMemo(() => {
    return Array.from(new Set(rawLogs.map(log => log.source_type).filter(Boolean))).sort();
  }, [rawLogs]);

  const uniqueHosts = useMemo(() => {
    return Array.from(new Set(rawLogs.map(log => log.source_host).filter(Boolean))).sort();
  }, [rawLogs]);

  const formatTimestamp = (timestamp?: string) => {
    if (!timestamp) return '-';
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
    setSelectedSourceType('');
    setSelectedHost('');
  };

  const totalPages = Math.ceil(totalCount / itemsPerPage);

  if (loading) {
    return (
      <div className="flex justify-center items-center py-12">
        <div className="text-lg text-gray-400">Loading raw log entries...</div>
      </div>
    );
  }

  if (error) {
    return (
      <div className="bg-red-900 border border-red-600 rounded-lg p-4">
        <p className="text-red-300">Error loading raw logs: {error}</p>
        <button
          onClick={loadRawLogs}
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
              Search Raw Messages
            </label>
            <input
              type="text"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Search in raw messages or hosts..."
              className="w-full px-3 py-2 bg-gray-700 border border-gray-600 rounded-lg text-white placeholder-gray-400 focus:outline-none focus:border-dex-blue"
            />
          </div>

          {/* Source Type Filter */}
          <div>
            <label className="block text-sm font-medium text-gray-300 mb-2">
              Source Type
            </label>
            <select
              value={selectedSourceType}
              onChange={(e) => setSelectedSourceType(e.target.value)}
              className="w-full px-3 py-2 bg-gray-700 border border-gray-600 rounded-lg text-white focus:outline-none focus:border-dex-blue"
            >
              <option value="">All Types</option>
              {uniqueSourceTypes.map((sourceType) => (
                <option key={sourceType} value={sourceType}>
                  {sourceType}
                </option>
              ))}
            </select>
          </div>

          {/* Host Filter */}
          <div>
            <label className="block text-sm font-medium text-gray-300 mb-2">
              Source Host
            </label>
            <select
              value={selectedHost}
              onChange={(e) => setSelectedHost(e.target.value)}
              className="w-full px-3 py-2 bg-gray-700 border border-gray-600 rounded-lg text-white focus:outline-none focus:border-dex-blue"
            >
              <option value="">All Hosts</option>
              {uniqueHosts.map((host) => (
                <option key={host} value={host}>
                  {host}
                </option>
              ))}
            </select>
          </div>
        </div>

        {/* Filter Actions */}
        <div className="flex justify-between items-center mt-4">
          <div className="text-sm text-gray-400">
            Showing {filteredLogs.length} of {rawLogs.length} loaded entries (Total: {totalCount})
          </div>
          <div className="flex space-x-2">
            <button
              onClick={clearFilters}
              className="px-3 py-1 bg-gray-700 text-gray-300 rounded hover:bg-gray-600 transition-colors text-sm"
              disabled={!searchQuery && !selectedSourceType && !selectedHost}
            >
              Clear Filters
            </button>
            <button
              onClick={loadRawLogs}
              className="px-3 py-1 bg-dex-blue text-white rounded hover:bg-blue-600 transition-colors text-sm"
            >
              Refresh
            </button>
          </div>
        </div>
      </div>

      {/* Results */}
      {filteredLogs.length === 0 ? (
        <div className="text-center py-8">
          <p className="text-gray-400">
            {rawLogs.length === 0 ? 'No raw log entries found' : 'No entries match your filters'}
          </p>
        </div>
      ) : (
        <>
          {/* Raw Logs Table */}
          <div className="bg-gray-800 rounded-lg overflow-hidden">
            <div className="overflow-x-auto">
              <table className="w-full text-sm">
                <thead className="bg-gray-900">
                  <tr>
                    <th className="px-4 py-3 text-left font-medium text-gray-300 w-32">Timestamp</th>
                    <th className="px-4 py-3 text-left font-medium text-gray-300 w-20">Level</th>
                    <th className="px-4 py-3 text-left font-medium text-gray-300 w-24">Source</th>
                    <th className="px-4 py-3 text-left font-medium text-gray-300 w-24">Host</th>
                    <th className="px-4 py-3 text-left font-medium text-gray-300">Raw Message</th>
                    <th className="px-4 py-3 text-left font-medium text-gray-300 w-20">Details</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-gray-700">
                  {filteredLogs.map((log, index) => (
                    <tr 
                      key={log.id || index} 
                      className="hover:bg-gray-750 transition-colors"
                    >
                      <td className="px-4 py-3 text-gray-400 font-mono text-xs">
                        {formatTimestamp(log.original_timestamp)}
                      </td>
                      <td className="px-4 py-3">
                        {log.log_level && (
                          <span className="px-2 py-1 rounded text-xs border bg-gray-700 text-gray-300 border-gray-600">
                            {log.log_level}
                          </span>
                        )}
                      </td>
                      <td className="px-4 py-3 text-gray-300 text-xs">
                        {log.source_type || '-'}
                      </td>
                      <td className="px-4 py-3 text-gray-300 text-xs">
                        {log.source_host || '-'}
                      </td>
                      <td className="px-4 py-3 text-gray-100">
                        <div className="max-w-2xl">
                          <pre className="whitespace-pre-wrap font-mono text-xs">
                            {log.raw_message}
                          </pre>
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
                <option value={200}>200</option>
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
                Page {currentPage} of {totalPages} ({totalCount} total entries)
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

export default RawLogEntriesTable;
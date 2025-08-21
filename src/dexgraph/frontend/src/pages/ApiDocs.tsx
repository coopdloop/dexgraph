import React, { useState } from 'react';

const ApiDocs: React.FC = () => {
  const [viewMode, setViewMode] = useState<'swagger' | 'redoc'>('swagger');

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex justify-between items-center">
        <div>
          <h1 className="text-3xl font-bold text-white mb-2">API Documentation</h1>
          <p className="text-gray-400">Interactive API documentation for DexGraph</p>
        </div>
        
        {/* View Mode Toggle */}
        <div className="flex bg-gray-800 rounded-lg p-1">
          <button
            onClick={() => setViewMode('swagger')}
            className={`px-4 py-2 rounded-md text-sm font-medium transition-colors ${
              viewMode === 'swagger'
                ? 'bg-dex-blue text-white'
                : 'text-gray-300 hover:text-white hover:bg-gray-700'
            }`}
          >
            Swagger UI
          </button>
          <button
            onClick={() => setViewMode('redoc')}
            className={`px-4 py-2 rounded-md text-sm font-medium transition-colors ${
              viewMode === 'redoc'
                ? 'bg-dex-blue text-white'
                : 'text-gray-300 hover:text-white hover:bg-gray-700'
            }`}
          >
            ReDoc
          </button>
        </div>
      </div>

      {/* Iframe Container */}
      <div className="bg-white rounded-lg overflow-hidden shadow-xl" style={{ height: 'calc(100vh - 200px)' }}>
        <iframe
          src={viewMode === 'swagger' ? '/api/docs' : '/api/redoc'}
          title={`API Documentation - ${viewMode === 'swagger' ? 'Swagger UI' : 'ReDoc'}`}
          className="w-full h-full border-0"
          style={{ minHeight: '600px' }}
        />
      </div>
    </div>
  );
};

export default ApiDocs;
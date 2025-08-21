import React from 'react';
import { Routes, Route, Link, useLocation } from 'react-router-dom';
import Dashboard from './pages/Dashboard';
import Projects from './pages/Projects';
import AnalysisResults from './pages/AnalysisResults';
import ApiDocs from './pages/ApiDocs';
import Settings from './pages/Settings';
import Vendors from './pages/Vendors';

const App: React.FC = () => {
  const location = useLocation();

  const navigation = [
    { name: 'Security Operations', path: '/', icon: '🛡️' },
    { name: 'XDR Analytics', path: '/projects', icon: '🔍' },
    { name: 'Threat Intelligence', path: '/vendors', icon: '⚠️' },
    { name: 'AI Configuration', path: '/settings', icon: '🤖' },
    { name: 'API Docs', path: '/docs', icon: '📖' },
  ];

  return (
    <div className="min-h-screen bg-gray-900 text-white">
      {/* Header */}
      <header className="bg-dex-gray shadow-lg">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8">
          <div className="flex justify-between items-center py-4">
            <div className="flex items-center space-x-4">
              <div className="flex items-center space-x-3">
                <div className="bg-gradient-to-r from-blue-500 to-purple-600 p-2 rounded-lg">
                  <span className="text-white font-bold text-xl">🛡️</span>
                </div>
                <div>
                  <h1 className="text-2xl font-bold bg-gradient-to-r from-blue-400 to-purple-500 bg-clip-text text-transparent">
                    DexGraph XDR
                  </h1>
                  <span className="text-xs text-gray-400 block">AI-Enhanced Extended Detection & Response</span>
                </div>
              </div>
            </div>

            <nav className="hidden md:flex space-x-8">
              {navigation.map((item) => (
                <Link
                  key={item.name}
                  to={item.path}
                  className={`flex items-center space-x-2 px-3 py-2 rounded-md text-sm font-medium transition-colors ${
                    location.pathname === item.path
                      ? 'bg-dex-blue text-white'
                      : 'text-gray-300 hover:text-white hover:bg-gray-700'
                  }`}
                >
                  <span>{item.icon}</span>
                  <span>{item.name}</span>
                </Link>
              ))}
            </nav>
          </div>
        </div>
      </header>

      {/* Main Content */}
      <main className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-8">
        <Routes>
          <Route path="/" element={<Dashboard />} />
          <Route path="/projects" element={<Projects />} />
          <Route path="/analysis/:runId" element={<AnalysisResults />} />
          <Route path="/vendors" element={<Vendors />} />
          <Route path="/settings" element={<Settings />} />
          <Route path="/docs" element={<ApiDocs />} />
        </Routes>
      </main>

      {/* Footer */}
      <footer className="bg-dex-gray mt-auto">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-4">
          <div className="text-center text-gray-400 text-sm">
            <p>&copy; 2025 DexGraph XDR. Next-generation AI-powered extended detection and response platform.</p>
          </div>
        </div>
      </footer>
    </div>
  );
};

export default App;

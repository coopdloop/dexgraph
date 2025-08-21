import React, { useEffect, useState } from 'react';
import { configApi } from '../services/api';
import type { AppConfig, SplunkConfig, OpenSearchConfig, LLMConfig, ConnectionTestResult } from '../types';

const Settings: React.FC = () => {
  const [config, setConfig] = useState<AppConfig | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [saving, setSaving] = useState<string | null>(null);
  const [testing, setTesting] = useState<string | null>(null);
  const [activeTab, setActiveTab] = useState<'splunk' | 'opensearch' | 'llm' | 'database'>('splunk');

  // Form states
  const [splunkForm, setSplunkForm] = useState<Partial<SplunkConfig>>({});
  const [openSearchForm, setOpenSearchForm] = useState<Partial<OpenSearchConfig>>({});
  const [llmForm, setLlmForm] = useState<Partial<LLMConfig>>({});

  // Connection test results
  const [connectionResults, setConnectionResults] = useState<Record<string, ConnectionTestResult>>({});

  useEffect(() => {
    loadConfig();
  }, []);

  const loadConfig = async () => {
    try {
      setLoading(true);
      const data = await configApi.get();
      setConfig(data);
      
      // Initialize form states
      setSplunkForm(data.splunk);
      setOpenSearchForm(data.opensearch);
      setLlmForm(data.llm);
      
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load configuration');
    } finally {
      setLoading(false);
    }
  };

  const handleSaveSplunk = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      setSaving('splunk');
      await configApi.updateSplunk(splunkForm);
      await loadConfig(); // Reload to get updated config
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to save Splunk configuration');
    } finally {
      setSaving(null);
    }
  };

  const handleSaveOpenSearch = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      setSaving('opensearch');
      await configApi.updateOpenSearch(openSearchForm);
      await loadConfig();
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to save OpenSearch configuration');
    } finally {
      setSaving(null);
    }
  };

  const handleSaveLLM = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      setSaving('llm');
      await configApi.updateLLM(llmForm);
      await loadConfig();
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to save LLM configuration');
    } finally {
      setSaving(null);
    }
  };

  const handleTestConnection = async (platform: 'splunk' | 'opensearch') => {
    try {
      setTesting(platform);
      const result = await configApi.testConnection(platform);
      setConnectionResults(prev => ({
        ...prev,
        [platform]: result
      }));
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : `Failed to test ${platform} connection`);
    } finally {
      setTesting(null);
    }
  };

  const getConnectionStatus = (platform: string) => {
    const result = connectionResults[platform];
    if (!result) return null;
    
    if (result.connected) {
      return (
        <div className="mt-2 p-3 bg-green-900 border border-green-600 rounded-lg">
          <div className="flex items-center space-x-2">
            <span className="text-green-400">✅</span>
            <span className="text-green-300">Connected successfully</span>
          </div>
          {result.server_name && (
            <div className="mt-1 text-sm text-green-400">
              Server: {result.server_name} ({result.version})
            </div>
          )}
        </div>
      );
    } else {
      return (
        <div className="mt-2 p-3 bg-red-900 border border-red-600 rounded-lg">
          <div className="flex items-center space-x-2">
            <span className="text-red-400">❌</span>
            <span className="text-red-300">Connection failed</span>
          </div>
          {result.error && (
            <div className="mt-1 text-sm text-red-400">{result.error}</div>
          )}
        </div>
      );
    }
  };

  if (loading) {
    return (
      <div className="flex justify-center items-center h-64">
        <div className="text-lg">Loading configuration...</div>
      </div>
    );
  }

  if (!config) {
    return (
      <div className="card">
        <div className="text-red-400">Failed to load configuration</div>
      </div>
    );
  }

  const tabs = [
    { id: 'splunk', name: 'Splunk', icon: '🔍' },
    { id: 'opensearch', name: 'OpenSearch', icon: '🔎' },
    { id: 'llm', name: 'LLM', icon: '🤖' },
    { id: 'database', name: 'Database', icon: '💾' },
  ] as const;

  return (
    <div className="space-y-8">
      {/* Page Header */}
      <div>
        <h1 className="text-3xl font-bold text-white mb-2">Settings</h1>
        <p className="text-gray-400">Configure logging platforms and system settings</p>
      </div>

      {error && (
        <div className="bg-red-900 border border-red-600 rounded-lg p-4">
          <p className="text-red-300">{error}</p>
          <button
            onClick={() => setError(null)}
            className="mt-2 text-red-400 hover:text-red-300"
          >
            Dismiss
          </button>
        </div>
      )}

      {/* Configuration Tabs */}
      <div className="card">
        {/* Tab Navigation */}
        <div className="border-b border-gray-700 mb-6">
          <nav className="flex space-x-8">
            {tabs.map((tab) => (
              <button
                key={tab.id}
                onClick={() => setActiveTab(tab.id)}
                className={`flex items-center space-x-2 py-2 px-1 border-b-2 font-medium text-sm transition-colors ${
                  activeTab === tab.id
                    ? 'border-dex-blue text-dex-blue'
                    : 'border-transparent text-gray-400 hover:text-gray-300 hover:border-gray-300'
                }`}
              >
                <span>{tab.icon}</span>
                <span>{tab.name}</span>
              </button>
            ))}
          </nav>
        </div>

        {/* Tab Content */}
        {activeTab === 'splunk' && (
          <div className="space-y-6">
            <div className="flex justify-between items-center">
              <h3 className="text-lg font-semibold text-white">Splunk Configuration</h3>
              <button
                onClick={() => handleTestConnection('splunk')}
                disabled={testing === 'splunk'}
                className="btn-secondary"
              >
                {testing === 'splunk' ? 'Testing...' : 'Test Connection'}
              </button>
            </div>

            <form onSubmit={handleSaveSplunk} className="space-y-4">
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                <div>
                  <label className="block text-sm font-medium text-gray-300 mb-2">
                    Host
                  </label>
                  <input
                    type="text"
                    value={splunkForm.host || ''}
                    onChange={(e) => setSplunkForm({ ...splunkForm, host: e.target.value })}
                    className="w-full px-3 py-2 bg-gray-800 border border-gray-600 rounded-lg text-white focus:outline-none focus:border-dex-blue"
                    placeholder="splunk.example.com"
                  />
                </div>
                <div>
                  <label className="block text-sm font-medium text-gray-300 mb-2">
                    Port
                  </label>
                  <input
                    type="number"
                    value={splunkForm.port || 8089}
                    onChange={(e) => setSplunkForm({ ...splunkForm, port: parseInt(e.target.value) })}
                    className="w-full px-3 py-2 bg-gray-800 border border-gray-600 rounded-lg text-white focus:outline-none focus:border-dex-blue"
                  />
                </div>
                <div>
                  <label className="block text-sm font-medium text-gray-300 mb-2">
                    Username
                  </label>
                  <input
                    type="text"
                    value={splunkForm.username || ''}
                    onChange={(e) => setSplunkForm({ ...splunkForm, username: e.target.value })}
                    className="w-full px-3 py-2 bg-gray-800 border border-gray-600 rounded-lg text-white focus:outline-none focus:border-dex-blue"
                    placeholder="admin"
                  />
                </div>
                <div>
                  <label className="block text-sm font-medium text-gray-300 mb-2">
                    Password
                  </label>
                  <input
                    type="password"
                    value={splunkForm.password === '***' ? '' : splunkForm.password || ''}
                    onChange={(e) => setSplunkForm({ ...splunkForm, password: e.target.value })}
                    className="w-full px-3 py-2 bg-gray-800 border border-gray-600 rounded-lg text-white focus:outline-none focus:border-dex-blue"
                    placeholder={splunkForm.password === '***' ? 'Password set (unchanged)' : 'Enter password'}
                  />
                </div>
                <div>
                  <label className="block text-sm font-medium text-gray-300 mb-2">
                    Token (alternative to username/password)
                  </label>
                  <input
                    type="password"
                    value={splunkForm.token === '***' ? '' : splunkForm.token || ''}
                    onChange={(e) => setSplunkForm({ ...splunkForm, token: e.target.value })}
                    className="w-full px-3 py-2 bg-gray-800 border border-gray-600 rounded-lg text-white focus:outline-none focus:border-dex-blue"
                    placeholder={splunkForm.token === '***' ? 'Token set (unchanged)' : 'Enter token'}
                  />
                </div>
                <div>
                  <label className="block text-sm font-medium text-gray-300 mb-2">
                    Scheme
                  </label>
                  <select
                    value={splunkForm.scheme || 'https'}
                    onChange={(e) => setSplunkForm({ ...splunkForm, scheme: e.target.value })}
                    className="w-full px-3 py-2 bg-gray-800 border border-gray-600 rounded-lg text-white focus:outline-none focus:border-dex-blue"
                  >
                    <option value="https">HTTPS</option>
                    <option value="http">HTTP</option>
                  </select>
                </div>
              </div>

              <div className="flex items-center">
                <input
                  type="checkbox"
                  id="verify_ssl"
                  checked={splunkForm.verify_ssl || false}
                  onChange={(e) => setSplunkForm({ ...splunkForm, verify_ssl: e.target.checked })}
                  className="mr-2"
                />
                <label htmlFor="verify_ssl" className="text-sm text-gray-300">
                  Verify SSL certificates
                </label>
              </div>

              <div className="flex justify-end">
                <button
                  type="submit"
                  disabled={saving === 'splunk'}
                  className="btn-primary"
                >
                  {saving === 'splunk' ? 'Saving...' : 'Save Configuration'}
                </button>
              </div>
            </form>

            {getConnectionStatus('splunk')}
          </div>
        )}

        {activeTab === 'opensearch' && (
          <div className="space-y-6">
            <div className="flex justify-between items-center">
              <h3 className="text-lg font-semibold text-white">OpenSearch Configuration</h3>
              <button
                onClick={() => handleTestConnection('opensearch')}
                disabled={testing === 'opensearch'}
                className="btn-secondary"
              >
                {testing === 'opensearch' ? 'Testing...' : 'Test Connection'}
              </button>
            </div>

            <form onSubmit={handleSaveOpenSearch} className="space-y-4">
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                <div>
                  <label className="block text-sm font-medium text-gray-300 mb-2">
                    Host
                  </label>
                  <input
                    type="text"
                    value={openSearchForm.host || ''}
                    onChange={(e) => setOpenSearchForm({ ...openSearchForm, host: e.target.value })}
                    className="w-full px-3 py-2 bg-gray-800 border border-gray-600 rounded-lg text-white focus:outline-none focus:border-dex-blue"
                    placeholder="opensearch.example.com"
                  />
                </div>
                <div>
                  <label className="block text-sm font-medium text-gray-300 mb-2">
                    Port
                  </label>
                  <input
                    type="number"
                    value={openSearchForm.port || 9200}
                    onChange={(e) => setOpenSearchForm({ ...openSearchForm, port: parseInt(e.target.value) })}
                    className="w-full px-3 py-2 bg-gray-800 border border-gray-600 rounded-lg text-white focus:outline-none focus:border-dex-blue"
                  />
                </div>
                <div>
                  <label className="block text-sm font-medium text-gray-300 mb-2">
                    Username
                  </label>
                  <input
                    type="text"
                    value={openSearchForm.username || ''}
                    onChange={(e) => setOpenSearchForm({ ...openSearchForm, username: e.target.value })}
                    className="w-full px-3 py-2 bg-gray-800 border border-gray-600 rounded-lg text-white focus:outline-none focus:border-dex-blue"
                    placeholder="admin"
                  />
                </div>
                <div>
                  <label className="block text-sm font-medium text-gray-300 mb-2">
                    Password
                  </label>
                  <input
                    type="password"
                    value={openSearchForm.password === '***' ? '' : openSearchForm.password || ''}
                    onChange={(e) => setOpenSearchForm({ ...openSearchForm, password: e.target.value })}
                    className="w-full px-3 py-2 bg-gray-800 border border-gray-600 rounded-lg text-white focus:outline-none focus:border-dex-blue"
                    placeholder={openSearchForm.password === '***' ? 'Password set (unchanged)' : 'Enter password'}
                  />
                </div>
              </div>

              <div className="space-y-3">
                <div className="flex items-center">
                  <input
                    type="checkbox"
                    id="use_ssl"
                    checked={openSearchForm.use_ssl || false}
                    onChange={(e) => setOpenSearchForm({ ...openSearchForm, use_ssl: e.target.checked })}
                    className="mr-2"
                  />
                  <label htmlFor="use_ssl" className="text-sm text-gray-300">
                    Use SSL
                  </label>
                </div>
                <div className="flex items-center">
                  <input
                    type="checkbox"
                    id="verify_certs"
                    checked={openSearchForm.verify_certs || false}
                    onChange={(e) => setOpenSearchForm({ ...openSearchForm, verify_certs: e.target.checked })}
                    className="mr-2"
                  />
                  <label htmlFor="verify_certs" className="text-sm text-gray-300">
                    Verify certificates
                  </label>
                </div>
              </div>

              <div className="flex justify-end">
                <button
                  type="submit"
                  disabled={saving === 'opensearch'}
                  className="btn-primary"
                >
                  {saving === 'opensearch' ? 'Saving...' : 'Save Configuration'}
                </button>
              </div>
            </form>

            {getConnectionStatus('opensearch')}
          </div>
        )}

        {activeTab === 'llm' && (
          <div className="space-y-6">
            <h3 className="text-lg font-semibold text-white">LLM Configuration</h3>

            <form onSubmit={handleSaveLLM} className="space-y-4">
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                <div>
                  <label className="block text-sm font-medium text-gray-300 mb-2">
                    Provider
                  </label>
                  <select
                    value={llmForm.provider || 'openai'}
                    onChange={(e) => setLlmForm({ ...llmForm, provider: e.target.value })}
                    className="w-full px-3 py-2 bg-gray-800 border border-gray-600 rounded-lg text-white focus:outline-none focus:border-dex-blue"
                  >
                    <option value="openai">OpenAI</option>
                    <option value="anthropic">Anthropic</option>
                    <option value="local">Local</option>
                  </select>
                </div>
                <div>
                  <label className="block text-sm font-medium text-gray-300 mb-2">
                    Model
                  </label>
                  <input
                    type="text"
                    value={llmForm.model || ''}
                    onChange={(e) => setLlmForm({ ...llmForm, model: e.target.value })}
                    className="w-full px-3 py-2 bg-gray-800 border border-gray-600 rounded-lg text-white focus:outline-none focus:border-dex-blue"
                    placeholder="gpt-4o-mini"
                  />
                </div>
                <div>
                  <label className="block text-sm font-medium text-gray-300 mb-2">
                    API Key
                  </label>
                  <input
                    type="password"
                    value={llmForm.api_key === '***' ? '' : llmForm.api_key || ''}
                    onChange={(e) => setLlmForm({ ...llmForm, api_key: e.target.value })}
                    className="w-full px-3 py-2 bg-gray-800 border border-gray-600 rounded-lg text-white focus:outline-none focus:border-dex-blue"
                    placeholder={llmForm.api_key === '***' ? 'API key set (unchanged)' : 'Enter API key'}
                  />
                </div>
                <div>
                  <label className="block text-sm font-medium text-gray-300 mb-2">
                    Base URL (for local models)
                  </label>
                  <input
                    type="text"
                    value={llmForm.base_url || ''}
                    onChange={(e) => setLlmForm({ ...llmForm, base_url: e.target.value })}
                    className="w-full px-3 py-2 bg-gray-800 border border-gray-600 rounded-lg text-white focus:outline-none focus:border-dex-blue"
                    placeholder="http://localhost:8000"
                  />
                </div>
                <div>
                  <label className="block text-sm font-medium text-gray-300 mb-2">
                    Temperature
                  </label>
                  <input
                    type="number"
                    min="0"
                    max="2"
                    step="0.1"
                    value={llmForm.temperature || 0.1}
                    onChange={(e) => setLlmForm({ ...llmForm, temperature: parseFloat(e.target.value) })}
                    className="w-full px-3 py-2 bg-gray-800 border border-gray-600 rounded-lg text-white focus:outline-none focus:border-dex-blue"
                  />
                </div>
                <div>
                  <label className="block text-sm font-medium text-gray-300 mb-2">
                    Max Tokens
                  </label>
                  <input
                    type="number"
                    value={llmForm.max_tokens || 4096}
                    onChange={(e) => setLlmForm({ ...llmForm, max_tokens: parseInt(e.target.value) })}
                    className="w-full px-3 py-2 bg-gray-800 border border-gray-600 rounded-lg text-white focus:outline-none focus:border-dex-blue"
                  />
                </div>
              </div>

              <div className="flex justify-end">
                <button
                  type="submit"
                  disabled={saving === 'llm'}
                  className="btn-primary"
                >
                  {saving === 'llm' ? 'Saving...' : 'Save Configuration'}
                </button>
              </div>
            </form>
          </div>
        )}

        {activeTab === 'database' && (
          <div className="space-y-6">
            <h3 className="text-lg font-semibold text-white">Database Configuration</h3>
            
            <div className="bg-gray-800 rounded-lg p-4">
              <div className="space-y-3">
                <div>
                  <span className="text-sm font-medium text-gray-300">URL:</span>
                  <span className="ml-2 text-gray-400">{config.database.url}</span>
                </div>
                <div>
                  <span className="text-sm font-medium text-gray-300">Echo SQL:</span>
                  <span className="ml-2 text-gray-400">{config.database.echo ? 'Enabled' : 'Disabled'}</span>
                </div>
              </div>
              <p className="mt-3 text-sm text-gray-500">
                Database configuration is managed via environment variables or config file.
              </p>
            </div>
          </div>
        )}
      </div>
    </div>
  );
};

export default Settings;
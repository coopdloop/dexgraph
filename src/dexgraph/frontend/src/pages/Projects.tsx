import React, { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { projectsApi, analysisApi, configApi } from '../services/api';
import type { Project, AnalysisRun, AnalysisRequest, PlatformDiscovery, PlatformIndex } from '../types';

const Projects: React.FC = () => {
  const [projects, setProjects] = useState<Project[]>([]);
  const [selectedProject, setSelectedProject] = useState<Project | null>(null);
  const [analysisRuns, setAnalysisRuns] = useState<AnalysisRun[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  
  // New project form
  const [showCreateForm, setShowCreateForm] = useState(false);
  const [newProjectName, setNewProjectName] = useState('');
  const [newProjectDescription, setNewProjectDescription] = useState('');
  const [projectType, setProjectType] = useState<'standard' | 'platform'>('standard');
  const [selectedPlatform, setSelectedPlatform] = useState<'splunk' | 'opensearch'>('splunk');
  const [availableIndexes, setAvailableIndexes] = useState<PlatformIndex[]>([]);
  const [selectedIndexes, setSelectedIndexes] = useState<string[]>([]);
  const [loadingIndexes, setLoadingIndexes] = useState(false);
  const [indexError, setIndexError] = useState<string | null>(null);
  
  // Analysis form
  const [showAnalysisForm, setShowAnalysisForm] = useState(false);
  const [analysisFile, setAnalysisFile] = useState<File | null>(null);
  const [analysisRequest, setAnalysisRequest] = useState<AnalysisRequest>({
    modules: 'detection,traffic,anomaly,gap,mitre',
    confidence_threshold: 0.5,
    log_format: 'auto',
  });
  const [selectedModules, setSelectedModules] = useState<string[]>(['detection', 'traffic', 'anomaly', 'gap', 'mitre']);
  const [submitting, setSubmitting] = useState(false);

  useEffect(() => {
    loadProjects();
  }, []);

  useEffect(() => {
    if (selectedProject) {
      loadAnalysisRuns(selectedProject.id);
    }
  }, [selectedProject]);

  const loadProjects = async () => {
    try {
      setLoading(true);
      const data = await projectsApi.list();
      setProjects(data);
      if (data.length > 0 && !selectedProject) {
        setSelectedProject(data[0]);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load projects');
    } finally {
      setLoading(false);
    }
  };

  const loadAnalysisRuns = async (projectId: number) => {
    try {
      const runs = await projectsApi.getAnalysisRuns(projectId);
      setAnalysisRuns(runs);
    } catch (err) {
      console.error('Failed to load analysis runs:', err);
      setAnalysisRuns([]);
    }
  };

  const loadAvailableIndexes = async (platform: 'splunk' | 'opensearch') => {
    try {
      setLoadingIndexes(true);
      setIndexError(null);
      const discovery = await configApi.discoverIndexes(platform);
      setAvailableIndexes(discovery.indexes);
    } catch (err) {
      setIndexError(err instanceof Error ? err.message : `Failed to discover ${platform} indexes`);
      setAvailableIndexes([]);
    } finally {
      setLoadingIndexes(false);
    }
  };

  const handleProjectTypeChange = (type: 'standard' | 'platform') => {
    setProjectType(type);
    if (type === 'platform') {
      loadAvailableIndexes(selectedPlatform);
    } else {
      setAvailableIndexes([]);
      setSelectedIndexes([]);
    }
  };

  const handlePlatformChange = (platform: 'splunk' | 'opensearch') => {
    setSelectedPlatform(platform);
    setSelectedIndexes([]);
    if (projectType === 'platform') {
      loadAvailableIndexes(platform);
    }
  };

  const handleIndexToggle = (indexName: string) => {
    setSelectedIndexes(prev => 
      prev.includes(indexName) 
        ? prev.filter(name => name !== indexName)
        : [...prev, indexName]
    );
  };

  const handleModuleToggle = (moduleName: string) => {
    setSelectedModules(prev => 
      prev.includes(moduleName) 
        ? prev.filter(name => name !== moduleName)
        : [...prev, moduleName]
    );
  };

  const handleCreateProject = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newProjectName.trim()) return;

    try {
      const projectData: any = {
        name: newProjectName.trim(),
        description: newProjectDescription.trim() || undefined,
      };

      // Add platform-specific data if it's a platform project
      if (projectType === 'platform') {
        projectData.platform_type = selectedPlatform;
        projectData.selected_indexes = selectedIndexes;
        projectData.platform_config = {
          platform: selectedPlatform,
          discovery_timestamp: new Date().toISOString()
        };
      }

      const newProject = await projectsApi.create(projectData);
      
      setProjects([...projects, newProject]);
      setSelectedProject(newProject);
      
      // Reset form
      setNewProjectName('');
      setNewProjectDescription('');
      setProjectType('standard');
      setSelectedIndexes([]);
      setAvailableIndexes([]);
      setShowCreateForm(false);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to create project');
    }
  };

  const handleStartAnalysis = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedProject) return;
    
    // For platform projects, file is optional; for standard projects, file is required
    if (!selectedProject.platform_type && !analysisFile) {
      return;
    }

    try {
      setSubmitting(true);
      const analysisRun = await analysisApi.start(
        selectedProject.id,
        analysisFile,
        {
          ...analysisRequest,
          modules: selectedModules.join(',')
        }
      );
      
      // Refresh analysis runs
      await loadAnalysisRuns(selectedProject.id);
      
      // Reset form
      setAnalysisFile(null);
      setShowAnalysisForm(false);
      
      // Show success message
      alert(`Analysis started successfully! Run ID: ${analysisRun.id}`);
      
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to start analysis');
    } finally {
      setSubmitting(false);
    }
  };

  const getStatusBadge = (run: AnalysisRun) => {
    // If run is not completed and has no end_time, mark as error if it's old
    const isOldAndIncomplete = run.status !== 'completed' && run.status !== 'failed' && 
      new Date().getTime() - new Date(run.start_time).getTime() > 5 * 60 * 1000; // 5 minutes old
    
    const status = isOldAndIncomplete ? 'failed' : run.status;
    
    const badgeClasses = {
      completed: 'badge badge-success',
      running: 'badge badge-info',
      pending: 'badge badge-warning',
      failed: 'badge badge-error',
    };
    
    return (
      <span className={badgeClasses[status as keyof typeof badgeClasses] || 'badge'}>
        {isOldAndIncomplete ? 'Error' : status}
      </span>
    );
  };

  const handleDeleteAnalysis = async (runId: number, runName: string) => {
    if (!confirm(`Are you sure you want to delete "${runName}"? This action cannot be undone.`)) {
      return;
    }

    try {
      await analysisApi.delete(runId);
      // Refresh analysis runs list
      if (selectedProject) {
        await loadAnalysisRuns(selectedProject.id);
      }
      alert('Analysis run deleted successfully');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to delete analysis run');
    }
  };

  const formatDate = (dateString: string) => {
    return new Date(dateString).toLocaleString();
  };

  if (loading) {
    return (
      <div className="flex justify-center items-center h-64">
        <div className="text-lg">Loading projects...</div>
      </div>
    );
  }

  return (
    <div className="space-y-8">
      {/* Page Header */}
      <div className="flex justify-between items-start">
        <div className="flex-1 mr-8">
          <h1 className="text-3xl font-bold bg-gradient-to-r from-blue-400 to-purple-500 bg-clip-text text-transparent mb-2">
            🔍 XDR Analytics Projects
          </h1>
          <p className="text-gray-400 mb-3">Configure and manage your extended detection and response analysis projects</p>
          <div className="bg-gray-800 border border-gray-600 rounded-lg p-3">
            <p className="text-sm text-gray-300">
              💡 <strong>Projects</strong> organize your security analysis work. Create <strong>Standard Projects</strong> for file-based analysis, or <strong>Platform Projects</strong> to connect directly to Splunk, OpenSearch, or other logging platforms for real-time analysis.
            </p>
          </div>
        </div>
        <button
          onClick={() => setShowCreateForm(true)}
          className="btn-primary flex-shrink-0"
        >
          Create New Project
        </button>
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

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-8">
        {/* Projects List */}
        <div className="lg:col-span-1">
          <div className="card">
            <h2 className="text-lg font-semibold text-white mb-4">Projects</h2>
            
            {projects.length === 0 ? (
              <div className="text-center py-8">
                <p className="text-gray-400 mb-4">No projects yet</p>
                <button
                  onClick={() => setShowCreateForm(true)}
                  className="btn-primary"
                >
                  Create First Project
                </button>
              </div>
            ) : (
              <div className="space-y-2">
                {projects.map((project) => (
                  <div
                    key={project.id}
                    onClick={() => setSelectedProject(project)}
                    className={`p-3 rounded-lg cursor-pointer transition-colors ${
                      selectedProject?.id === project.id
                        ? 'bg-dex-blue text-white'
                        : 'bg-gray-800 hover:bg-gray-700 text-gray-300'
                    }`}
                  >
                    <div className="flex items-start justify-between">
                      <h3 className="font-medium">{project.name}</h3>
                      {project.platform_type && (
                        <span className="text-xs bg-gray-600 px-2 py-1 rounded text-gray-200">
                          {project.platform_type}
                        </span>
                      )}
                    </div>
                    {project.description && (
                      <p className="text-sm opacity-75 mt-1 line-clamp-2">
                        {project.description}
                      </p>
                    )}
                    {project.selected_indexes && project.selected_indexes.length > 0 && (
                      <p className="text-xs opacity-60 mt-1">
                        {project.selected_indexes.length} index{project.selected_indexes.length !== 1 ? 'es' : ''} selected
                      </p>
                    )}
                    <p className="text-xs opacity-60 mt-2">
                      Created {formatDate(project.created_at)}
                    </p>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>

        {/* Project Details */}
        <div className="lg:col-span-2">
          {selectedProject ? (
            <div className="space-y-6">
              {/* Project Info */}
              <div className="card">
                <div className="flex justify-between items-start mb-4">
                  <div>
                    <div className="flex items-center space-x-3 mb-2">
                      <h2 className="text-xl font-semibold text-white">{selectedProject.name}</h2>
                      {selectedProject.platform_type && (
                        <span className="bg-dex-blue px-3 py-1 rounded-full text-sm text-white">
                          {selectedProject.platform_type.toUpperCase()}
                        </span>
                      )}
                    </div>
                    {selectedProject.description && (
                      <p className="text-gray-400 mt-2">{selectedProject.description}</p>
                    )}
                    {selectedProject.selected_indexes && selectedProject.selected_indexes.length > 0 && (
                      <div className="mt-3">
                        <p className="text-sm text-gray-400 mb-2">Selected Indexes:</p>
                        <div className="flex flex-wrap gap-2">
                          {selectedProject.selected_indexes.map((index) => (
                            <span key={index} className="bg-gray-700 px-2 py-1 rounded text-sm text-gray-300">
                              {index}
                            </span>
                          ))}
                        </div>
                      </div>
                    )}
                  </div>
                  <button
                    onClick={() => setShowAnalysisForm(true)}
                    className="btn-primary"
                  >
                    Start Analysis
                  </button>
                </div>
                
                <div className="grid grid-cols-2 gap-4 text-sm">
                  <div>
                    <span className="text-gray-400">Created:</span>
                    <span className="ml-2">{formatDate(selectedProject.created_at)}</span>
                  </div>
                  <div>
                    <span className="text-gray-400">Updated:</span>
                    <span className="ml-2">{formatDate(selectedProject.updated_at)}</span>
                  </div>
                </div>
              </div>

              {/* Analysis Runs */}
              <div className="card">
                <h3 className="text-lg font-semibold text-white mb-4">Analysis Runs</h3>
                
                {analysisRuns.length === 0 ? (
                  <div className="text-center py-8">
                    <p className="text-gray-400 mb-4">No analysis runs yet</p>
                    <button
                      onClick={() => setShowAnalysisForm(true)}
                      className="btn-primary"
                    >
                      Start First Analysis
                    </button>
                  </div>
                ) : (
                  <div className="overflow-x-auto">
                    <table className="table">
                      <thead>
                        <tr>
                          <th>Name</th>
                          <th>Status</th>
                          <th>Started</th>
                          <th>Log Entries</th>
                          <th>Actions</th>
                        </tr>
                      </thead>
                      <tbody>
                        {analysisRuns.map((run) => (
                          <tr key={run.id}>
                            <td className="font-medium">{run.name}</td>
                            <td>{getStatusBadge(run)}</td>
                            <td className="text-gray-400">{formatDate(run.start_time)}</td>
                            <td className="text-gray-400">
                              {run.log_count || '-'}
                            </td>
                            <td>
                              <div className="flex space-x-2">
                                <Link
                                  to={`/analysis/${run.id}`}
                                  className="text-dex-blue hover:text-blue-400 transition-colors text-sm"
                                >
                                  View Results
                                </Link>
                                <button
                                  onClick={() => handleDeleteAnalysis(run.id, run.name)}
                                  className="text-red-400 hover:text-red-300 transition-colors text-sm"
                                  title="Delete analysis run"
                                >
                                  Delete
                                </button>
                              </div>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </div>
            </div>
          ) : (
            <div className="card">
              <div className="text-center py-8">
                <p className="text-gray-400">Select a project to view details</p>
              </div>
            </div>
          )}
        </div>
      </div>

      {/* Create Project Modal */}
      {showCreateForm && (
        <div className="fixed inset-0 bg-black bg-opacity-50 flex items-center justify-center p-4 z-50">
          <div className="bg-dex-gray rounded-lg w-full max-w-4xl max-h-[90vh] flex flex-col">
            <div className="p-6 border-b border-gray-600 flex justify-between items-center">
              <h3 className="text-lg font-semibold text-white">Create New Project</h3>
              <button
                onClick={() => setShowCreateForm(false)}
                className="text-gray-400 hover:text-gray-200 text-xl"
                aria-label="Close modal"
              >
                ×
              </button>
            </div>
            
            <div className="flex-1 overflow-y-auto p-6">
              <div className="space-y-4">
                <div>
                  <label className="block text-sm font-medium text-gray-300 mb-2">
                    Project Name *
                  </label>
                  <input
                    type="text"
                    value={newProjectName}
                    onChange={(e) => setNewProjectName(e.target.value)}
                    className="w-full px-3 py-2 bg-gray-800 border border-gray-600 rounded-lg text-white focus:outline-none focus:border-dex-blue"
                    placeholder="Enter project name"
                    required
                  />
                </div>
                
                <div>
                  <label className="block text-sm font-medium text-gray-300 mb-2">
                    Description
                  </label>
                  <textarea
                    value={newProjectDescription}
                    onChange={(e) => setNewProjectDescription(e.target.value)}
                    className="w-full px-3 py-2 bg-gray-800 border border-gray-600 rounded-lg text-white focus:outline-none focus:border-dex-blue"
                    placeholder="Enter project description"
                    rows={3}
                  />
                </div>

                <div>
                  <label className="block text-sm font-medium text-gray-300 mb-2">
                    Project Type
                  </label>
                  <div className="space-y-2">
                    <label className="flex items-center">
                      <input
                        type="radio"
                        name="projectType"
                        value="standard"
                        checked={projectType === 'standard'}
                        onChange={(e) => handleProjectTypeChange(e.target.value as 'standard' | 'platform')}
                        className="mr-2"
                      />
                      <span className="text-gray-300">Standard Project</span>
                    </label>
                    <label className="flex items-center">
                      <input
                        type="radio"
                        name="projectType"
                        value="platform"
                        checked={projectType === 'platform'}
                        onChange={(e) => handleProjectTypeChange(e.target.value as 'standard' | 'platform')}
                        className="mr-2"
                      />
                      <span className="text-gray-300">Logging Platform Project</span>
                    </label>
                  </div>
                </div>

                {projectType === 'platform' && (
                  <>
                    <div>
                      <label className="block text-sm font-medium text-gray-300 mb-2">
                        Platform
                      </label>
                      <select
                        value={selectedPlatform}
                        onChange={(e) => handlePlatformChange(e.target.value as 'splunk' | 'opensearch')}
                        className="w-full px-3 py-2 bg-gray-800 border border-gray-600 rounded-lg text-white focus:outline-none focus:border-dex-blue"
                      >
                        <option value="splunk">Splunk</option>
                        <option value="opensearch">OpenSearch</option>
                      </select>
                    </div>

                    {indexError && (
                      <div className="bg-red-900 border border-red-600 rounded-lg p-3">
                        <p className="text-red-300 text-sm">{indexError}</p>
                      </div>
                    )}

                    <div>
                      <label className="block text-sm font-medium text-gray-300 mb-2">
                        Available Indexes
                        {loadingIndexes && <span className="ml-2 text-gray-500">(Loading...)</span>}
                      </label>
                      
                      {availableIndexes.length > 0 ? (
                        <div className="max-h-48 overflow-y-auto border border-gray-600 rounded-lg bg-gray-800">
                          {availableIndexes.map((index) => (
                            <label key={index.name} className="flex items-start p-3 hover:bg-gray-700 cursor-pointer border-b border-gray-700 last:border-b-0">
                              <input
                                type="checkbox"
                                checked={selectedIndexes.includes(index.name)}
                                onChange={() => handleIndexToggle(index.name)}
                                className="mr-3 mt-1"
                              />
                              <div className="flex-1">
                                <div className="font-medium text-white">{index.name}</div>
                                <div className="text-sm text-gray-400">
                                  {index.total_event_count.toLocaleString()} events, {Math.round(index.current_db_size_mb)} MB
                                </div>
                                {index.sourcetypes.length > 0 && (
                                  <div className="text-xs text-gray-500 mt-1">
                                    {index.sourcetypes.slice(0, 3).join(', ')}
                                    {index.sourcetypes.length > 3 && ` +${index.sourcetypes.length - 3} more`}
                                  </div>
                                )}
                              </div>
                            </label>
                          ))}
                        </div>
                      ) : !loadingIndexes && projectType === 'platform' ? (
                        <div className="text-center py-4 text-gray-500 border border-gray-600 rounded-lg bg-gray-800">
                          No indexes discovered. Check platform configuration.
                        </div>
                      ) : null}
                      
                      {selectedIndexes.length > 0 && (
                        <p className="text-sm text-gray-400 mt-2">
                          {selectedIndexes.length} index{selectedIndexes.length !== 1 ? 'es' : ''} selected
                        </p>
                      )}
                    </div>
                  </>
                )}
              </div>
            </div>
            
            <div className="border-t border-gray-600 p-6">
              <form onSubmit={handleCreateProject}>
                <div className="flex justify-end space-x-3">
                  <button
                    type="button"
                    onClick={() => setShowCreateForm(false)}
                    className="btn-secondary"
                  >
                    Cancel
                  </button>
                  <button type="submit" className="btn-primary">
                    Create Project
                  </button>
                </div>
              </form>
            </div>
          </div>
        </div>
      )}

      {/* Start Analysis Modal */}
      {showAnalysisForm && selectedProject && (
        <div className="fixed inset-0 bg-black bg-opacity-50 flex items-center justify-center p-4 z-50">
          <div className="bg-dex-gray rounded-lg w-full max-w-4xl max-h-[90vh] flex flex-col">
            <div className="p-6 border-b border-gray-600 flex justify-between items-center">
              <h3 className="text-lg font-semibold text-white">
                Start Analysis - {selectedProject.name}
              </h3>
              <button
                onClick={() => setShowAnalysisForm(false)}
                className="text-gray-400 hover:text-gray-200 text-xl"
                aria-label="Close modal"
              >
                ×
              </button>
            </div>
            
            <div className="flex-1 overflow-y-auto p-6">
              <div className="bg-gray-800 border border-gray-600 rounded-lg p-4 mb-4">
                <h4 className="text-sm font-medium text-white mb-2">🔍 What does Analysis do?</h4>
                <p className="text-xs text-gray-400 mb-3">
                  DexGraph's AI-powered analysis examines your security logs to identify threats, patterns, and gaps in your security posture. The analysis process includes:
                </p>
                <ul className="text-xs text-gray-400 space-y-1 ml-4">
                  <li>• <strong>Threat Detection:</strong> Identifies potential security incidents and IOCs</li>
                  <li>• <strong>Pattern Analysis:</strong> Discovers behavioral anomalies and attack chains</li>
                  <li>• <strong>MITRE Mapping:</strong> Maps findings to MITRE ATT&CK framework</li>
                  <li>• <strong>Gap Analysis:</strong> Reveals blind spots in your security monitoring</li>
                  <li>• <strong>Vendor Detection:</strong> Identifies security products in your environment</li>
                </ul>
              </div>
              
              <div className="space-y-4">
                {selectedProject.platform_type ? (
                  <div className="bg-blue-900 border border-blue-600 rounded-lg p-3">
                    <p className="text-blue-300 text-sm">
                      🔗 This is a platform project connected to <strong>{selectedProject.platform_type.toUpperCase()}</strong>. 
                      Analysis will run on the selected indexes: {selectedProject.selected_indexes?.join(', ') || 'None selected'}
                    </p>
                  </div>
                ) : (
                  <div>
                    <label className="block text-sm font-medium text-gray-300 mb-2">
                      Log File *
                    </label>
                    <input
                      type="file"
                      onChange={(e) => setAnalysisFile(e.target.files?.[0] || null)}
                      className="w-full px-3 py-2 bg-gray-800 border border-gray-600 rounded-lg text-white focus:outline-none focus:border-dex-blue"
                      required
                    />
                    <p className="text-xs text-gray-400 mt-1">
                      Upload log files in JSON, CSV, or plain text format. Supported sources: firewalls, endpoints, SIEM, network devices, etc.
                    </p>
                  </div>
                )}
                
                <div>
                  <label className="block text-sm font-medium text-gray-300 mb-3">
                    Analysis Modules
                  </label>
                  <p className="text-xs text-gray-400 mb-3">
                    Select which analysis modules to run on your data:
                  </p>
                  <div className="space-y-3">
                    {[
                      { 
                        name: 'detection', 
                        label: '🔍 Threat Detection', 
                        description: 'Identify security threats, anomalies, and potential indicators of compromise in your logs'
                      },
                      { 
                        name: 'traffic', 
                        label: '🌐 Network Traffic Analysis', 
                        description: 'Analyze network communication patterns and identify suspicious connections'
                      },
                      { 
                        name: 'anomaly', 
                        label: '📊 Anomaly Detection', 
                        description: 'Find unusual patterns and outliers that might indicate security issues'
                      },
                      { 
                        name: 'gap', 
                        label: '🛡️ Coverage Gap Analysis', 
                        description: 'Identify blind spots in your security monitoring and detection coverage'
                      },
                      { 
                        name: 'mitre', 
                        label: '🎯 MITRE ATT&CK Mapping', 
                        description: 'Map detected threats to MITRE ATT&CK tactics and techniques'
                      }
                    ].map((module) => (
                      <label key={module.name} className="flex items-start space-x-3 p-3 bg-gray-800 rounded-lg cursor-pointer hover:bg-gray-750">
                        <input
                          type="checkbox"
                          checked={selectedModules.includes(module.name)}
                          onChange={() => handleModuleToggle(module.name)}
                          className="mt-1"
                        />
                        <div className="flex-1">
                          <div className="font-medium text-white text-sm">{module.label}</div>
                          <div className="text-xs text-gray-400 mt-1">{module.description}</div>
                        </div>
                      </label>
                    ))}
                  </div>
                  {selectedModules.length === 0 && (
                    <p className="text-xs text-yellow-400 mt-2">⚠️ Select at least one analysis module</p>
                  )}
                </div>
                
                <div>
                  <label className="block text-sm font-medium text-gray-300 mb-2">
                    Confidence Threshold
                  </label>
                  <input
                    type="number"
                    min="0"
                    max="1"
                    step="0.1"
                    value={analysisRequest.confidence_threshold}
                    onChange={(e) => setAnalysisRequest({...analysisRequest, confidence_threshold: parseFloat(e.target.value)})}
                    className="w-full px-3 py-2 bg-gray-800 border border-gray-600 rounded-lg text-white focus:outline-none focus:border-dex-blue"
                  />
                </div>
                
                <div>
                  <label className="block text-sm font-medium text-gray-300 mb-2">
                    Log Format
                  </label>
                  <select
                    value={analysisRequest.log_format}
                    onChange={(e) => setAnalysisRequest({...analysisRequest, log_format: e.target.value})}
                    className="w-full px-3 py-2 bg-gray-800 border border-gray-600 rounded-lg text-white focus:outline-none focus:border-dex-blue"
                  >
                    <option value="auto">Auto-detect</option>
                    <option value="json">JSON</option>
                    <option value="syslog">Syslog</option>
                  </select>
                </div>
              </div>
            </div>
            
            <div className="border-t border-gray-600 p-6">
              <form onSubmit={handleStartAnalysis}>
                <div className="flex justify-end space-x-3">
                  <button
                    type="button"
                    onClick={() => setShowAnalysisForm(false)}
                    className="btn-secondary"
                    disabled={submitting}
                  >
                    Cancel
                  </button>
                  <button 
                    type="submit" 
                    className="btn-primary"
                    disabled={submitting || (!selectedProject.platform_type && !analysisFile) || selectedModules.length === 0}
                  >
                    {submitting ? 'Starting...' : 'Start Analysis'}
                  </button>
                </div>
              </form>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};

export default Projects;
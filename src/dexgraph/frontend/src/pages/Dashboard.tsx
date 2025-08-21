import React, { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { projectsApi } from '../services/api';
import type { Project, AnalysisRun } from '../types';

const Dashboard: React.FC = () => {
  const [projects, setProjects] = useState<Project[]>([]);
  const [recentAnalysis, setRecentAnalysis] = useState<(AnalysisRun & { project_name: string })[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    loadDashboardData();
  }, []);

  const loadDashboardData = async () => {
    try {
      setLoading(true);
      
      // Load projects
      const projectsData = await projectsApi.list();
      setProjects(projectsData);

      // Load recent analysis runs for all projects
      const analysisPromises = projectsData.map(async (project) => {
        try {
          const runs = await projectsApi.getAnalysisRuns(project.id);
          return runs.map(run => ({
            ...run,
            project_name: project.name,
          }));
        } catch (error) {
          return [];
        }
      });

      const allAnalysis = await Promise.all(analysisPromises);
      const flattenedAnalysis = allAnalysis.flat();
      
      // Sort by start time and take the 10 most recent
      const sortedAnalysis = flattenedAnalysis
        .sort((a, b) => new Date(b.start_time).getTime() - new Date(a.start_time).getTime())
        .slice(0, 10);
      
      setRecentAnalysis(sortedAnalysis);
      
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load dashboard data');
    } finally {
      setLoading(false);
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

  const formatDate = (dateString: string) => {
    return new Date(dateString).toLocaleString();
  };

  if (loading) {
    return (
      <div className="flex justify-center items-center h-64">
        <div className="text-lg">Loading dashboard...</div>
      </div>
    );
  }

  if (error) {
    return (
      <div className="card">
        <div className="text-red-400">Error: {error}</div>
      </div>
    );
  }

  // Calculate summary statistics
  const totalAnalysis = recentAnalysis.length;
  const runningAnalysis = recentAnalysis.filter(a => a.status === 'running').length;
  const completedAnalysis = recentAnalysis.filter(a => a.status === 'completed').length;
  const failedAnalysis = recentAnalysis.filter(a => a.status === 'failed').length;

  return (
    <div className="space-y-8">
      {/* Page Header */}
      <div>
        <h1 className="text-3xl font-bold bg-gradient-to-r from-blue-400 to-purple-500 bg-clip-text text-transparent mb-2">
          🛡️ Security Operations Center
        </h1>
        <p className="text-gray-400">AI-powered extended detection and response analytics dashboard</p>
      </div>

      {/* Summary Cards */}
      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-6">
        <div className="card">
          <div className="flex items-center justify-between">
            <div>
              <p className="text-gray-400 text-sm">Active XDR Projects</p>
              <p className="text-2xl font-bold text-white">{projects.length}</p>
            </div>
            <div className="text-3xl">🔍</div>
          </div>
        </div>

        <div className="card">
          <div className="flex items-center justify-between">
            <div>
              <p className="text-gray-400 text-sm">Threat Hunts Complete</p>
              <p className="text-2xl font-bold text-green-400">{completedAnalysis}</p>
            </div>
            <div className="text-3xl">🎯</div>
          </div>
        </div>

        <div className="card">
          <div className="flex items-center justify-between">
            <div>
              <p className="text-gray-400 text-sm">AI Analysis Running</p>
              <p className="text-2xl font-bold text-blue-400">{runningAnalysis}</p>
            </div>
            <div className="text-3xl">🤖</div>
          </div>
        </div>

        <div className="card">
          <div className="flex items-center justify-between">
            <div>
              <p className="text-gray-400 text-sm">Security Alerts</p>
              <p className="text-2xl font-bold text-red-400">{failedAnalysis}</p>
            </div>
            <div className="text-3xl">⚠️</div>
          </div>
        </div>
      </div>

      {/* Recent Projects */}
      <div className="card">
        <div className="flex justify-between items-center mb-6">
          <h2 className="text-xl font-semibold text-white">📊 XDR Analytics Projects</h2>
          <Link to="/projects" className="btn-primary">
            🔍 Manage Projects
          </Link>
        </div>

        {projects.length === 0 ? (
          <div className="text-center py-8">
            <p className="text-gray-400 mb-4">No XDR analytics projects configured</p>
            <Link to="/projects" className="btn-primary">
              🚀 Start Your First Security Analysis
            </Link>
          </div>
        ) : (
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
            {projects.slice(0, 6).map((project) => (
              <div key={project.id} className="bg-gray-800 rounded-lg p-4 hover:bg-gray-700 transition-colors">
                <h3 className="font-medium text-white mb-2">{project.name}</h3>
                {project.description && (
                  <p className="text-gray-400 text-sm mb-3 line-clamp-2">{project.description}</p>
                )}
                <div className="flex justify-between items-center text-sm">
                  <span className="text-gray-500">
                    Created {formatDate(project.created_at)}
                  </span>
                  <Link 
                    to={`/projects`}
                    className="text-dex-blue hover:text-blue-400 transition-colors"
                  >
                    View →
                  </Link>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Recent Analysis */}
      <div className="card">
        <h2 className="text-xl font-semibold text-white mb-6">⏱️ Recent Threat Hunting</h2>

        {recentAnalysis.length === 0 ? (
          <div className="text-center py-8">
            <p className="text-gray-400">No analysis runs yet</p>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="table">
              <thead>
                <tr>
                  <th>Analysis Name</th>
                  <th>Project</th>
                  <th>Status</th>
                  <th>Started</th>
                  <th>Duration</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {recentAnalysis.map((analysis) => (
                  <tr key={analysis.id}>
                    <td className="font-medium">{analysis.name}</td>
                    <td className="text-gray-400">{analysis.project_name}</td>
                    <td>{getStatusBadge(analysis.status)}</td>
                    <td className="text-gray-400">{formatDate(analysis.start_time)}</td>
                    <td className="text-gray-400">
                      {analysis.processing_time 
                        ? `${analysis.processing_time.toFixed(1)}s`
                        : analysis.status === 'running' ? 'In progress...' : '-'
                      }
                    </td>
                    <td>
                      <Link
                        to={`/analysis/${analysis.id}`}
                        className="text-dex-blue hover:text-blue-400 transition-colors"
                      >
                        View Results
                      </Link>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
};

export default Dashboard;
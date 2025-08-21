import axios from 'axios';
import type { 
  Project, 
  AnalysisRun, 
  Detection, 
  MitreMapping, 
  AnalysisSummary, 
  AnalysisRequest, 
  ExportFormat,
  AppConfig,
  SplunkConfig,
  OpenSearchConfig,
  LLMConfig,
  ConnectionTestResult,
  PlatformDiscovery,
  AnalysisLogEntry,
  VendorProduct,
  VendorCategory,
  VendorSummary
} from '../types';

const API_BASE = '/api';

const api = axios.create({
  baseURL: API_BASE,
  timeout: 30000,
});

// Add response interceptor for better error handling
api.interceptors.response.use(
  (response) => response,
  (error) => {
    if (error.response?.status === 404 && error.config?.url?.includes('/api/')) {
      console.error(`API endpoint not found: ${error.config.url}`);
      console.error('Make sure the API endpoint path is correct and includes trailing slashes where needed');
    }
    return Promise.reject(error);
  }
);

// Projects API
export const projectsApi = {
  list: (): Promise<Project[]> => 
    api.get('/projects/').then(res => res.data),
  
  create: (data: { name: string; description?: string }): Promise<Project> =>
    api.post('/projects/', data).then(res => res.data),
  
  get: (id: number): Promise<Project> =>
    api.get(`/projects/${id}`).then(res => res.data),
  
  delete: (id: number): Promise<void> =>
    api.delete(`/projects/${id}`).then(res => res.data),
  
  getAnalysisRuns: (id: number): Promise<AnalysisRun[]> =>
    api.get(`/projects/${id}/analysis-runs`).then(res => res.data),
};

// Analysis API
export const analysisApi = {
  start: (projectId: number, file: File | null, request: AnalysisRequest): Promise<AnalysisRun> => {
    const formData = new FormData();
    // Only append file if it exists and is not null
    if (file && file instanceof File) {
      formData.append('file', file);
    }
    formData.append('modules', request.modules);
    formData.append('confidence_threshold', request.confidence_threshold.toString());
    formData.append('log_format', request.log_format);
    
    return api.post(`/analysis/${projectId}/analyze`, formData, {
      headers: { 'Content-Type': 'multipart/form-data' },
      timeout: 60000, // Extended timeout for file upload
    }).then(res => res.data);
  },
  
  get: (runId: number): Promise<AnalysisRun> =>
    api.get(`/analysis/${runId}`).then(res => res.data),
  
  delete: (runId: number): Promise<void> =>
    api.delete(`/analysis/${runId}`).then(res => res.data),
  
  getDetections: (runId: number): Promise<Detection[]> =>
    api.get(`/analysis/${runId}/detections`).then(res => res.data),
  
  getMitreMapping: (runId: number): Promise<MitreMapping[]> =>
    api.get(`/analysis/${runId}/mitre`).then(res => res.data),
  
  getSummary: (runId: number): Promise<AnalysisSummary> =>
    api.get(`/analysis/${runId}/summary`).then(res => res.data),
};

// Export API
export const exportApi = {
  getFormats: (runId: number): Promise<{ available_formats: ExportFormat[]; analysis_status: string; can_export: boolean }> =>
    api.get(`/exports/${runId}/formats`).then(res => res.data),
  
  downloadJson: (runId: number): Promise<Blob> =>
    api.get(`/exports/${runId}/json`, { responseType: 'blob' }).then(res => res.data),
  
  downloadCsvSummary: (runId: number): Promise<Blob> =>
    api.get(`/exports/${runId}/csv/summary`, { responseType: 'blob' }).then(res => res.data),
  
  downloadCsvDetections: (runId: number): Promise<Blob> =>
    api.get(`/exports/${runId}/csv/detections`, { responseType: 'blob' }).then(res => res.data),
  
  downloadCsvGaps: (runId: number): Promise<Blob> =>
    api.get(`/exports/${runId}/csv/gaps`, { responseType: 'blob' }).then(res => res.data),
  
  downloadHtml: (runId: number): Promise<Blob> =>
    api.get(`/exports/${runId}/html`, { responseType: 'blob' }).then(res => res.data),
};

// Configuration API
export const configApi = {
  get: (): Promise<AppConfig> =>
    api.get('/config/').then(res => res.data),
  
  updateSplunk: (config: Partial<SplunkConfig>): Promise<{ message: string }> =>
    api.put('/config/splunk', config).then(res => res.data),
  
  updateOpenSearch: (config: Partial<OpenSearchConfig>): Promise<{ message: string }> =>
    api.put('/config/opensearch', config).then(res => res.data),
  
  updateLLM: (config: Partial<LLMConfig>): Promise<{ message: string }> =>
    api.put('/config/llm', config).then(res => res.data),
  
  testConnection: (platform: 'splunk' | 'opensearch'): Promise<ConnectionTestResult> =>
    api.post(`/config/test-connection/${platform}`).then(res => res.data),
  
  discoverIndexes: (platform: 'splunk' | 'opensearch'): Promise<PlatformDiscovery> =>
    api.get(`/config/discover/${platform}`).then(res => res.data),
};

// Analysis logs API
export const logsApi = {
  getAnalysisLogs: (runId: number, level?: string, module?: string, limit?: number): Promise<AnalysisLogEntry[]> => {
    const params = new URLSearchParams();
    if (level) params.append('level', level);
    if (module) params.append('module', module);
    if (limit) params.append('limit', limit.toString());
    
    return api.get(`/analysis/${runId}/logs?${params.toString()}`).then(res => res.data);
  },

  getRawLogEntries: (runId: number, limit?: number, offset?: number): Promise<{
    entries: RawLogEntry[];
    total_count: number;
    offset: number;
    limit: number;
  }> => {
    const params = new URLSearchParams();
    if (limit) params.append('limit', limit.toString());
    if (offset) params.append('offset', offset.toString());
    
    return api.get(`/analysis/${runId}/raw-logs?${params.toString()}`).then(res => res.data);
  },
};

// Vendors API
export const vendorsApi = {
  getProducts: (category?: string, vendor?: string, limit: number = 50): Promise<VendorProduct[]> => {
    const params = new URLSearchParams();
    if (category) params.append('category', category);
    if (vendor) params.append('vendor', vendor);
    params.append('limit', limit.toString());
    
    return api.get(`/vendors/products?${params.toString()}`).then(res => res.data);
  },
  
  getCategories: (): Promise<VendorCategory[]> =>
    api.get('/vendors/categories').then(res => res.data),
  
  getSummary: (): Promise<VendorSummary> =>
    api.get('/vendors/summary').then(res => res.data),
};

// Utility function to download a blob as a file
export const downloadBlob = (blob: Blob, filename: string) => {
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  URL.revokeObjectURL(url);
};

export default api;
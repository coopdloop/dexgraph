export interface Project {
  id: number;
  name: string;
  description?: string;
  created_at: string;
  updated_at: string;
  platform_type?: string;
  platform_config?: any;
  selected_indexes?: string[];
}

export interface AnalysisRun {
  id: number;
  project_id: number;
  name: string;
  status: 'pending' | 'running' | 'completed' | 'failed';
  start_time: string;
  end_time?: string;
  analysis_type?: string;
  log_entry_count?: number;
  processing_time?: number;
}

export interface Detection {
  id: number;
  name: string;
  description?: string;
  severity: 'low' | 'medium' | 'high' | 'critical';
  confidence: number;
  detection_type?: string;
  raw_data?: any;
  created_at: string;
}

export interface MitreMapping {
  id: number;
  detection_id: number;
  technique_id: string;
  technique_name?: string;
  tactic?: string;
  confidence: number;
}

export interface AnalysisSummary {
  analysis_run: {
    id: number;
    name: string;
    status: string;
    start_time: string;
    end_time?: string;
    log_entry_count: number;
    processing_time?: number;
  };
  detection_summary: {
    total_detections: number;
    confidence_breakdown: {
      high: number;
      medium: number;
      low: number;
    };
    severity_breakdown: Record<string, number>;
    type_breakdown: Record<string, number>;
  };
}

export interface WebSocketMessage {
  type: 'connection_established' | 'analysis_started' | 'analysis_progress' | 'analysis_completed' | 'analysis_error' | 'analysis_log' | 'log_stream' | 'keepalive' | 'pong';
  run_id?: number;
  message?: string;
  status?: string;
  error?: string;
  progress?: any;
  results?: any;
  timestamp?: string;
  log_data?: AnalysisLogEntry;
}

export interface AnalysisRequest {
  modules: string;
  confidence_threshold: number;
  log_format: string;
}

export interface ExportFormat {
  format: string;
  description: string;
  endpoint: string;
}

// Configuration interfaces
export interface SplunkConfig {
  host?: string;
  port: number;
  username?: string;
  password?: string;
  token?: string;
  scheme: string;
  verify_ssl: boolean;
}

export interface OpenSearchConfig {
  host?: string;
  port: number;
  username?: string;
  password?: string;
  use_ssl: boolean;
  verify_certs: boolean;
}

export interface LLMConfig {
  provider: string;
  api_key?: string;
  model: string;
  base_url?: string;
  temperature: number;
  max_tokens: number;
}

export interface DatabaseConfig {
  url: string;
  echo: boolean;
}

export interface AppConfig {
  database: DatabaseConfig;
  llm: LLMConfig;
  splunk: SplunkConfig;
  opensearch: OpenSearchConfig;
}

export interface ConnectionTestResult {
  connected: boolean;
  server_name?: string;
  version?: string;
  build?: string;
  server_roles?: string[];
  error?: string;
}

// Platform discovery interfaces
export interface PlatformIndex {
  name: string;
  current_db_size_mb: number;
  total_event_count: number;
  earliest_time?: string;
  latest_time?: string;
  sourcetypes: string[];
  hosts: string[];
}

export interface PlatformDiscovery {
  indexes: PlatformIndex[];
  total_data_size_gb: number;
  total_event_count: number;
  discovery_timestamp: string;
}

// Analysis log interfaces
export interface AnalysisLogEntry {
  id: number;
  analysis_run_id: number;
  timestamp: string;
  level: string;
  module?: string;
  message: string;
  metadata?: any;
}

export interface RawLogEntry {
  id: number;
  analysis_run_id: number;
  original_timestamp?: string;
  raw_message: string;
  source_host?: string;
  source_type?: string;
  log_level?: string;
  metadata?: any;
  created_at: string;
}

// Vendor sourcing interfaces
export interface VendorProduct {
  name: string;
  vendor: string;
  category: string;
  description: string;
  confidence: number;
  sources: string[];
  detected_in_logs: boolean;
}

export interface VendorCategory {
  name: string;
  count: number;
  description: string;
}

export interface VendorSummary {
  total_products_detected: number;
  total_vendors: number;
  top_categories: Array<{ name: string; count: number }>;
  confidence_distribution: {
    high: number;
    medium: number;
    low: number;
  };
}
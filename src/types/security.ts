export type Severity = 'normal' | 'low' | 'medium' | 'high' | 'critical';
export type IncidentSeverity = 'low' | 'medium' | 'high' | 'critical';
export type IncidentStatus = 'open' | 'investigating' | 'mitigated';
export type SourceType = 'csv' | 'pcap_json' | 'zeek_tsv' | 'sample';

export interface WorkspaceRecord {
  id: string;
  ownerId: string;
  name: string;
  sourceType: SourceType;
  totalFlows: number;
  suspiciousCount: number;
  criticalCount: number;
  totalBytes: number;
  createdAt?: unknown;
  updatedAt?: unknown;
}

export interface FlowLogRecord {
  id: string;
  ownerId: string;
  workspaceId: string;
  timestamp: string;
  srcIp: string;
  srcPort: number;
  dstIp: string;
  dstPort: number;
  protocol: string;
  bytes: number;
  packets: number;
  flags: string;
  payloadSnippet: string;
  severity: Severity;
  threatType: string;
  ruleMatched: string;
  createdAt?: unknown;
}

export interface IncidentRecord {
  id: string;
  ownerId: string;
  workspaceId: string;
  srcIp: string;
  threatCategory: string;
  severity: IncidentSeverity;
  flowCount: number;
  totalBytes: number;
  targetPorts: number[];
  firstSeen: string;
  lastSeen: string;
  status: IncidentStatus;
  summary: string;
  createdAt?: unknown;
  updatedAt?: unknown;
}

export interface SavedReportRecord {
  id: string;
  ownerId: string;
  workspaceId: string;
  title: string;
  description: string;
  sqlQuery: string;
  createdAt?: unknown;
}

export interface SqlQueryResult {
  columns: string[];
  rows: Record<string, string | number>[];
  executionMs: number;
  rowCount: number;
  error?: string;
}

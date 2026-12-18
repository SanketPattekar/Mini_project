export type Severity = 'low' | 'medium' | 'high' | 'info';

export interface Indicator {
  type: string;
  severity: Severity | string;
  title: string;
  evidence: string;
  source?: string;
  confidence?: string;
}

export interface EngineStatus {
  id: string;
  name: string;
  scope: 'local' | 'external';
  status: string;
  detail: string | null;
}

export interface CoverageSummary {
  completed: number;
  total: number;
  summary: string;
  partial: boolean;
  engines: EngineStatus[];
}

export interface PipelineStep {
  id: string;
  name: string;
  status: string;
  summary: string;
}

export interface WhyBreakdownItem {
  type: string;
  severity: string;
  title: string;
  evidence: string;
  source: string;
  confidence: string;
  score_contribution: number;
  contribution_note: string;
}

export interface WhyBreakdown {
  score: number;
  level: string;
  findings: WhyBreakdownItem[];
}

export interface ProviderResult {
  provider: string;
  status: string;
  verdict: string;
  summary: string;
  details?: Record<string, unknown>;
  latency_ms?: number;
  data_sent: string;
  cached?: boolean;
}

export interface UserRecord {
  id: number;
  email: string;
  username: string;
  password_hash: string;
  created_at: string;
}

export interface ScanRecord {
  id: number;
  scan_id: string;
  item_key: string;
  target_type: string;
  target_name: string;
  size_bytes: number | null;
  sha256: string | null;
  status: string;
  risk_level: string;
  risk_score: number | null;
  note: string | null;
  indicators_json: string;
  meta_json: string | null;
  created_at: string;
  last_seen_at: string;
  times_submitted: number;
  user_id: number | null;
}

export interface ComplaintRecord {
  id: number;
  complaint_ref: string;
  tracking_token_hash: string;
  category: string;
  incident_date: string | null;
  suspect_identifier: string;
  description: string;
  loss_amount: string | null;
  evidence_notes: string | null;
  contact_email: string | null;
  status: string;
  status_note: string | null;
  user_id: number | null;
  created_at: string;
  updated_at: string;
  scan_id: string | null;
  scan_facts_json: string | null;
  draft_text: string | null;
}

export interface ComplaintEventRecord {
  id: number;
  complaint_id: number;
  status: string;
  note: string;
  actor: string;
  created_at: string;
}

export interface SupportMessageRecord {
  id: number;
  name: string;
  email: string;
  topic: string;
  message: string;
  created_at: string;
  scan_id: string | null;
  scan_facts_json: string | null;
}

export interface FeedbackRecord {
  id: number;
  feedback_id: string;
  scan_id: string | null;
  target_type: string | null;
  category: string;
  comment: string | null;
  user_id: number | null;
  created_at: string;
}

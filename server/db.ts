import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import type {
  ComplaintEventRecord,
  ComplaintRecord,
  FeedbackRecord,
  Indicator,
  ScanRecord,
  SupportMessageRecord,
  UserRecord,
} from './types.ts';

export const COMPLAINT_CATEGORIES = [
  'fake_website',
  'fake_app',
  'call_or_message',
  'payment_fraud',
  'impersonation',
  'other',
] as const;

export const COMPLAINT_STATUSES = [
  'received',
  'under_review',
  'needs_information',
  'draft_prepared',
  'closed',
] as const;

export const FEEDBACK_CATEGORIES = [
  'false_positive',
  'false_negative',
  'unclear_explanation',
  'helpful_report',
  'other',
] as const;

interface PendingRegistration {
  id: number;
  email: string;
  username: string;
  password_hash: string;
  otp_hash: string;
  expires_at: string;
  used: number;
  requested_at: string;
}

interface PasswordReset {
  id: number;
  user_id: number | null;
  otp_hash: string;
  expires_at: string;
  used: number;
  email_key: string;
  requested_at: string;
}

interface AccountDeleteOtp {
  id: number;
  user_id: number;
  otp_hash: string;
  expires_at: string;
  used: number;
  requested_at: string;
}

interface AdminAuditLog {
  id: number;
  action: string;
  target_ref: string | null;
  actor: string;
  detail: string | null;
  created_at: string;
}

interface ProviderCacheEntry {
  provider: string;
  scope: string;
  cache_key: string;
  payload_json: string;
  created_at: string;
  expires_at: string;
}

interface StoreState {
  nextId: number;
  users: UserRecord[];
  pendingRegistrations: PendingRegistration[];
  passwordResets: PasswordReset[];
  accountDeleteOtps: AccountDeleteOtp[];
  scans: ScanRecord[];
  supportMessages: SupportMessageRecord[];
  feedback: FeedbackRecord[];
  complaints: ComplaintRecord[];
  complaintEvents: ComplaintEventRecord[];
  adminAuditLogs: AdminAuditLog[];
  rateLimits: Map<string, number[]>;
  providerCache: Map<string, ProviderCacheEntry>;
}

function resolveDataFile(): string {
  const explicit = process.env.NEXGUARD_DATA_FILE?.trim();
  if (explicit) return explicit;
  const preferredDir = path.resolve(process.cwd(), 'data');
  try {
    fs.mkdirSync(preferredDir, { recursive: true });
    return path.join(preferredDir, 'nexguard-store.json');
  } catch {
    return path.join(os.tmpdir(), 'nexguard-store.json');
  }
}

const DATA_FILE = resolveDataFile();

const state: StoreState = {
  nextId: 1,
  users: [],
  pendingRegistrations: [],
  passwordResets: [],
  accountDeleteOtps: [],
  scans: [],
  supportMessages: [],
  feedback: [],
  complaints: [],
  complaintEvents: [],
  adminAuditLogs: [],
  rateLimits: new Map(),
  providerCache: new Map(),
};

function nowIso(): string {
  return new Date().toISOString().replace(/\.\d{3}Z$/, '+00:00');
}

function nextId(): number {
  return state.nextId++;
}

function persist(): void {
  try {
    const serializable = {
      nextId: state.nextId,
      users: state.users,
      pendingRegistrations: state.pendingRegistrations,
      passwordResets: state.passwordResets,
      accountDeleteOtps: state.accountDeleteOtps,
      scans: state.scans,
      supportMessages: state.supportMessages,
      feedback: state.feedback,
      complaints: state.complaints,
      complaintEvents: state.complaintEvents,
      adminAuditLogs: state.adminAuditLogs,
      providerCache: Array.from(state.providerCache.entries()),
    };
    const tmp = `${DATA_FILE}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(serializable), 'utf8');
    fs.renameSync(tmp, DATA_FILE);
  } catch {
    // Ephemeral in-memory operation continues cleanly if tmp disk is unavailable.
  }
}

export function initDb(): void {
  try {
    if (fs.existsSync(DATA_FILE)) {
      const parsed = JSON.parse(fs.readFileSync(DATA_FILE, 'utf8'));
      if (parsed && typeof parsed === 'object') {
        state.nextId = Number(parsed.nextId) || 1;
        state.users = Array.isArray(parsed.users) ? parsed.users : [];
        state.pendingRegistrations = Array.isArray(parsed.pendingRegistrations)
          ? parsed.pendingRegistrations
          : [];
        state.passwordResets = Array.isArray(parsed.passwordResets) ? parsed.passwordResets : [];
        state.accountDeleteOtps = Array.isArray(parsed.accountDeleteOtps)
          ? parsed.accountDeleteOtps
          : [];
        state.scans = Array.isArray(parsed.scans) ? parsed.scans : [];
        state.supportMessages = Array.isArray(parsed.supportMessages)
          ? parsed.supportMessages
          : [];
        state.feedback = Array.isArray(parsed.feedback) ? parsed.feedback : [];
        state.complaints = Array.isArray(parsed.complaints) ? parsed.complaints : [];
        state.complaintEvents = Array.isArray(parsed.complaintEvents)
          ? parsed.complaintEvents
          : [];
        state.adminAuditLogs = Array.isArray(parsed.adminAuditLogs) ? parsed.adminAuditLogs : [];
        state.providerCache = new Map(
          Array.isArray(parsed.providerCache) ? parsed.providerCache : [],
        );
      }
    }
  } catch {
    // Start fresh if store file is missing or unreadable.
  }
}

function safeTimingEqual(a: string, b: string): boolean {
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

// ---------- Scans ----------

export function findScan(key: string, userId: number | null = null): ScanRecord | undefined {
  return state.scans.find(
    (s) => s.item_key === key && (s.user_id ?? null) === (userId ?? null),
  );
}

export function touchScan(key: string, userId: number | null = null): void {
  const row = findScan(key, userId);
  if (row) {
    row.last_seen_at = nowIso();
    row.times_submitted += 1;
    persist();
  }
}

export function updateScan(
  key: string,
  name: string,
  size: number | null,
  status: string,
  riskLevel: string,
  riskScore: number | null,
  note: string | null,
  indicators: Indicator[],
  userId: number | null = null,
  meta?: Record<string, unknown>,
): ScanRecord | undefined {
  const row = findScan(key, userId);
  if (!row) return undefined;
  const now = nowIso();
  row.target_name = name;
  row.size_bytes = size;
  row.status = status;
  row.risk_level = riskLevel;
  row.risk_score = riskScore;
  row.note = note;
  row.indicators_json = JSON.stringify(indicators);
  row.meta_json = JSON.stringify(meta || {});
  row.created_at = now;
  row.last_seen_at = now;
  row.times_submitted += 1;
  persist();
  return row;
}

export function saveScan(
  key: string,
  targetType: string,
  name: string,
  size: number | null,
  sha256: string | null,
  status: string,
  riskLevel: string,
  riskScore: number | null,
  note: string | null,
  indicators: Indicator[],
  userId: number | null = null,
  meta?: Record<string, unknown>,
): ScanRecord {
  const existing = findScan(key, userId);
  if (existing) {
    return existing;
  }
  const now = nowIso();
  const row: ScanRecord = {
    id: nextId(),
    scan_id: 'NG-' + crypto.randomBytes(5).toString('hex').toUpperCase(),
    item_key: key,
    target_type: targetType,
    target_name: name,
    size_bytes: size,
    sha256,
    status,
    risk_level: riskLevel,
    risk_score: riskScore,
    note,
    indicators_json: JSON.stringify(indicators),
    meta_json: JSON.stringify(meta || {}),
    created_at: now,
    last_seen_at: now,
    times_submitted: 1,
    user_id: userId,
  };
  state.scans.push(row);
  persist();
  return row;
}

export function listScans(userId: number | null, limit = 100, offset = 0): ScanRecord[] {
  if (userId === null) return [];
  return state.scans
    .filter((s) => s.user_id === userId)
    .sort((a, b) => b.last_seen_at.localeCompare(a.last_seen_at) || b.id - a.id)
    .slice(Math.max(0, offset), Math.max(0, offset) + limit);
}

export function getScan(scanId: string, userId: number | null = null): ScanRecord | undefined {
  if (userId === null) return undefined;
  return state.scans.find((s) => s.scan_id === scanId && s.user_id === userId);
}

export function deleteUserScans(userId: number | null): number {
  if (userId === null) return 0;
  const before = state.scans.length;
  state.scans = state.scans.filter((s) => s.user_id !== userId);
  const deleted = before - state.scans.length;
  if (deleted > 0) persist();
  return deleted;
}

export function deleteScanRowsOlderThan(days = 90): number {
  const cutoff = new Date(Date.now() - days * 86400 * 1000).toISOString();
  const before = state.scans.length;
  state.scans = state.scans.filter((s) => s.created_at >= cutoff);
  const deleted = before - state.scans.length;
  if (deleted > 0) persist();
  return deleted;
}

export function publicScan(row: ScanRecord, already = false): Record<string, unknown> {
  let meta: Record<string, unknown> = {};
  if (row.meta_json) {
    try {
      meta = JSON.parse(row.meta_json) || {};
    } catch {
      meta = {};
    }
  }
  let indicators: unknown[] = [];
  try {
    indicators = JSON.parse(row.indicators_json || '[]');
  } catch {
    indicators = [];
  }

  const out: Record<string, unknown> = {
    scan_id: row.scan_id,
    status: row.status,
    risk_level: row.risk_level,
    risk_score: row.risk_score,
    note: row.note,
    target_name: row.target_name,
    target_type: row.target_type,
    size_bytes: row.size_bytes,
    sha256: row.sha256,
    scanned_at: row.created_at,
    last_seen_at: row.last_seen_at,
    times_submitted: row.times_submitted,
    indicators,
    already_scanned: already,
  };

  for (const field of [
    'diagnostics_id',
    'inconclusive_reason',
    'next_actions',
    'partial_result',
    'coverage',
    'pipeline_steps',
    'why_breakdown',
    'qr_info',
    'apk_info',
    'external_lookups',
  ]) {
    if (field in meta) {
      out[field] = meta[field];
    }
  }
  return out;
}

// ---------- Users & Auth ----------

export function getUser(email: string): UserRecord | undefined {
  const norm = email.trim().toLowerCase();
  return state.users.find((u) => u.email.toLowerCase() === norm);
}

export function getUserByUsername(username: string): UserRecord | undefined {
  const norm = username.trim().toLowerCase();
  return state.users.find((u) => u.username.toLowerCase() === norm);
}

export function getUserById(userId: number): UserRecord | undefined {
  return state.users.find((u) => u.id === userId);
}

export function usernameTaken(username: string, forEmail?: string): boolean {
  const norm = username.trim().toLowerCase();
  if (state.users.some((u) => u.username.toLowerCase() === norm)) return true;
  return state.pendingRegistrations.some(
    (p) =>
      p.used === 0 &&
      p.username.toLowerCase() === norm &&
      (!forEmail || p.email.toLowerCase() !== forEmail.toLowerCase()),
  );
}

export function createPendingRegistration(
  email: string,
  username: string,
  passwordHash: string,
  otpHash: string,
  expiresAt: string,
): number {
  const cutoff = new Date(Date.now() - 86400 * 1000).toISOString();
  state.pendingRegistrations = state.pendingRegistrations.filter(
    (p) => p.requested_at >= cutoff,
  );
  const normEmail = email.trim().toLowerCase();
  const existing = state.pendingRegistrations.find(
    (p) => p.email.toLowerCase() === normEmail,
  );
  const now = nowIso();
  if (existing) {
    existing.username = username.trim().toLowerCase();
    existing.password_hash = passwordHash;
    existing.otp_hash = otpHash;
    existing.expires_at = expiresAt;
    existing.used = 0;
    existing.requested_at = now;
    persist();
    return existing.id;
  }
  const row: PendingRegistration = {
    id: nextId(),
    email: normEmail,
    username: username.trim().toLowerCase(),
    password_hash: passwordHash,
    otp_hash: otpHash,
    expires_at: expiresAt,
    used: 0,
    requested_at: now,
  };
  state.pendingRegistrations.push(row);
  persist();
  return row.id;
}

export function pendingRegistration(email: string): PendingRegistration | undefined {
  const norm = email.trim().toLowerCase();
  return state.pendingRegistrations.find((p) => p.email.toLowerCase() === norm);
}

export function discardPendingRegistration(registrationId: number): void {
  const row = state.pendingRegistrations.find((p) => p.id === registrationId && p.used === 0);
  if (row) {
    row.used = 1;
    row.password_hash = '';
    row.otp_hash = '';
    persist();
  }
}

export function verifyPendingRegistration(email: string, otpHash: string): boolean {
  const now = nowIso();
  const norm = email.trim().toLowerCase();
  const row = state.pendingRegistrations.find(
    (p) =>
      p.email.toLowerCase() === norm &&
      safeTimingEqual(p.otp_hash, otpHash) &&
      p.used === 0 &&
      p.expires_at > now,
  );
  if (!row) return false;
  if (getUser(norm) || getUserByUsername(row.username)) return false;
  state.users.push({
    id: nextId(),
    email: norm,
    username: row.username,
    password_hash: row.password_hash,
    created_at: now,
  });
  row.used = 1;
  row.password_hash = '';
  row.otp_hash = '';
  persist();
  return true;
}

export function cleanupPendingRegistrations(): void {
  const cutoff = new Date(Date.now() - 86400 * 1000).toISOString();
  state.pendingRegistrations = state.pendingRegistrations.filter(
    (p) => p.requested_at >= cutoff,
  );
}

export function createAccountDeleteOtp(
  userId: number,
  otpHash: string,
  expiresAt: string,
): number {
  const now = nowIso();
  state.accountDeleteOtps = state.accountDeleteOtps.filter(
    (o) => o.expires_at > now && o.used === 0,
  );
  for (const o of state.accountDeleteOtps) {
    if (o.user_id === userId && o.used === 0) {
      o.used = 1;
      o.otp_hash = '';
    }
  }
  const row: AccountDeleteOtp = {
    id: nextId(),
    user_id: userId,
    otp_hash: otpHash,
    expires_at: expiresAt,
    used: 0,
    requested_at: now,
  };
  state.accountDeleteOtps.push(row);
  persist();
  return row.id;
}

export function discardAccountDeleteOtp(challengeId: number): void {
  const row = state.accountDeleteOtps.find((o) => o.id === challengeId && o.used === 0);
  if (row) {
    row.used = 1;
    row.otp_hash = '';
    persist();
  }
}

export function cleanupAccountDeleteOtps(): void {
  const now = nowIso();
  state.accountDeleteOtps = state.accountDeleteOtps.filter(
    (o) => o.expires_at > now && o.used === 0,
  );
}

export function deleteAccountWithOtp(userId: number, otpHash: string): boolean {
  const now = nowIso();
  const row = state.accountDeleteOtps.find(
    (o) =>
      o.user_id === userId &&
      safeTimingEqual(o.otp_hash, otpHash) &&
      o.used === 0 &&
      o.expires_at > now,
  );
  if (!row) return false;
  row.used = 1;
  row.otp_hash = '';
  state.scans = state.scans.filter((s) => s.user_id !== userId);
  state.feedback = state.feedback.filter((f) => f.user_id !== userId);
  for (const c of state.complaints) {
    if (c.user_id === userId) c.user_id = null;
  }
  state.passwordResets = state.passwordResets.filter((r) => r.user_id !== userId);
  state.accountDeleteOtps = state.accountDeleteOtps.filter((o) => o.user_id !== userId);
  state.users = state.users.filter((u) => u.id !== userId);
  persist();
  return true;
}

export function createPasswordResetRequest(
  emailKey: string,
  userId: number,
  otpHash: string,
  expiresAt: string,
): boolean {
  const cutoff = new Date(Date.now() - 3600 * 1000).toISOString();
  const recentCount = state.passwordResets.filter(
    (r) => r.email_key === emailKey && r.requested_at >= cutoff,
  ).length;
  if (recentCount >= 3) return false;

  for (const r of state.passwordResets) {
    if (r.email_key === emailKey && r.used === 0) {
      r.used = 1;
    }
  }
  state.passwordResets.push({
    id: nextId(),
    user_id: userId,
    otp_hash: otpHash,
    expires_at: expiresAt,
    used: 0,
    email_key: emailKey,
    requested_at: nowIso(),
  });
  persist();
  return true;
}

export function invalidatePasswordResets(emailKey: string): void {
  for (const r of state.passwordResets) {
    if (r.email_key === emailKey && r.used === 0) {
      r.used = 1;
    }
  }
  persist();
}

export function verifyPasswordReset(
  email: string,
  emailKey: string,
  otpHash: string,
): boolean {
  const user = getUser(email);
  if (!user) return false;
  const now = nowIso();
  return state.passwordResets.some(
    (r) =>
      r.user_id === user.id &&
      r.email_key === emailKey &&
      safeTimingEqual(r.otp_hash, otpHash) &&
      r.used === 0 &&
      r.expires_at > now,
  );
}

export function resetPassword(
  email: string,
  emailKey: string,
  otpHash: string,
  newPasswordHash: string,
): boolean {
  const user = getUser(email);
  if (!user) return false;
  const now = nowIso();
  const row = state.passwordResets.find(
    (r) =>
      r.user_id === user.id &&
      r.email_key === emailKey &&
      safeTimingEqual(r.otp_hash, otpHash) &&
      r.used === 0 &&
      r.expires_at > now,
  );
  if (!row) return false;
  user.password_hash = newPasswordHash;
  row.used = 1;
  persist();
  return true;
}

// ---------- Support Messages ----------

export function addSupportMessage(
  name: string,
  email: string,
  topic: string,
  message: string,
  scanId: string | null = null,
  scanFacts: Record<string, unknown> | null = null,
): number {
  const id = nextId();
  state.supportMessages.push({
    id,
    name,
    email,
    topic,
    message,
    created_at: nowIso(),
    scan_id: scanId,
    scan_facts_json: scanFacts ? JSON.stringify(scanFacts) : null,
  });
  persist();
  return id;
}

export function listSupportMessages(limit = 50): SupportMessageRecord[] {
  return [...state.supportMessages]
    .sort((a, b) => b.created_at.localeCompare(a.created_at) || b.id - a.id)
    .slice(0, limit);
}

export function deleteSupportOlderThan(days = 90): number {
  const cutoff = new Date(Date.now() - days * 86400 * 1000).toISOString();
  const before = state.supportMessages.length;
  state.supportMessages = state.supportMessages.filter((s) => s.created_at >= cutoff);
  return before - state.supportMessages.length;
}

// ---------- Complaints ----------

export function createComplaint(
  complaintRef: string,
  tokenHash: string,
  category: string,
  incidentDate: string | null,
  suspectIdentifier: string,
  description: string,
  lossAmount: string,
  evidenceNotes: string,
  contactEmail: string | null,
  userId: number | null = null,
  scanId: string | null = null,
  scanFacts: Record<string, unknown> | null = null,
  draftText: string | null = null,
): number {
  const now = nowIso();
  const id = nextId();
  state.complaints.push({
    id,
    complaint_ref: complaintRef,
    tracking_token_hash: tokenHash,
    category,
    incident_date: incidentDate,
    suspect_identifier: suspectIdentifier,
    description,
    loss_amount: lossAmount || null,
    evidence_notes: evidenceNotes || null,
    contact_email: contactEmail,
    status: 'received',
    status_note: null,
    user_id: userId,
    created_at: now,
    updated_at: now,
    scan_id: scanId,
    scan_facts_json: scanFacts ? JSON.stringify(scanFacts) : null,
    draft_text: draftText || null,
  });
  state.complaintEvents.push({
    id: nextId(),
    complaint_id: id,
    status: 'received',
    note: '',
    actor: 'system',
    created_at: now,
  });
  persist();
  return id;
}

export function getComplaintForTracking(
  complaintRef: string,
  tokenHash: string,
): ComplaintRecord | null {
  const row = state.complaints.find((c) => c.complaint_ref === complaintRef);
  if (!row || !safeTimingEqual(row.tracking_token_hash, tokenHash)) {
    return null;
  }
  return row;
}

export function deleteComplaintForTracking(
  complaintRef: string,
  tokenHash: string,
): boolean {
  const row = state.complaints.find((c) => c.complaint_ref === complaintRef);
  if (!row || !safeTimingEqual(row.tracking_token_hash, tokenHash)) {
    return false;
  }
  state.complaintEvents = state.complaintEvents.filter((e) => e.complaint_id !== row.id);
  state.complaints = state.complaints.filter((c) => c.id !== row.id);
  persist();
  return true;
}

export function listComplaints(limit = 50, status?: string): ComplaintRecord[] {
  return state.complaints
    .filter((c) => !status || c.status === status)
    .sort((a, b) => b.created_at.localeCompare(a.created_at) || b.id - a.id)
    .slice(0, limit);
}

export function updateComplaintStatus(
  complaintRef: string,
  status: string,
  note = '',
  actor = 'admin',
): boolean {
  const row = state.complaints.find((c) => c.complaint_ref === complaintRef);
  if (!row) return false;
  const now = nowIso();
  row.status = status;
  row.status_note = note;
  row.updated_at = now;
  state.complaintEvents.push({
    id: nextId(),
    complaint_id: row.id,
    status,
    note,
    actor,
    created_at: now,
  });
  persist();
  return true;
}

export function complaintEvents(complaintId: number): ComplaintEventRecord[] {
  return state.complaintEvents
    .filter((e) => e.complaint_id === complaintId)
    .sort((a, b) => a.id - b.id);
}

export function deleteComplaintsOlderThan(days = 90): number {
  const cutoff = new Date(Date.now() - days * 86400 * 1000).toISOString();
  const expiredIds = new Set(
    state.complaints.filter((c) => c.created_at < cutoff).map((c) => c.id),
  );
  if (expiredIds.size === 0) return 0;
  state.complaints = state.complaints.filter((c) => !expiredIds.has(c.id));
  state.complaintEvents = state.complaintEvents.filter(
    (e) => !expiredIds.has(e.complaint_id),
  );
  persist();
  return expiredIds.size;
}

// ---------- Feedback ----------

export function addFeedback(
  scanId: string | null,
  targetType: string | null,
  category: string,
  comment: string,
  userId: number | null = null,
): string {
  const feedbackId = 'NGF-' + crypto.randomBytes(5).toString('hex').toUpperCase();
  state.feedback.push({
    id: nextId(),
    feedback_id: feedbackId,
    scan_id: scanId,
    target_type: targetType,
    category,
    comment,
    user_id: userId,
    created_at: nowIso(),
  });
  persist();
  return feedbackId;
}

export function deleteFeedbackOlderThan(days = 90): number {
  const cutoff = new Date(Date.now() - days * 86400 * 1000).toISOString();
  const before = state.feedback.length;
  state.feedback = state.feedback.filter((f) => f.created_at >= cutoff);
  return before - state.feedback.length;
}

export function feedbackSummary(): {
  total: number;
  categories: { category: string; count: number; percentage: number }[];
} {
  const total = state.feedback.length;
  const counts: Record<string, number> = {};
  for (const cat of FEEDBACK_CATEGORIES) counts[cat] = 0;
  for (const f of state.feedback) {
    if (f.category in counts) counts[f.category] += 1;
  }
  return {
    total,
    categories: FEEDBACK_CATEGORIES.map((cat) => ({
      category: cat,
      count: counts[cat],
      percentage: total ? Math.round((counts[cat] / total) * 1000) / 10 : 0.0,
    })),
  };
}

// ---------- Admin Audit & Rate Limits ----------

export function logAdminAction(
  action: string,
  targetRef: string | null,
  actor: string,
  detail: string | null = null,
): void {
  state.adminAuditLogs.push({
    id: nextId(),
    action,
    target_ref: targetRef,
    actor,
    detail,
    created_at: nowIso(),
  });
}

export function rateLimitIsBlocked(
  bucket: string,
  rlKey: string,
  limit: number,
  windowSeconds = 60,
): boolean {
  const now = Date.now() / 1000;
  const cutoff = now - windowSeconds;
  const k = `${bucket}:${rlKey}`;
  const list = (state.rateLimits.get(k) || []).filter((ts) => ts > cutoff);
  state.rateLimits.set(k, list);
  return list.length >= limit;
}

export function recordRateLimitHit(
  bucket: string,
  rlKey: string,
  windowSeconds = 60,
): void {
  const now = Date.now() / 1000;
  const cutoff = now - windowSeconds;
  const k = `${bucket}:${rlKey}`;
  const list = (state.rateLimits.get(k) || []).filter((ts) => ts > cutoff);
  list.push(now);
  state.rateLimits.set(k, list);
}

export function rateLimitExceeded(
  bucket: string,
  rlKey: string,
  limit: number,
  windowSeconds = 60,
): boolean {
  const now = Date.now() / 1000;
  const cutoff = now - windowSeconds;
  const k = `${bucket}:${rlKey}`;
  const list = (state.rateLimits.get(k) || []).filter((ts) => ts > cutoff);
  list.push(now);
  state.rateLimits.set(k, list);
  return list.length > limit;
}

// ---------- Provider Cache ----------

export function getProviderCache(
  provider: string,
  scope: string,
  cacheKey: string,
): Record<string, unknown> | null {
  const k = `${provider}:${scope}:${cacheKey}`;
  const entry = state.providerCache.get(k);
  if (!entry || entry.expires_at <= nowIso()) return null;
  try {
    return JSON.parse(entry.payload_json) as Record<string, unknown>;
  } catch {
    return null;
  }
}

export function putProviderCache(
  provider: string,
  scope: string,
  cacheKey: string,
  payload: Record<string, unknown>,
  expiresAt: string,
): void {
  const k = `${provider}:${scope}:${cacheKey}`;
  state.providerCache.set(k, {
    provider,
    scope,
    cache_key: cacheKey,
    payload_json: JSON.stringify(payload),
    created_at: nowIso(),
    expires_at: expiresAt,
  });
  persist();
}

import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import bcrypt from 'bcryptjs';
import 'dotenv/config';
import express, { type NextFunction, type Request, type Response } from 'express';
import multer from 'multer';
import { apkAnalyze, AVAILABLE as APK_AVAILABLE } from './server/analyzers/apkAnalyzer.ts';
import {
  analyzeFile,
  DOC_THEN_PROGRAM,
  getSha256,
} from './server/analyzers/fileAnalyzer.ts';
import {
  configured as hashRepConfigured,
  lookupSha256,
  malwarebazaarKey,
} from './server/analyzers/fileHashReputation.ts';
import { metadefenderConfigured } from './server/analyzers/metadefender.ts';
import { classifyQrContent } from './server/analyzers/qrAnalyzer.ts';
import {
  analyzeUrl,
  blocklistStatus,
  sources as urlSources,
} from './server/analyzers/urlAnalyzer.ts';
import { AVAILABLE as YARA_AVAILABLE, yaraScan } from './server/analyzers/yaraScan.ts';
import * as db from './server/db.ts';
import { buildWhyBreakdown, computeRisk } from './server/riskEngine.ts';
import type {
  ComplaintRecord,
  CoverageSummary,
  EngineStatus,
  Indicator,
  PipelineStep,
} from './server/types.ts';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PUBLIC_DIR = path.join(__dirname, 'public');
const TMP_UPLOAD_DIR = path.join(os.tmpdir(), 'nexguard-uploads');
fs.mkdirSync(TMP_UPLOAD_DIR, { recursive: true });

db.initDb();
db.cleanupPendingRegistrations();
db.cleanupAccountDeleteOtps();
db.deleteScanRowsOlderThan(90);
db.deleteComplaintsOlderThan(90);
db.deleteSupportOlderThan(90);
db.deleteFeedbackOlderThan(90);

const PORT = Number(process.env.PORT || 3000);
const HOST = process.env.HOST || '0.0.0.0';
const MAX_MB = Math.max(1, Math.min(Number(process.env.NEXGUARD_MAX_UPLOAD_MB || '25'), 25));
const MAX_UPLOAD_CEILING_MB = 25;
const FILE_CACHE_HOURS = Number(process.env.FILE_CACHE_HOURS || '168');
const FILE_EXTERNAL_CACHE_HOURS = Number(process.env.FILE_EXTERNAL_CACHE_HOURS || '24');
const URL_CACHE_HOURS = Number(process.env.URL_CACHE_HOURS || '24');
const COMPLAINT_RETENTION_DAYS = Math.max(
  1,
  Math.min(Number(process.env.NEXGUARD_COMPLAINT_RETENTION_DAYS || '90'), 365),
);
const FEEDBACK_RETENTION_DAYS = Math.max(
  1,
  Math.min(Number(process.env.NEXGUARD_FEEDBACK_RETENTION_DAYS || '90'), 365),
);

const ALLOWED_EXT = new Set(
  (
    'pdf doc docx xls xlsx ppt pptx txt csv rtf jpg jpeg png gif webp bmp zip rar 7z tar gz iso jar exe msi dll apk mp3 mp4 ' +
    'html js py json xml bat cmd scr vbs ps1 docm xlsm pptm'
  ).split(' '),
);

const SECRET_KEY =
  (process.env.SECRET_KEY || '').trim() || crypto.randomBytes(32).toString('hex');
const SESSION_COOKIE_NAME = 'nexguard_session';
const SESSION_TTL_MS = 7 * 24 * 60 * 60 * 1000;
const DUMMY_PASSWORD_HASH = bcrypt.hashSync('not-a-real-user-password', 10);

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const USERNAME_RE = /^[A-Za-z][A-Za-z0-9_]{2,31}$/;
const RESERVED_USERNAMES = new Set([
  'admin',
  'support',
  'root',
  'nexguard',
  'system',
  'help',
  'api',
  'null',
  'undefined',
]);

const REGISTRATION_MESSAGE =
  'Verification code sent. Enter it to finish creating your account.';
const RESET_MESSAGE =
  'A password reset code was sent to your registered email address.';
const RESET_CODE_ERROR =
  'That code is invalid or expired. Request a new code and try again.';

const BAD_TYPES = new Set(['known_bad_url', 'known_malware_hash']);
let activeUploadScan = false;

// ---------- Helpers ----------

function newDiagnosticsId(): string {
  return 'NGD-' + crypto.randomBytes(4).toString('hex').toUpperCase();
}

function errJson(
  res: Response,
  msg: string,
  code = 400,
  opts?: {
    error_code?: string;
    next_action?: string | null;
    diagnostics_id?: string | null;
  },
) {
  const payload: Record<string, unknown> = { error: msg };
  if (opts?.error_code) payload.error_code = opts.error_code;
  if (opts?.next_action) payload.next_action = opts.next_action;
  if (opts?.diagnostics_id) payload.diagnostics_id = opts.diagnostics_id;
  return res.status(code).json(payload);
}

function emailProviderSettings() {
  const provider = (process.env.EMAIL_PROVIDER || '').trim().toLowerCase();
  const sender = (process.env.EMAIL_FROM_ADDRESS || '').trim();
  const fromName = (process.env.MAIL_FROM_NAME || 'NexGuard')
    .replace(/[\r\n]+/g, ' ')
    .trim() || 'NexGuard';
  const notifyTo = (
    process.env.SMTP_NOTIFY_TO || 'nexguardworkspace@gmail.com'
  ).trim();

  let configured = false;
  if (provider === 'brevo') {
    configured = Boolean((process.env.BREVO_API_KEY || '').trim() && sender);
  } else if (provider === 'resend') {
    configured = Boolean((process.env.RESEND_API_KEY || '').trim() && sender);
  }
  return {
    provider: provider || 'none',
    sender,
    fromName,
    notifyTo,
    configured,
    devOtpEnabled: process.env.MAIL_DEV_OTP === '1',
  };
}

function isLoopbackIp(ip: string | undefined): boolean {
  if (!ip) return false;
  const cleaned = ip.replace(/^::ffff:/, '');
  return cleaned === '127.0.0.1' || cleaned === '::1';
}

function devOtpExposureAllowed(req: Request): boolean {
  const mode = (process.env.NEXGUARD_DEPLOYMENT_MODE || 'local_backend')
    .trim()
    .toLowerCase();
  if (process.env.MAIL_DEV_OTP !== '1' || mode !== 'local_backend') return false;
  if ((process.env.NODE_ENV || '').trim().toLowerCase() === 'production') return false;
  return isLoopbackIp(req.ip);
}

async function sendEmail(
  recipient: string,
  subject: string,
  text: string,
): Promise<boolean> {
  const mail = emailProviderSettings();
  if (!mail.configured) return false;
  if (
    !recipient ||
    !EMAIL_RE.test(recipient.trim()) ||
    /[\r\n]/.test(String(subject))
  ) {
    return false;
  }
  try {
    if (mail.provider === 'brevo') {
      const resp = await fetch('https://api.brevo.com/v3/smtp/email', {
        method: 'POST',
        headers: {
          'api-key': (process.env.BREVO_API_KEY || '').trim(),
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          sender: { name: mail.fromName, email: mail.sender },
          to: [{ email: recipient.trim() }],
          subject,
          textContent: String(text),
        }),
        signal: AbortSignal.timeout(15000),
      });
      return resp.ok;
    }
    if (mail.provider === 'resend') {
      const resp = await fetch('https://api.resend.com/emails', {
        method: 'POST',
        headers: {
          Authorization: 'Bearer ' + (process.env.RESEND_API_KEY || '').trim(),
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          from: `${mail.fromName} <${mail.sender}>`,
          to: [recipient.trim()],
          subject,
          text: String(text),
        }),
        signal: AbortSignal.timeout(15000),
      });
      return resp.ok;
    }
  } catch {
    return false;
  }
  return false;
}

async function notifyOperator(
  _kind: string,
  _recordId: number,
  subject: string,
  body: string,
): Promise<boolean> {
  const mail = emailProviderSettings();
  if (!mail.configured) return false;
  return sendEmail(mail.notifyTo, subject, body);
}

// ---------- Signed Cookie Sessions ----------

interface SessionPayload {
  user_id?: number;
  exp: number;
}

function parseCookies(header: string | undefined): Record<string, string> {
  const out: Record<string, string> = {};
  if (!header) return out;
  for (const part of header.split(';')) {
    const idx = part.indexOf('=');
    if (idx <= 0) continue;
    const k = part.slice(0, idx).trim();
    const v = part.slice(idx + 1).trim();
    try {
      out[k] = decodeURIComponent(v);
    } catch {
      out[k] = v;
    }
  }
  return out;
}

function signSession(payload: SessionPayload): string {
  const data = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
  const sig = crypto
    .createHmac('sha256', SECRET_KEY)
    .update(data)
    .digest('base64url');
  return `${data}.${sig}`;
}

function verifySessionToken(token: string | undefined): SessionPayload | null {
  if (!token || !token.includes('.')) return null;
  const [data, sig] = token.split('.', 2);
  if (!data || !sig) return null;
  const expected = crypto
    .createHmac('sha256', SECRET_KEY)
    .update(data)
    .digest('base64url');
  const bufA = Buffer.from(sig, 'utf8');
  const bufB = Buffer.from(expected, 'utf8');
  if (bufA.length !== bufB.length || !crypto.timingSafeEqual(bufA, bufB)) {
    return null;
  }
  try {
    const parsed = JSON.parse(
      Buffer.from(data, 'base64url').toString('utf8'),
    ) as SessionPayload;
    if (!parsed || typeof parsed.exp !== 'number' || parsed.exp < Date.now()) {
      return null;
    }
    return parsed;
  } catch {
    return null;
  }
}

function getSessionUserId(req: Request): number | null {
  const cookies = parseCookies(req.headers.cookie);
  const sess = verifySessionToken(cookies[SESSION_COOKIE_NAME]);
  return typeof sess?.user_id === 'number' ? sess.user_id : null;
}

function isHttpsRequest(req: Request): boolean {
  if (req.secure) return true;
  const xfProto = String(req.headers['x-forwarded-proto'] || '').toLowerCase();
  return xfProto.split(',')[0].trim() === 'https';
}

function setSessionCookie(req: Request, res: Response, userId: number): void {
  const token = signSession({ user_id: userId, exp: Date.now() + SESSION_TTL_MS });
  const https = isHttpsRequest(req);
  const attrs = [
    `${SESSION_COOKIE_NAME}=${encodeURIComponent(token)}`,
    'Path=/',
    'HttpOnly',
    `Max-Age=${Math.floor(SESSION_TTL_MS / 1000)}`,
    https ? 'SameSite=None' : 'SameSite=Lax',
  ];
  if (https) attrs.push('Secure');
  res.setHeader('Set-Cookie', attrs.join('; '));
}

function clearSessionCookie(req: Request, res: Response): void {
  const https = isHttpsRequest(req);
  const attrs = [
    `${SESSION_COOKIE_NAME}=`,
    'Path=/',
    'HttpOnly',
    'Max-Age=0',
    https ? 'SameSite=None' : 'SameSite=Lax',
  ];
  if (https) attrs.push('Secure');
  res.setHeader('Set-Cookie', attrs.join('; '));
}

// ---------- Sensitive Secret Protection ----------

function luhnOk(digits: string): boolean {
  let total = 0;
  const rev = digits.split('').reverse();
  for (let idx = 0; idx < rev.length; idx++) {
    let d = rev[idx].charCodeAt(0) - 48;
    if (idx % 2 === 1) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    total += d;
  }
  return total % 10 === 0;
}

const NUMERIC_SECRET_RE =
  /\b(?:otp|one[- ]time[- ]?(?:password|passcode|pin)|(?:atm|upi|card|debit|credit|bank|login)[- ]?pin|mpin)\b\s*(?:is|was|=|:|-|#)?\s*\d{4,10}\b|\b(?:cvv2?|cvc2?)\b\s*(?:is|was|=|:|-|#)?\s*\d{3,4}\b/i;

const ASSIGNED_SECRET_RE = /\b(pin|passcode|password)\b\s*(is|was|=|:)\s*(\S{4,64})/gi;

const SAFE_SECRET_PROSE_WORDS = new Set([
  'stolen',
  'leaked',
  'compromised',
  'hacked',
  'changed',
  'reset',
  'blocked',
  'locked',
  'expired',
  'required',
  'requested',
  'asked',
  'needed',
  'entered',
  'shared',
  'exposed',
  'unknown',
  'forgotten',
  'invalid',
  'wrong',
  'correct',
  'sent',
  'received',
  'used',
  'missing',
  'disabled',
  'updated',
  'verified',
  'rejected',
  'taken',
  'copied',
  'captured',
  'phished',
  'similar',
  'different',
  'weak',
  'strong',
  'saved',
  'stored',
  'visible',
  'shown',
  'redacted',
]);

const POSTAL_PIN_PREFIX_RE = /\b(?:postal|branch|zip|area)\s+$/i;
const PAN_CANDIDATE_RE = /\b(?:\d[ -]?){12,18}\d\b/g;

function containsSensitiveSecret(...fields: string[]): boolean {
  for (const val of fields) {
    if (!val) continue;
    if (NUMERIC_SECRET_RE.test(val)) return true;

    ASSIGNED_SECRET_RE.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = ASSIGNED_SECRET_RE.exec(val)) !== null) {
      const keyword = m[1].toLowerCase();
      const connector = m[2].toLowerCase();
      const cleaned = m[3].replace(/^[.,;:!?"'()[\]{}]+|[.,;:!?"'()[\]{}]+$/g, '');
      if (!cleaned || ['REDACTED', 'REDACTED_CARD'].includes(cleaned.toUpperCase())) continue;
      if (/^[*xX#_-]{4,}$/.test(cleaned)) continue;
      if (keyword === 'pin' && POSTAL_PIN_PREFIX_RE.test(val.slice(0, m.index))) continue;
      if (['is', 'was'].includes(connector) && SAFE_SECRET_PROSE_WORDS.has(cleaned.toLowerCase())) {
        continue;
      }
      return true;
    }

    PAN_CANDIDATE_RE.lastIndex = 0;
    let panMatch: RegExpExecArray | null;
    while ((panMatch = PAN_CANDIDATE_RE.exec(val)) !== null) {
      const digits = panMatch[0].replace(/\D/g, '');
      if (digits.length >= 13 && digits.length <= 19 && luhnOk(digits)) {
        return true;
      }
    }
  }
  return false;
}

function optStr(data: Record<string, unknown>, key: string): [string, boolean] {
  const val = data[key];
  if (val === undefined || val === null) return ['', true];
  if (typeof val !== 'string') return ['', false];
  return [val.trim(), true];
}

// ---------- Capabilities & Coverage ----------

function backendCapabilities() {
  const urlSrc = urlSources();
  return {
    capabilitiesConfirmed: true,
    mode: 'local_backend',
    apiConfigured: true,
    fileScan: true,
    apkScan: true,
    urlScan: true,
    qrScan: true,
    qrImageUpload: false,
    accounts: true,
    complaintsSubmit: true,
    complaintsLocalDraft: true,
    support: true,
    feedback: true,
    maxUploadMb: MAX_MB,
    maxUploadCeilingMb: MAX_UPLOAD_CEILING_MB,
    qrMaxUploadMb: 0,
    persistence: 'sqlite_local',
    hostedRuntime: false,
    externalProviders: {
      metadefender: { configured: metadefenderConfigured(), fileSharingRequired: true },
      fileHashReputation: {
        circlHashlookup: true,
        malwareBazaar: Boolean(malwarebazaarKey()),
        dataSent: 'sha256_only',
        description:
          'Optional file/APK hash lookups send only SHA-256 after explicit consent; file bytes are not sent.',
      },
      safeBrowsing: {
        configured: Boolean(urlSrc.safe_browsing),
        description: 'Google Safe Browsing URL reputation lookup (opt-in only).',
      },
      phishtank: {
        configured: Boolean(urlSrc.phishtank),
        description: 'PhishTank phishing URL reputation lookup (opt-in only).',
      },
      rdap: {
        configured: true,
        description: 'RDAP domain registration age lookup (opt-in only).',
      },
      localBlocklist: {
        configured: Boolean(urlSrc.blocklist),
        count: urlSrc.blocklist_count,
        ageDays: urlSrc.blocklist_age_days,
      },
    },
  };
}

function coverageSummary(engines: EngineStatus[]): CoverageSummary {
  const completed = engines.filter((e) =>
    ['completed', 'warning_found', 'cached'].includes(e.status),
  ).length;
  const total = engines.length;
  return {
    completed,
    total,
    summary: `${completed} of ${total} checks completed`,
    partial: completed < total,
    engines,
  };
}

function urlCoverage(urlResult: Awaited<ReturnType<typeof analyzeUrl>>): CoverageSummary {
  const src = (urlResult.source_statuses || {}) as Record<string, unknown>;
  const indicators = urlResult.indicators || [];

  let blStatus = String(src.blocklist || 'unavailable');
  if (blStatus === 'completed' && src.blocklist_hit) blStatus = 'warning_found';

  let gsbStatus = String(src.safe_browsing || 'unavailable');
  if (gsbStatus === 'completed' && src.gsb_hit) gsbStatus = 'warning_found';

  let ptStatus = String(src.phishtank || 'unavailable');
  if (ptStatus === 'completed' && src.phishtank_hit) ptStatus = 'warning_found';

  let ageStatus = String(src.domain_age || 'unavailable');
  const ageCached = Boolean(src.domain_age_cached);
  if (['completed', 'cached'].includes(ageStatus) && src.domain_age_hit) {
    ageStatus = 'warning_found';
  }

  const heuristicsHit =
    'heuristics_hit' in src
      ? Boolean(src.heuristics_hit)
      : indicators.some(
          (i) => i.type === 'suspicious_url' && i.source !== 'RDAP Domain Registration',
        );

  const ageDays = src.domain_age_days;
  const extCfg = ((urlResult.external_lookups as Record<string, unknown>)?.configured ||
    {}) as Record<string, unknown>;

  let gsbDetail =
    {
      warning_found: 'Google Safe Browsing reported a threat match.',
      completed: 'Checked Google Safe Browsing API with no match.',
      timed_out: 'Google Safe Browsing request timed out.',
      failed: 'Google Safe Browsing request failed or was rate-limited.',
      not_run: 'Not run because external lookup consent was off.',
    }[gsbStatus] || 'Google Safe Browsing API key is not configured.';
  if (gsbStatus === 'not_run' && !extCfg.safe_browsing) {
    gsbDetail += ' The provider is not configured.';
  }

  let ptDetail =
    {
      warning_found: 'PhishTank marked this URL as verified phishing.',
      completed: 'Checked the PhishTank URL reputation API with no match.',
      timed_out: 'PhishTank lookup timed out.',
      failed: 'PhishTank lookup failed or was rate-limited.',
      not_run: 'Not run because external lookup consent was off.',
    }[ptStatus] || 'PhishTank API key is not configured.';
  if (ptStatus === 'not_run' && !extCfg.phishtank) {
    ptDetail += ' The provider is not configured.';
  }

  let ageDetail = 'Domain-age lookup is unavailable.';
  if (ageStatus === 'unavailable' && src.domain_age_raw_ip) {
    ageDetail = 'Domain-age lookup is not applicable to raw IP addresses.';
  } else if (ageStatus === 'unavailable' && src.domain_age_missing_date) {
    ageDetail = 'RDAP record returned no domain registration date.';
  } else {
    ageDetail =
      {
        warning_found:
          `Registered ${ageDays} day(s) ago (newly created domain).` +
          (ageCached ? ' Cached RDAP result; no request was made for this scan.' : ''),
        completed: `Domain registered ${ageDays} day(s) ago via RDAP.`,
        cached: `Using cached RDAP registration data (${ageDays} day(s)); no request was made for this scan.`,
        not_run: 'Not run because external lookup consent was off.',
        timed_out: 'RDAP domain-age lookup timed out.',
        failed: 'RDAP domain-age lookup failed.',
      }[ageStatus] || 'Domain-age lookup is unavailable.';
  }

  const engines: EngineStatus[] = [
    {
      id: 'url_heuristics',
      name: 'URL Structure & Lookalike Checks',
      scope: 'local',
      status: heuristicsHit ? 'warning_found' : 'completed',
      detail: heuristicsHit
        ? 'Flagged structural or lookalike risk signals without visiting the URL.'
        : 'Analyzed link format, brand imitation, and scam keywords without visiting the URL.',
    },
    {
      id: 'blocklist',
      name: 'Local Threat Feed',
      scope: 'local',
      status: blStatus,
      detail:
        blStatus === 'warning_found'
          ? 'Matched in local phishing/malware blocklist.'
          : blStatus === 'completed'
            ? 'Checked against local phishing/malware blocklist.'
            : 'Local threat blocklist file is missing or unreadable.',
    },
    {
      id: 'safe_browsing',
      name: 'Google Safe Browsing',
      scope: 'external',
      status: gsbStatus,
      detail: gsbDetail,
    },
    {
      id: 'phishtank',
      name: 'PhishTank',
      scope: 'external',
      status: ptStatus,
      detail: ptDetail,
    },
    {
      id: 'domain_age',
      name: 'Domain Age / RDAP',
      scope: 'external',
      status: ageStatus,
      detail: ageDetail,
    },
  ];
  return coverageSummary(engines);
}

function inconclusiveDetails(
  kind: string,
  errors: string[],
  engines: EngineStatus[],
  urlResult?: Awaited<ReturnType<typeof analyzeUrl>>,
): [string, string, string[]] {
  const timedOut = engines.filter((e) => e.status === 'timed_out').map((e) => e.name);
  const unavailable = engines
    .filter((e) => e.status === 'unavailable')
    .map((e) => e.name);
  const failed = engines.filter((e) => e.status === 'failed').map((e) => e.name);
  const notRun = engines.filter((e) => e.status === 'not_run').map((e) => e.name);

  if (kind === 'URL') {
    const src = (urlResult?.source_statuses || {}) as Record<string, unknown>;
    const extTimedOut = (
      [
        ['safe_browsing', 'Google Safe Browsing'],
        ['phishtank', 'PhishTank'],
      ] as const
    )
      .filter(([k]) => src[k] === 'timed_out')
      .map(([, label]) => label);
    const extFailed = (
      [
        ['safe_browsing', 'Google Safe Browsing'],
        ['phishtank', 'PhishTank'],
      ] as const
    )
      .filter(([k]) => src[k] === 'failed')
      .map(([, label]) => label);

    if (extTimedOut.length && src.blocklist !== 'completed') {
      return [
        'ENGINE_TIMEOUT',
        `${extTimedOut.join(', ')} timed out and the local threat feed is unavailable.`,
        [
          'Try scanning the link again in a few moments.',
          'Do not open or enter credentials on this link until a threat feed completes.',
        ],
      ];
    }
    if (extFailed.length && src.blocklist !== 'completed') {
      return [
        'SCAN_ENGINE_ERROR',
        `${extFailed.join(', ')} failed or rate-limited and the local threat feed is unavailable.`,
        [
          'Wait briefly and retry, or check provider credentials and rate limits.',
          'Do not open or enter credentials on this link until a threat feed completes.',
        ],
      ];
    }
    const missing: string[] = [];
    const s = urlSources();
    if (!s.blocklist) missing.push('local threat list');
    if (!s.safe_browsing) missing.push('Google Safe Browsing API key');
    if (!s.phishtank) missing.push('PhishTank API key');
    const note =
      'Missing: ' +
      (missing.length ? missing.join(' and ') : 'a successful URL reputation check') +
      '.';
    return [
      'MISSING_THREAT_FEED',
      note,
      [
        'Optionally configure GSB_API_KEY or PHISHTANK_API_KEY for live URL reputation lookups.',
        'Do not visit or trust this URL based on heuristic checks alone.',
      ],
    ];
  }

  if (timedOut.length) {
    return [
      'ENGINE_TIMEOUT',
      `Timed out: ${timedOut.join(', ')} did not finish in time.`,
      [
        'Retry the scan after the scanner is available.',
        'Do not open or execute this file until the timed-out engine completes.',
      ],
    ];
  }
  if (failed.length || errors.length) {
    return [
      'SCAN_ENGINE_ERROR',
      `Engine error in ${failed.length ? failed.join(', ') : 'scanner'}. Please try again.`,
      [
        'Check scan diagnostics on /api/health.',
        'Treat the file as untrusted until a clean, complete scan finishes.',
      ],
    ];
  }
  const deepNotRun = engines
    .filter((e) => (e.id === 'yara' || e.id === 'apk_permissions') && e.status === 'not_run')
    .map((e) => e.name);
  if (deepNotRun.length) {
    return [
      'ARCHIVE_SAFETY_LIMIT',
      `Deep scanning (${deepNotRun.join(', ')}) was skipped because bounded archive safety limits were exceeded.`,
      [
        'Review the bounded archive warnings; do not extract or run this archive automatically.',
        'Treat containers exceeding safe size, ratio, or entry-count limits as untrusted.',
      ],
    ];
  }
  const fallbackList = unavailable.length
    ? unavailable
    : notRun.length
      ? notRun
      : ['a completed malware check'];
  return [
    'ENGINE_UNAVAILABLE',
    `Missing: ${fallbackList.join(', ')}.`,
    [
      'Treat the item as untrusted; a completed limited ruleset still cannot prove safety.',
    ],
  ];
}

function decide(
  indicators: Indicator[],
  errors: string[],
  engineReady: boolean,
  kind: string,
  engines: EngineStatus[],
  urlResult?: Awaited<ReturnType<typeof analyzeUrl>>,
): [string, string, number | null, string | null, string | null, string[]] {
  const risk = computeRisk(indicators);
  const partial = engines.some(
    (e) => !['completed', 'warning_found', 'cached'].includes(e.status),
  );

  if (indicators.some((i) => BAD_TYPES.has(i.type))) {
    return [
      'threat_detected',
      risk.level,
      risk.score,
      null,
      null,
      [
        'Do not open, install, or visit this item.',
        'Delete or quarantine it and warn anyone who sent it if they may be compromised.',
      ],
    ];
  }
  if (indicators.length > 0 && kind !== 'URL') {
    const [reason, note, nextActions] = inconclusiveDetails(
      kind,
      errors,
      engines,
      urlResult,
    );
    return [
      'warnings_found',
      risk.level,
      risk.score,
      `Warning signs found (${note}) Do not treat this item as safe.`,
      reason,
      nextActions,
    ];
  }
  if (indicators.length > 0 && kind === 'URL') {
    if (engineReady) {
      return [
        'warnings_found',
        risk.level,
        risk.score,
        'Warning signs found across URL structure and local threat-feed checks. Do not trust this link.',
        null,
        [
          'Do not open, sign in, or enter personal information on this link.',
          'Verify the destination domain independently before interacting.',
        ],
      ];
    }
    const [reason, note, nextActions] = inconclusiveDetails(
      kind,
      errors,
      engines,
      urlResult,
    );
    return [
      'inconclusive',
      risk.level,
      risk.score,
      `Warning signs found, but reputation feeds did not run (${note})`,
      reason,
      nextActions,
    ];
  }
  if (engineReady) {
    let note: string | null = null;
    let nextActions: string[];
    if (partial) {
      const unavailable = engines
        .filter((e) => !['completed', 'warning_found', 'cached'].includes(e.status))
        .map((e) => e.name);
      note = `Partial scan: ${unavailable.join(', ')} did not run. 'No threat detected' does not prove this item is safe.`;
      nextActions = [
        'Review the scan coverage panel to see which checks were skipped or unavailable.',
        'Treat unknown items cautiously; no single check guarantees safety.',
      ];
    } else {
      nextActions = [
        'Open items only from trusted sources; NexGuard checks do not replace device security software.',
      ];
    }
    return ['no_detection', risk.level, risk.score, note, null, nextActions];
  }
  if (errors.length > 0 && indicators.length === 0 && kind !== 'URL') {
    const [reason, note, nextActions] = inconclusiveDetails(
      kind,
      errors,
      engines,
      urlResult,
    );
    return ['scan_error', 'UNDETERMINED', null, note, reason, nextActions];
  }
  const [reason, note, nextActions] = inconclusiveDetails(
    kind,
    errors,
    engines,
    urlResult,
  );
  return ['inconclusive', 'UNDETERMINED', null, note, reason, nextActions];
}

// ---------- Complaints Guidance & Draft ----------

const COMPLAINT_GUIDANCE: Record<
  string,
  {
    label: string;
    evidence_checklist: string[];
    official_channels: Array<{ name: string; url: string; note: string }>;
  }
> = {
  fake_website: {
    label: 'Fake or suspicious website / phishing link',
    evidence_checklist: [
      'Exact suspicious URL, SMS/email text containing the link, and timestamp (without clicking or entering credentials).',
      'Screenshots of the webpage, sender address, or fake login prompt saved locally on your device.',
      'NexGuard scan ID and engine findings if you scanned the link or QR code.',
      'Bank or card block confirmation reference if you interacted with the page (do not share passwords, PINs, or OTPs).',
    ],
    official_channels: [
      {
        name: 'National Cybercrime Reporting Portal (India)',
        url: 'https://cybercrime.gov.in/',
        note: "Select 'Report Cyber Crime' -> Financial/Phishing; verify OTP/identity directly on cybercrime.gov.in.",
      },
      {
        name: 'National Cyber Helpline 1930 / Bank Fraud Desk',
        url: '',
        note: 'If money left an account or card, call your bank and helpline 1930 promptly; outside India use your national CERT or local police portal.',
      },
    ],
  },
  fake_app: {
    label: 'Fake or harmful app / APK',
    evidence_checklist: [
      'Where and how the app or .apk file was shared (chat link, fake store page, SMS, or ad).',
      'App name, Android package name, SHA-256 hash, or certificate fingerprint if scanned with NexGuard.',
      'Screenshots of permission prompts, fake branding, or messages urging installation.',
      'Keep a backup of the installer hash rather than running it (delete/uninstall only after saving evidence if an authority asks).',
    ],
    official_channels: [
      {
        name: 'National Cybercrime Reporting Portal (India)',
        url: 'https://cybercrime.gov.in/',
        note: 'Attach saved screenshots and the APK hash directly on the official portal.',
      },
      {
        name: 'App Store Abuse Report & Helpline 1930',
        url: '',
        note: 'If payment or banking access was compromised, notify your bank immediately and report via 1930 or your local cyber authority.',
      },
    ],
  },
  call_or_message: {
    label: 'Fraudulent call, SMS, messaging account, or social profile',
    evidence_checklist: [
      'Caller phone number(s), SMS sender ID/text, messaging handle, or social profile link.',
      'Exact date, time, and summary of requests made (e.g., KYC update, remote-access app, or urgent transfer).',
      'Call-log and chat screenshots saved locally (crop or redact unrelated personal details).',
      'Any fake links or QR codes sent inside the message.',
    ],
    official_channels: [
      {
        name: 'National Cybercrime Reporting Portal (India)',
        url: 'https://cybercrime.gov.in/',
        note: 'Report under Suspect / Unsolicited Communication or Social Media Fraud after logging in directly on the portal.',
      },
      {
        name: 'Chakshu / Sanchar Saathi (Suspected Fraud Comms) & Platform Report',
        url: 'https://sancharsaathi.gov.in/',
        note: 'Report suspected fraud calls/SMS to telecom portals (such as Chakshu in India) or in-app abuse reporting; call 1930 if funds were lost.',
      },
    ],
  },
  payment_fraud: {
    label: 'Payment request or transaction fraud (UPI, card, bank)',
    evidence_checklist: [
      'Transaction reference / UTR number, exact amount, currency, date, and time from your bank statement.',
      'Recipient UPI ID, merchant name, phone number, or masked destination reference (never include your PIN, OTP, CVV, or full card number).',
      'Screenshots of the payment request, QR code, invoice, or conversation leading to the transfer.',
      'Complaint or dispute ticket number issued by your bank, card issuer, or payment app.',
    ],
    official_channels: [
      {
        name: 'National Cyber Helpline 1930 & Cybercrime Portal',
        url: 'https://cybercrime.gov.in/',
        note: 'Report financial fraud at cybercrime.gov.in or call 1930 promptly; notify your bank/payment provider dispute desk immediately.',
      },
      {
        name: 'Bank / Payment App Grievance & Card Chargeback Desk',
        url: '',
        note: "File an unauthorized or scam transaction dispute using your bank's official app or branch channel.",
      },
    ],
  },
  impersonation: {
    label: 'Brand, bank, government, or person impersonation',
    evidence_checklist: [
      'Impersonated organization/person name alongside the fake handle, domain, phone number, or profile URL.',
      'Screenshots of fake ID cards, forged notices, spoofed emails, or cloned social profiles.',
      'NexGuard URL or QR scan findings if a lookalike domain or QR payload was checked.',
      'Timeline of contact and any payment or data requests made by the impersonator.',
    ],
    official_channels: [
      {
        name: 'National Cybercrime Reporting Portal (India)',
        url: 'https://cybercrime.gov.in/',
        note: 'Submit identity theft or impersonation details directly on the official portal with your saved screenshots.',
      },
      {
        name: 'Affected Brand / Bank Official Support & Helpline 1930',
        url: '',
        note: 'Alert the impersonated institution through its verified website/number so they can warn customers or issue takedowns.',
      },
    ],
  },
  other: {
    label: 'Other suspected cyber incident',
    evidence_checklist: [
      'Chronological timeline with dates, times, accounts, and identifiers involved.',
      'Screenshots, message exports, or NexGuard scan IDs/SHA-256 hashes saved locally.',
      'Any financial reference numbers without entering passwords, PINs, OTPs, CVVs, or full card numbers.',
    ],
    official_channels: [
      {
        name: 'National Cybercrime Reporting Portal (India)',
        url: 'https://cybercrime.gov.in/',
        note: 'Review and submit directly via your national cybercrime portal or local law enforcement.',
      },
    ],
  },
};

function buildScanFacts(
  scanId: string,
  userId: number | null,
): Record<string, unknown> | null {
  if (!scanId || userId === null) return null;
  const row = db.getScan(scanId, userId);
  if (!row) return null;
  let meta: Record<string, unknown> = {};
  if (row.meta_json) {
    try {
      meta = JSON.parse(row.meta_json) || {};
    } catch {
      meta = {};
    }
  }
  let indicators: Indicator[] = [];
  try {
    indicators = JSON.parse(row.indicators_json || '[]') as Indicator[];
  } catch {
    indicators = [];
  }
  const cov = (meta.coverage as CoverageSummary) || null;
  return {
    scan_id: row.scan_id,
    target_type: row.target_type,
    target_name: row.target_name,
    sha256: row.sha256,
    status: row.status,
    risk_level: row.risk_level,
    scanned_at: row.created_at,
    partial_result: Boolean(meta.partial_result),
    coverage_summary: cov
      ? `${cov.completed}/${cov.total} checks completed`
      : 'Recorded',
    findings: indicators.slice(0, 6).map((i) => ({
      severity: i.severity || 'info',
      title: i.title || 'Signal noted',
    })),
  };
}

function rowScanFacts(row: ComplaintRecord): Record<string, unknown> | null {
  if (!row.scan_facts_json) return null;
  try {
    return JSON.parse(row.scan_facts_json) as Record<string, unknown>;
  } catch {
    return null;
  }
}

function buildComplaintDraft(row: ComplaintRecord): string {
  const guidance = COMPLAINT_GUIDANCE[row.category] || COMPLAINT_GUIDANCE.other;
  const scanFacts = rowScanFacts(row);
  const lines = [
    'CYBER INCIDENT REPORT — USER-EDITABLE DRAFT',
    'Prepared for your review before independent submission. NexGuard does NOT submit complaints, verify user claims, or promise specific outcomes.',
    '',
    '================================================================',
    'SECTION 1: USER-PROVIDED CLAIMS (Not independently verified by NexGuard)',
    '================================================================',
    `Incident category: ${guidance.label}`,
    `Incident date: ${row.incident_date || 'Not provided'}`,
    `Suspected website / app / phone / account / payment identifier: ${row.suspect_identifier}`,
    `Reported financial loss (if any): ${row.loss_amount || 'Not provided'}`,
    '',
    'User description:',
    row.description,
    '',
    'User evidence notes:',
    row.evidence_notes || 'None provided',
    '',
    '================================================================',
    'SECTION 2: NEXGUARD STATIC / REPUTATION SCAN FACTS (Automated record)',
    '================================================================',
  ];

  if (scanFacts) {
    lines.push(
      `Scan ID: ${scanFacts.scan_id || ''}`,
      `Target type: ${scanFacts.target_type || ''}`,
      `Target label: ${scanFacts.target_name || ''}`,
      `SHA-256 (if file/APK): ${scanFacts.sha256 || 'Not applicable'}`,
      `Scan status: ${scanFacts.status || ''}`,
      `Risk level: ${scanFacts.risk_level || ''}`,
      `Check coverage: ${scanFacts.coverage_summary || ''}`,
      `Scanned at (UTC): ${scanFacts.scanned_at || ''}`,
    );
    const findings = (scanFacts.findings as Array<{ severity?: string; title?: string }>) || [];
    if (findings.length) {
      lines.push('Observed static/reputation signals:');
      for (const item of findings) {
        lines.push(`  - [${String(item.severity || 'info').toUpperCase()}] ${item.title || ''}`);
      }
    } else {
      lines.push(
        "Observed static/reputation signals: None recorded in completed checks (note: 'no detection' does not prove safety).",
      );
    }
  } else {
    lines.push(
      'No NexGuard scan record was linked to this draft.',
      'NexGuard has NOT independently checked the suspected URL, app, caller, account, or transaction details listed in Section 1.',
    );
  }

  lines.push(
    '',
    '================================================================',
    'SECTION 3: EVIDENCE CHECKLIST & SELF-SUBMISSION REMINDERS',
    '================================================================',
    'Prepare these items on your own device before opening the official portal:',
  );
  for (const item of guidance.evidence_checklist) {
    lines.push(`  [ ] ${item}`);
  }
  lines.push('', 'Official reporting handoff (user-initiated):');
  for (const ch of guidance.official_channels) {
    const urlPart = ch.url ? ` (${ch.url})` : '';
    lines.push(`  - ${ch.name}${urlPart}: ${ch.note}`);
  }
  lines.push(
    '  - Outside India: submit directly via your local police cyber unit or national CERT reporting channel.',
    '  - Review and edit every line above, complete login, identity verification, and any official portal OTP entry directly on the government site, attach your local evidence files there, and keep your portal acknowledgment ID.',
    '  - Reminder: Never enter passwords, card/UPI PINs, OTPs, CVVs, or full card numbers into NexGuard.',
  );
  return lines.join('\n');
}

function publicComplaint(row: ComplaintRecord, includeDraft = true) {
  const events = db.complaintEvents(row.id);
  const guidance = COMPLAINT_GUIDANCE[row.category] || COMPLAINT_GUIDANCE.other;
  const scanFacts = rowScanFacts(row);
  const result: Record<string, unknown> = {
    reference: row.complaint_ref,
    category: row.category,
    category_label: guidance.label,
    status: row.status,
    status_note: row.status_note || '',
    created_at: row.created_at,
    updated_at: row.updated_at,
    user_claims: {
      incident_date: row.incident_date || '',
      suspect_identifier: row.suspect_identifier,
      description: row.description,
      loss_amount: row.loss_amount || '',
      evidence_notes: row.evidence_notes || '',
    },
    scan_facts: scanFacts,
    guidance: {
      evidence_checklist: guidance.evidence_checklist,
      official_channels: guidance.official_channels,
    },
    timeline: events.map((e) => ({
      status: e.status,
      note: e.note,
      created_at: e.created_at,
    })),
  };
  if (includeDraft) {
    result.draft = row.draft_text || buildComplaintDraft(row);
  }
  return result;
}

// ---------- URL Validation & Pipeline ----------

function validUrlHostname(host: string): boolean {
  if (!host || host.length > 253 || !/^[A-Za-z0-9.-]+$/.test(host)) return false;
  if (net.isIPv4(host)) return true;
  const labels = host.split('.');
  if (labels.length < 2) return false;
  if (!/^[A-Za-z]{2,63}$/.test(labels[labels.length - 1])) return false;
  return labels.every(
    (label) =>
      label.length >= 1 &&
      label.length <= 63 &&
      /^[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?$/.test(label),
  );
}

function validateAndNormalizeUrl(
  rawUrl: unknown,
): { url?: string; host?: string; normal?: string; errorMsg?: string; nextAction?: string } {
  if (typeof rawUrl !== 'string') {
    return {
      errorMsg:
        'That does not look like one complete website address. Paste only one link, for example https://example.com',
      nextAction: 'Provide one complete http:// or https:// website address.',
    };
  }
  const url = rawUrl.trim();
  if (
    url.split('://').length - 1 > 1 ||
    /\s/.test(url) ||
    /[()[\]{}]/.test(url)
  ) {
    return {
      errorMsg:
        'That does not look like one complete website address. Paste only one link, for example https://example.com',
      nextAction: 'Ensure the link uses http:// or https:// with a valid domain or IPv4 address.',
    };
  }
  let u: URL;
  try {
    u = new URL(url);
  } catch {
    return {
      errorMsg:
        'That does not look like one complete website address. Paste only one link, for example https://example.com',
      nextAction: 'Ensure the link uses http:// or https:// with a valid domain or IPv4 address.',
    };
  }
  const scheme = u.protocol.replace(/:$/, '').toLowerCase();
  const host = u.hostname.toLowerCase();
  if (!url || url.length > 2048 || !['http', 'https'].includes(scheme) || !host || !validUrlHostname(host)) {
    return {
      errorMsg:
        'That does not look like one complete website address. Paste only one link, for example https://example.com',
      nextAction: 'Ensure the link uses http:// or https:// with a valid domain or IPv4 address.',
    };
  }
  if (u.pathname.includes('@') || u.search.includes('@') || u.hash.includes('@')) {
    return {
      errorMsg:
        'That does not look like one complete website address. Paste only one link, for example https://example.com',
      nextAction: 'Paste a clean URL without embedded @ characters in the path or query.',
    };
  }
  const cleanPath = u.pathname.replace(/\/+$/, '');
  const normal = `${scheme}://${u.host.toLowerCase()}${cleanPath}${u.search}`;
  return { url, host, normal };
}

function freshRow(
  key: string,
  hours: number,
  userId: number | null,
  blocklistMtime: number | null = null,
) {
  const row = db.findScan(key, userId);
  if (!row) return { row: null, exists: false };
  const createdMs = Date.parse(row.created_at);
  const ageH = Number.isNaN(createdMs) ? 1e9 : (Date.now() - createdMs) / 3600000;
  if (blocklistMtime !== null && (Number.isNaN(createdMs) || createdMs / 1000 < blocklistMtime)) {
    return { row: null, exists: true };
  }
  if (['inconclusive', 'scan_error'].includes(row.status) || ageH > hours) {
    return { row: null, exists: true };
  }
  return { row, exists: true };
}

function externalUrlCacheStale(row: NonNullable<ReturnType<typeof db.findScan>>): boolean {
  let meta: Record<string, unknown> = {};
  try {
    meta = row.meta_json ? JSON.parse(row.meta_json) : {};
  } catch {
    return true;
  }
  const ext = meta.external_lookups as Record<string, unknown> | undefined;
  if (!ext || typeof ext !== 'object') return true;
  const statuses = (ext.statuses || {}) as Record<string, string>;
  if (Object.values(statuses).some((v) => v === 'timed_out' || v === 'failed')) return true;
  if (
    ['safe_browsing', 'phishtank'].some((k) =>
      ['completed', 'warning_found'].includes(statuses[k]),
    )
  ) {
    const createdMs = Date.parse(row.created_at);
    if (Number.isNaN(createdMs) || (Date.now() - createdMs) / 1000 > 1800) return true;
  }
  const src = urlSources();
  const cachedCfg = (ext.configured || {}) as Record<string, unknown>;
  if (Boolean(cachedCfg.safe_browsing) !== Boolean(src.safe_browsing)) return true;
  if (Boolean(cachedCfg.phishtank) !== Boolean(src.phishtank)) return true;
  return false;
}

function withQrCoverage(payload: Record<string, unknown>, qrInfo: Record<string, unknown>) {
  payload.qr_info = qrInfo;
  const cov = payload.coverage as CoverageSummary | undefined;
  if (cov && Array.isArray(cov.engines)) {
    const qrEngine: EngineStatus = {
      id: 'qr_decoder',
      name: 'QR Decode & Content Classifier',
      scope: 'local',
      status: 'completed',
      detail:
        qrInfo.decode_source === 'camera_detector'
          ? 'Decoded QR content via browser camera detector without visiting any link.'
          : 'Decoded QR image locally without visiting or executing its payload.',
    };
    const nextCov = coverageSummary([qrEngine, ...cov.engines]);
    payload.coverage = nextCov;
    payload.partial_result = nextCov.partial;
  }
  return payload;
}

async function runUrlPipeline(
  rawUrl: unknown,
  userId: number | null,
  res: Response,
  qrInfo?: Record<string, unknown>,
  allowExternalLookups = false,
) {
  const consented = allowExternalLookups === true;
  const parsed = validateAndNormalizeUrl(rawUrl);
  if (parsed.errorMsg || !parsed.url || !parsed.host || !parsed.normal) {
    return errJson(res, parsed.errorMsg || 'Invalid URL.', 400, {
      error_code: 'INVALID_URL',
      next_action: parsed.nextAction,
    });
  }

  const ownerKey = userId !== null ? String(userId) : 'guest';
  const scanKind = qrInfo ? 'qr' : 'u';
  const key =
    ownerKey +
    ':' +
    scanKind +
    ':' +
    crypto.createHash('sha256').update(parsed.normal).digest('hex') +
    (consented ? ':external' : ':local');

  const bl = blocklistStatus();
  let { row, exists } = freshRow(key, URL_CACHE_HOURS, userId, bl.mtime);
  if (row && consented && externalUrlCacheStale(row)) {
    row = null;
  }
  if (row) {
    db.touchScan(key, userId);
    const updatedRow = db.findScan(key, userId)!;
    const payload = db.publicScan(updatedRow, true);
    if (qrInfo) withQrCoverage(payload, qrInfo);
    return res.json(payload);
  }

  const diagId = newDiagnosticsId();
  const r = await analyzeUrl(parsed.url, consented);
  const errors = r.error ? [r.error] : [];
  const coverage = urlCoverage(r);
  const [status, level, score, note, reason, nextActions] = decide(
    r.indicators,
    errors,
    r.ran,
    'URL',
    coverage.engines,
    r,
  );
  const risk = computeRisk(r.indicators);
  const whyBreakdown = buildWhyBreakdown(r.indicators, risk);
  const pipelineSteps: PipelineStep[] = [...r.pipeline_steps];

  pipelineSteps.push({
    id: 'model_prediction',
    name: 'Model prediction',
    status: risk.score > 0 ? 'warning_found' : 'completed',
    summary: `Heuristic risk model scored ${risk.score}/100 (${risk.level}).`,
  });

  const verdictStatus =
    status === 'threat_detected' || r.indicators.length > 0
      ? 'warning_found'
      : reason === 'ENGINE_TIMEOUT'
        ? 'timed_out'
        : reason === 'SCAN_ENGINE_ERROR'
          ? 'failed'
          : status === 'inconclusive'
            ? 'unavailable'
            : 'completed';

  pipelineSteps.push({
    id: 'final_verdict',
    name: 'Final verdict',
    status: verdictStatus,
    summary:
      `Verdict: ${status.replace(/_/g, ' ')} (${level}).` + (note ? ` ${note}` : ''),
  });

  const meta: Record<string, unknown> = {
    diagnostics_id: diagId,
    inconclusive_reason: reason,
    next_actions: nextActions,
    partial_result: coverage.partial,
    coverage,
    pipeline_steps: pipelineSteps,
    why_breakdown: whyBreakdown,
    external_lookups: r.external_lookups,
  };
  if (qrInfo) {
    meta.qr_info = {
      content_type: qrInfo.content_type,
      content_label: qrInfo.content_label,
      safe_display: '',
      is_url: true,
      decode_source: qrInfo.decode_source,
      code_count: 1,
    };
  }

  const savedRow = exists
    ? db.updateScan(
        key,
        parsed.host.slice(0, 200),
        null,
        status,
        level,
        score,
        note,
        r.indicators,
        userId,
        meta,
      )!
    : db.saveScan(
        key,
        qrInfo ? 'QR' : 'URL',
        parsed.host.slice(0, 200),
        null,
        null,
        status,
        level,
        score,
        note,
        r.indicators,
        userId,
        meta,
      );

  const payload = db.publicScan(savedRow);
  if (qrInfo) withQrCoverage(payload, qrInfo);
  return res.json(payload);
}

// ---------- Express App Setup ----------

const app = express();
app.set('trust proxy', 1);

app.use((_req: Request, res: Response, next: NextFunction) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'no-referrer');
  next();
});

const ALLOWED_ORIGIN = (process.env.ALLOWED_ORIGIN || '').trim().replace(/\/+$/, '');
if (ALLOWED_ORIGIN) {
  app.use((req: Request, res: Response, next: NextFunction) => {
    if (req.headers.origin === ALLOWED_ORIGIN) {
      res.setHeader('Access-Control-Allow-Origin', ALLOWED_ORIGIN);
      res.setHeader('Access-Control-Allow-Credentials', 'true');
      res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PATCH, DELETE, OPTIONS');
      res.setHeader(
        'Access-Control-Allow-Headers',
        'Content-Type, X-Admin-Token, X-NexGuard-Filename, X-NexGuard-File-Consent',
      );
      res.setHeader('Vary', 'Origin');
    }
    if (req.method === 'OPTIONS') return res.sendStatus(204);
    next();
  });
}

app.use(express.json({ limit: '1mb' }));

// Rate limits matching NexGuard Backend
app.use('/api/', (req: Request, res: Response, next: NextFunction) => {
  const ip = req.ip || 'unknown';
  if (req.path.startsWith('/scan/')) {
    if (db.rateLimitExceeded('scan_ip', ip, 30, 60)) {
      return errJson(res, 'Too many requests, wait a minute.', 429, {
        error_code: 'RATE_LIMITED',
      });
    }
  } else if (
    ['/login', '/auth/login', '/register', '/auth/register', '/forgot-password', '/reset-password', '/verify-reset-code'].includes(
      req.path,
    )
  ) {
    if (db.rateLimitExceeded('auth_ip', ip, 15, 60)) {
      return errJson(res, 'Too many authentication attempts, wait a minute.', 429, {
        error_code: 'AUTH_RATE_LIMITED',
      });
    }
  }
  next();
});

// Dynamic /config.js (served before static middleware)
app.get('/config.js', (_req: Request, res: Response) => {
  const caps = JSON.stringify(backendCapabilities());
  res.setHeader('Content-Type', 'application/javascript; charset=utf-8');
  res.setHeader('Cache-Control', 'no-store');
  res.send(
    `window.NEXGUARD_API = location.origin;\nwindow.NEXGUARD_CAPABILITIES = ${caps};`,
  );
});

app.get('/api/health', (_req: Request, res: Response) => {
  const mail = emailProviderSettings();
  const hashCfg = hashRepConfigured();
  res.json({
    status: 'ok',
    scanPolicyVersion: 3,
    authPolicyVersion: 3,
    capabilities: backendCapabilities(),
    engines: {
      yara: YARA_AVAILABLE,
      circl_hashlookup: hashCfg.circl_hashlookup,
      malwarebazaar: hashCfg.malwarebazaar,
      apk_permissions: APK_AVAILABLE,
      qr_decoder: true,
    },
    mail: {
      configured: mail.configured,
      provider: mail.provider,
      user: mail.sender,
      host: null,
      port: null,
    },
    details: {
      yara_error: YARA_AVAILABLE ? null : 'YARA rules are unavailable.',
      url_sources: urlSources(),
    },
  });
});

app.get('/api/providers', (_req: Request, res: Response) => {
  const urlSrc = urlSources();
  const hashCfg = hashRepConfigured();
  const caps = backendCapabilities();
  res.json({
    providers: [
      {
        id: 'circl_hashlookup',
        configured: Boolean(hashCfg.circl_hashlookup),
        dataSent: 'sha256_only',
        limit: 'Hash lookup only; consent required.',
      },
      {
        id: 'malwarebazaar',
        configured: Boolean(hashCfg.malwarebazaar),
        dataSent: 'sha256_only',
        limit: 'Hash lookup only; consent required.',
      },
      {
        id: 'safe_browsing',
        configured: Boolean(urlSrc.safe_browsing),
        dataSent: 'url',
        limit: 'URL reputation lookup; consent required.',
      },
      {
        id: 'phishtank',
        configured: Boolean(urlSrc.phishtank),
        dataSent: 'url',
        limit: 'URL reputation lookup; consent required.',
      },
      {
        id: 'rdap',
        configured: true,
        dataSent: 'domain',
        limit: 'Domain registration metadata; consent required.',
      },
      {
        id: 'local_blocklist',
        configured: Boolean(urlSrc.blocklist),
        dataSent: 'none',
        limit: 'Local feed only; no provider request.',
      },
      {
        id: 'metadefender',
        configured: metadefenderConfigured(),
        dataSent: 'file_with_consent',
        limit: 'Up to 4 MB on hosted deployments; separate file-sharing consent required.',
      },
      {
        id: 'virustotal',
        configured: false,
        dataSent: 'none',
        limit: 'Not integrated; no VirusTotal data is requested.',
      },
    ],
    binaryUploads: {
      enabled: Boolean(caps.fileScan),
      maxUploadMb: caps.maxUploadMb,
    },
  });
});

// ---------- File & APK Upload Scanning ----------

const upload = multer({
  dest: TMP_UPLOAD_DIR,
  limits: { fileSize: MAX_MB * 1024 * 1024 + 256 * 1024 },
});

function handleUploadMiddleware(req: Request, res: Response, next: NextFunction) {
  upload.single('file')(req, res, (err: unknown) => {
    if (err && typeof err === 'object' && 'code' in err && err.code === 'LIMIT_FILE_SIZE') {
      return errJson(res, `This file is too large. The limit is ${MAX_MB} MB.`, 413, {
        error_code: 'FILE_TOO_LARGE',
        next_action: `Choose a file of ${MAX_MB} MB or smaller.`,
      });
    }
    if (err) {
      return errJson(res, 'File upload failed.', 400, { error_code: 'UPLOAD_FAILED' });
    }
    next();
  });
}

async function scanUpload(kind: 'FILE' | 'APK', req: Request, res: Response) {
  const file = req.file;
  const cleanup = () => {
    if (file?.path && fs.existsSync(file.path)) {
      try {
        fs.unlinkSync(file.path);
      } catch {
        // ignore cleanup failure
      }
    }
  };

  if (!file || !file.originalname) {
    cleanup();
    return errJson(res, 'No file was sent.', 400, {
      error_code: 'NO_FILE_SENT',
      next_action: 'Choose a file and try again.',
    });
  }

  const name = path.basename(file.originalname).slice(0, 200);
  if (!name.replace(/^[ .\t\r\n]+|[ .\t\r\n]+$/g, '')) {
    cleanup();
    return errJson(res, 'Please choose a valid filename.', 400, {
      error_code: 'INVALID_FILENAME',
      next_action: 'Rename the file with standard letters or numbers.',
    });
  }

  const ext = path.extname(name).replace(/^\./, '').toLowerCase();
  if (!ALLOWED_EXT.has(ext)) {
    cleanup();
    return errJson(res, 'This file type is not supported.', 400, {
      error_code: 'UNSUPPORTED_FILE_TYPE',
      next_action: 'Upload a supported document, archive, executable, or APK file.',
    });
  }
  if (kind === 'APK' && ext !== 'apk') {
    cleanup();
    return errJson(res, 'Please send a file with an .apk extension.', 400, {
      error_code: 'INVALID_APK_EXTENSION',
      next_action: 'Select a genuine .apk Android package file.',
    });
  }

  const allowExternal =
    String(req.body?.allow_external_lookups || '')
      .trim()
      .toLowerCase() === 'true';

  if (activeUploadScan) {
    cleanup();
    return errJson(res, 'Another scan is running. Please try again in a moment.', 429, {
      error_code: 'SCAN_BUSY',
      next_action: 'Wait a few seconds for the active scan to finish.',
    });
  }

  activeUploadScan = true;
  try {
    const fileSize = fs.statSync(file.path).size;
    if (fileSize === 0) {
      return errJson(res, 'The uploaded file is empty.', 400, {
        error_code: 'EMPTY_FILE',
        next_action: 'Choose a non-empty file to scan.',
      });
    }
    if (fileSize > MAX_MB * 1024 * 1024) {
      return errJson(res, `This file is too large. The limit is ${MAX_MB} MB.`, 413, {
        error_code: 'FILE_TOO_LARGE',
        next_action: `Choose a file of ${MAX_MB} MB or smaller.`,
      });
    }

    const sha = getSha256(file.path);
    const userId = getSessionUserId(req);
    const ownerKey = userId !== null ? String(userId) : 'guest';
    const hasDoubleExt = DOC_THEN_PROGRAM.test(name);
    const key = `${ownerKey}:f:${kind}:${ext}:de${hasDoubleExt ? 1 : 0}:${sha}:${allowExternal ? 'external' : 'local'}:cloud0`;
    const cacheHours = allowExternal ? FILE_EXTERNAL_CACHE_HOURS : FILE_CACHE_HOURS;
    const { row, exists } = freshRow(key, cacheHours, userId);

    if (row) {
      db.touchScan(key, userId);
      return res.json(db.publicScan(db.findScan(key, userId)!, true));
    }

    const diagId = newDiagnosticsId();
    const filePart = analyzeFile(file.path, name, sha);
    const stopDeep = Boolean(filePart.archive.stop_deep_scan);
    const yar = stopDeep
      ? { indicators: [] as Indicator[], error: null, ran: false, engine_status: 'not_run' }
      : yaraScan(file.path);
    const apkPart =
      kind === 'APK'
        ? stopDeep
          ? { indicators: [] as Indicator[], metadata: null, error: null, engine_status: 'not_run' }
          : apkAnalyze(file.path)
        : null;

    const indicators: Indicator[] = [
      ...filePart.indicators,
      ...yar.indicators,
      ...(apkPart?.indicators || []),
    ];
    const errors = [filePart.error, yar.error, apkPart?.error].filter(
      (e): e is string => Boolean(e),
    );

    const fileStructWarn = filePart.indicators.some((i) => i.type === 'extension_mismatch');
    const yaraStatus =
      yar.indicators.length > 0
        ? 'warning_found'
        : yar.engine_status || (yar.ran ? 'completed' : 'unavailable');

    const engines: EngineStatus[] = [
      {
        id: 'file_structure',
        name: 'File Structure & Hash',
        scope: 'local',
        status: fileStructWarn ? 'warning_found' : 'completed',
        detail: fileStructWarn
          ? 'Flagged extension mismatch or disguised file header.'
          : 'Checked SHA-256 fingerprint, magic bytes, and double extensions.',
      },
      {
        id: 'yara',
        name: 'YARA Pattern Rules',
        scope: 'local',
        status: yaraStatus,
        detail:
          yar.error ||
          (yaraStatus === 'not_run'
            ? 'Skipped because bounded archive safety limits were exceeded.'
            : yaraStatus === 'warning_found'
              ? 'Matched custom YARA pattern rule(s).'
              : yar.ran
                ? 'Ran the configured custom YARA rules; this limited ruleset cannot prove a file is safe.'
                : 'YARA rules are unavailable.'),
      },
    ];

    if (filePart.archive.status !== 'not_applicable') {
      engines.push({
        id: 'archive_inspection',
        name: 'Bounded Archive Inspection',
        scope: 'local',
        status: filePart.archive.status,
        detail: filePart.archive.detail,
      });
    }
    if (filePart.macro.status !== 'not_applicable') {
      engines.push({
        id: 'office_macro',
        name: 'Office Macro Inspection',
        scope: 'local',
        status: filePart.macro.status,
        detail: filePart.macro.detail,
      });
    }

    if (kind === 'APK') {
      let apkStatus = 'completed';
      if (stopDeep) apkStatus = 'not_run';
      else if (apkPart?.error) apkStatus = 'failed';
      else if (apkPart?.indicators.length) apkStatus = 'warning_found';

      engines.push({
        id: 'apk_permissions',
        name: 'APK Manifest, Cert & Permissions',
        scope: 'local',
        status: apkStatus,
        detail:
          apkPart?.error ||
          (apkStatus === 'not_run'
            ? 'Skipped because bounded archive safety limits were exceeded.'
            : apkStatus === 'warning_found'
              ? 'Flagged sensitive permissions, debug settings, debug certificate, or exported providers.'
              : 'Read package metadata, signing cert fingerprint, exported components, and permissions statically. Does not prove app authenticity.'),
      });
    }

    const externalHash = await lookupSha256(sha, allowExternal);
    indicators.push(...externalHash.indicators);
    engines.push(...externalHash.engines);

    const mbStatus = externalHash.statuses.malwarebazaar;
    const ready =
      Boolean(yar.ran) || mbStatus === 'completed' || mbStatus === 'warning_found';

    const [status, level, score, note, reason, nextActions] = decide(
      indicators,
      errors,
      ready,
      kind,
      engines,
    );
    const coverage = coverageSummary(engines);
    const risk = computeRisk(indicators);
    const whyBreakdown = buildWhyBreakdown(indicators, risk);

    const meta: Record<string, unknown> = {
      diagnostics_id: diagId,
      inconclusive_reason: reason,
      next_actions: nextActions,
      partial_result: coverage.partial,
      coverage,
      why_breakdown: whyBreakdown,
      external_lookups: externalHash,
    };
    if (kind === 'APK' && apkPart?.metadata) {
      meta.apk_info = apkPart.metadata;
    }

    const saved = exists
      ? db.updateScan(
          key,
          name,
          fileSize,
          status,
          level,
          score,
          note,
          indicators,
          userId,
          meta,
        )!
      : db.saveScan(
          key,
          kind,
          name,
          fileSize,
          sha,
          status,
          level,
          score,
          note,
          indicators,
          userId,
          meta,
        );
    return res.json(db.publicScan(saved));
  } finally {
    activeUploadScan = false;
    cleanup();
  }
}

app.post('/api/scan/file', handleUploadMiddleware, (req, res) =>
  scanUpload('FILE', req, res),
);
app.post('/api/scan/apk', handleUploadMiddleware, (req, res) =>
  scanUpload('APK', req, res),
);

app.post('/api/scan/url', async (req: Request, res: Response) => {
  const data = (req.body && typeof req.body === 'object' ? req.body : {}) as Record<
    string,
    unknown
  >;
  await runUrlPipeline(
    data.url ?? '',
    getSessionUserId(req),
    res,
    undefined,
    data.allow_external_lookups === true,
  );
});

app.post('/api/scan/qr', async (req: Request, res: Response) => {
  const diagId = newDiagnosticsId();
  const data = (req.body && typeof req.body === 'object' ? req.body : {}) as Record<
    string,
    unknown
  >;
  if (typeof data.content !== 'string' || !data.content.trim()) {
    return errJson(res, 'Send a QR image file or decoded QR content.', 400, {
      error_code: 'NO_QR_INPUT',
      next_action: 'Upload a QR code image or scan one with your camera.',
      diagnostics_id: diagId,
    });
  }

  const rawContent = data.content.trim().slice(0, 2048);
  const decodeSource =
    data.source === 'browser_image' || data.source === 'browser_camera'
      ? data.source
      : 'camera_detector';
  const allowExternal = data.allow_external_lookups === true;

  const classified = classifyQrContent(rawContent);
  const qrInfo: Record<string, unknown> = {
    decoded_content: rawContent,
    content_type: classified.content_type,
    content_label: classified.label,
    safe_display: classified.safe_display,
    is_url: classified.is_url,
    decode_source: decodeSource,
    code_count: 1,
  };

  if (!classified.is_url) {
    const nonUrlCoverage = coverageSummary([
      {
        id: 'qr_decoder',
        name: 'QR Decode & Content Classifier',
        scope: 'local',
        status: 'completed',
        detail: `Decoded QR content safely as '${classified.label}' without opening or executing it.`,
      },
      {
        id: 'url_pipeline',
        name: 'URL & Threat-Feed Checks',
        scope: 'local',
        status: 'not_run',
        detail: 'Not run because this QR code does not contain a web URL.',
      },
    ]);
    const nextActions = [
      'Inspect the decoded content above carefully before acting on it.',
      'Do not connect to unknown Wi-Fi networks or run unfamiliar URI schemes from QR codes.',
    ];
    const userId = getSessionUserId(req);
    const ownerKey = userId !== null ? String(userId) : 'guest';
    const saved = db.saveScan(
      `${ownerKey}:qr-content:${crypto.randomUUID()}`,
      'QR',
      classified.label,
      null,
      null,
      'qr_non_url',
      'UNDETERMINED',
      null,
      `Decoded QR content is '${classified.label}', not a web URL. It was not sent to the URL scanner.`,
      [],
      userId,
      {
        inconclusive_reason: 'QR_NON_URL_CONTENT',
        partial_result: true,
        coverage: nonUrlCoverage,
        next_actions: nextActions,
        qr_info: {
          content_type: classified.content_type,
          content_label: classified.label,
          safe_display: '',
          is_url: false,
          decode_source: decodeSource,
          code_count: 1,
        },
      },
    );
    const payload = db.publicScan(saved);
    payload.qr_info = qrInfo;
    payload.pipeline_steps = [];
    return res.json(payload);
  }

  return runUrlPipeline(
    classified.safe_display,
    getSessionUserId(req),
    res,
    qrInfo,
    allowExternal,
  );
});

// ---------- Scan History ----------

app.get('/api/scans', (req: Request, res: Response) => {
  db.deleteScanRowsOlderThan(90);
  const limit = Math.max(1, Math.min(Number(req.query.limit || 30) || 30, 100));
  const offset = Math.max(0, Number(req.query.offset || 0) || 0);
  const rows = db.listScans(getSessionUserId(req), limit + 1, offset);
  res.json({
    scans: rows.slice(0, limit).map((r) => db.publicScan(r)),
    has_more: rows.length > limit,
  });
});

app.delete('/api/scans', (req: Request, res: Response) => {
  const userId = getSessionUserId(req);
  if (userId === null) {
    return errJson(res, 'Please log in to keep history.', 401);
  }
  const deleted = db.deleteUserScans(userId);
  res.json({ message: 'Your scan history was deleted.', deleted });
});

app.get('/api/scans/:scanId', (req: Request, res: Response) => {
  const row = db.getScan(String(req.params.scanId), getSessionUserId(req));
  if (!row) {
    return errJson(res, 'Scan not found.', 404, { error_code: 'SCAN_NOT_FOUND' });
  }
  res.json(db.publicScan(row));
});

// ---------- Auth & Accounts ----------

function emailRateKey(email: string): string {
  return crypto.createHash('sha256').update(email.toLowerCase()).digest('hex');
}

function newOtp() {
  const code = String(crypto.randomInt(0, 1_000_000)).padStart(6, '0');
  const otpHash = crypto.createHash('sha256').update(code).digest('hex');
  const expiresAt = new Date(Date.now() + 10 * 60 * 1000)
    .toISOString()
    .replace(/\.\d{3}Z$/, '+00:00');
  return { code, otpHash, expiresAt };
}

async function handleRegister(req: Request, res: Response) {
  const data = (req.body || {}) as Record<string, unknown>;
  const [rawEmail, okEmail] = optStr(data, 'email');
  const [rawUsername, okUsername] = optStr(data, 'username');
  const password = data.password;
  const email = rawEmail.toLowerCase();
  const username = rawUsername.toLowerCase();

  if (
    !okEmail ||
    !okUsername ||
    rawEmail.includes('\x00') ||
    rawUsername.includes('\x00') ||
    !USERNAME_RE.test(rawUsername) ||
    RESERVED_USERNAMES.has(username) ||
    rawUsername.includes('@') ||
    typeof password !== 'string' ||
    password.includes('\x00') ||
    !EMAIL_RE.test(email) ||
    email.length > 254 ||
    password.length < 8 ||
    password.length > 256
  ) {
    return errJson(
      res,
      'Enter a valid username, email, and password between 8 and 256 characters.',
      400,
    );
  }

  const eKey = emailRateKey(email);
  if (db.rateLimitExceeded('registration_email', eKey, 3, 600)) {
    return errJson(res, 'Too many registration codes requested. Try again later.', 429, {
      error_code: 'AUTH_RATE_LIMITED',
    });
  }
  if (db.getUser(email)) {
    return errJson(
      res,
      'This Gmail is already registered. Please log in or reset your password.',
      409,
      { error_code: 'EMAIL_ALREADY_REGISTERED' },
    );
  }
  if (db.usernameTaken(username, email)) {
    return errJson(res, 'This username is already taken.', 409, {
      error_code: 'USERNAME_TAKEN',
    });
  }

  const mail = emailProviderSettings();
  const { code, otpHash, expiresAt } = newOtp();
  const pwHash = await bcrypt.hash(password, 10);
  const pendingId = db.createPendingRegistration(email, username, pwHash, otpHash, expiresAt);
  if (!mail.configured) {
    return res.json({
      message: `Outbound email is not configured in this workspace. Enter verification code ${code} to complete registration.`,
      code_sent: true,
      dev_otp: code,
    });
  }
  const sent = await sendEmail(
    email,
    'Your NexGuard registration code',
    `Your NexGuard registration code is ${code}. It expires in 10 minutes.\n\nIf you did not request this code, you can ignore this email.`,
  );
  if (!sent) {
    db.discardPendingRegistration(pendingId);
    return errJson(
      res,
      'We could not deliver the registration email, so no usable code was created. Check the address and try again later.',
      503,
      { error_code: 'EMAIL_DELIVERY_FAILED' },
    );
  }
  res.json({ message: REGISTRATION_MESSAGE, code_sent: true });
}

app.post('/api/register', handleRegister);
app.post('/api/auth/register', handleRegister);

async function handleRegisterResend(req: Request, res: Response) {
  const mail = emailProviderSettings();
  const data = (req.body || {}) as Record<string, unknown>;
  const [rawEmail, ok] = optStr(data, 'email');
  const email = ok && !rawEmail.includes('\x00') ? rawEmail.toLowerCase() : '';
  if (!EMAIL_RE.test(email) || email.length > 254) {
    return res.json({ message: REGISTRATION_MESSAGE });
  }
  if (db.rateLimitExceeded('registration_email', emailRateKey(email), 3, 600)) {
    return errJson(res, 'Too many registration codes requested. Try again later.', 429, {
      error_code: 'AUTH_RATE_LIMITED',
    });
  }
  if (db.getUser(email)) {
    return errJson(
      res,
      'This Gmail is already registered. Please log in or reset your password.',
      409,
      { error_code: 'EMAIL_ALREADY_REGISTERED' },
    );
  }
  const pending = db.pendingRegistration(email);
  if (!pending || pending.used) {
    return errJson(res, 'No pending registration was found. Start registration again.', 404, {
      error_code: 'PENDING_REGISTRATION_NOT_FOUND',
    });
  }
  const { code, otpHash, expiresAt } = newOtp();
  const pendingId = db.createPendingRegistration(
    email,
    pending.username,
    pending.password_hash,
    otpHash,
    expiresAt,
  );
  if (!mail.configured) {
    return res.json({
      message: `Outbound email is not configured in this workspace. Enter verification code ${code} to complete registration.`,
      code_sent: true,
      dev_otp: code,
    });
  }
  const sent = await sendEmail(
    email,
    'Your NexGuard registration code',
    `Your NexGuard registration code is ${code}. It expires in 10 minutes.`,
  );
  if (!sent) {
    db.discardPendingRegistration(pendingId);
    return errJson(
      res,
      'We could not deliver the registration email, so the previous code is no longer valid. Try again later.',
      503,
      { error_code: 'EMAIL_DELIVERY_FAILED' },
    );
  }
  res.json({ message: REGISTRATION_MESSAGE, code_sent: true });
}

app.post('/api/register/resend', handleRegisterResend);
app.post('/api/auth/register/resend', handleRegisterResend);

function handleRegisterVerify(req: Request, res: Response) {
  const data = (req.body || {}) as Record<string, unknown>;
  const [rawEmail, okEmail] = optStr(data, 'email');
  const [code, okCode] = optStr(data, 'otp');
  const email = okEmail && !rawEmail.includes('\x00') ? rawEmail.toLowerCase() : '';

  if (
    !okEmail ||
    !okCode ||
    !EMAIL_RE.test(email) ||
    email.length > 254 ||
    !/^\d{6}$/.test(code)
  ) {
    return errJson(
      res,
      'That code is invalid or expired. Request a new code and try again.',
      400,
      { error_code: 'INVALID_REGISTRATION_CODE' },
    );
  }
  if (db.rateLimitExceeded('registration_check', emailRateKey(email), 5, 600)) {
    return errJson(res, 'Too many code attempts for this email. Request a new code later.', 429, {
      error_code: 'AUTH_RATE_LIMITED',
    });
  }
  const otpHash = crypto.createHash('sha256').update(code).digest('hex');
  if (!db.verifyPendingRegistration(email, otpHash)) {
    return errJson(
      res,
      'That code is invalid or expired. Request a new code and try again.',
      400,
      { error_code: 'INVALID_REGISTRATION_CODE' },
    );
  }
  const user = db.getUser(email)!;
  setSessionCookie(req, res, user.id);
  res.status(201).json({
    message: 'Registration verified. You are signed in.',
    email,
    username: user.username,
  });
}

app.post('/api/register/verify', handleRegisterVerify);
app.post('/api/auth/register/verify', handleRegisterVerify);

async function handleLogin(req: Request, res: Response) {
  const data = (req.body || {}) as Record<string, unknown>;
  const [rawId, okId] = optStr(data, 'identifier' in data ? 'identifier' : 'email');
  const password = data.password;
  const identifier =
    okId && !rawId.includes('\x00') ? rawId.toLowerCase().slice(0, 254) : '';
  const isEmail = identifier.includes('@');
  const loginKey = identifier ? (isEmail ? 'email:' : 'username:') + identifier : '';
  const eKey = loginKey ? crypto.createHash('sha256').update(loginKey).digest('hex') : '';

  if (eKey && db.rateLimitIsBlocked('login_email_fail', eKey, 10, 600)) {
    return errJson(
      res,
      'Too many failed login attempts for this account. Please try again later.',
      429,
      { error_code: 'AUTH_RATE_LIMITED' },
    );
  }

  const boundedPw =
    typeof password === 'string' && !password.includes('\x00') && password.length <= 256;
  const user =
    boundedPw && identifier
      ? isEmail
        ? db.getUser(identifier)
        : db.getUserByUsername(identifier)
      : undefined;
  const pwHash = user ? user.password_hash : DUMMY_PASSWORD_HASH;
  const valid = boundedPw && (await bcrypt.compare(password, pwHash));

  if (!user || !valid) {
    if (eKey) db.recordRateLimitHit('login_email_fail', eKey, 600);
    return errJson(res, 'Incorrect email, username, or password.', 401);
  }

  setSessionCookie(req, res, user.id);
  res.json({
    message: 'Login successful.',
    email: user.email,
    username: user.username,
  });
}

app.post('/api/login', handleLogin);
app.post('/api/auth/login', handleLogin);

function handleLogout(req: Request, res: Response) {
  clearSessionCookie(req, res);
  res.json({ message: 'Logged out.' });
}

app.post('/api/logout', handleLogout);
app.post('/api/auth/logout', handleLogout);

app.get('/api/me', (req: Request, res: Response) => {
  const userId = getSessionUserId(req);
  if (userId === null) return res.json({ user: null });
  const user = db.getUserById(userId);
  if (!user) {
    clearSessionCookie(req, res);
    return res.json({ user: null });
  }
  res.json({ user: { id: user.id, email: user.email, username: user.username } });
});

app.post('/api/forgot-password', async (req: Request, res: Response) => {
  const data = (req.body || {}) as Record<string, unknown>;
  const [rawEmail, ok] = optStr(data, 'email');
  if (!ok || rawEmail.includes('\x00')) {
    return errJson(res, 'Invalid email address.', 400, {
      error_code: 'INVALID_AUTH_PAYLOAD',
    });
  }
  const email = rawEmail.toLowerCase().slice(0, 254);
  if (db.rateLimitExceeded('forgot_ip', req.ip || 'unknown', 10, 3600)) {
    return errJson(
      res,
      'Too many password reset requests from this network. Try again later.',
      429,
      { error_code: 'AUTH_RATE_LIMITED' },
    );
  }
  if (!EMAIL_RE.test(email)) {
    return errJson(res, 'Invalid email address.', 400, {
      error_code: 'INVALID_AUTH_PAYLOAD',
    });
  }
  const user = db.getUser(email);
  if (!user) {
    return errJson(
      res,
      'This Gmail is not registered with NexGuard. Please register first.',
      404,
      { error_code: 'EMAIL_NOT_REGISTERED' },
    );
  }
  if (db.rateLimitExceeded('reset_send_email', emailRateKey(email), 3, 3600)) {
    return errJson(res, 'Too many password reset codes requested. Try again later.', 429, {
      error_code: 'AUTH_RATE_LIMITED',
    });
  }
  const mail = emailProviderSettings();
  const eKey = emailRateKey(email);
  const { code, otpHash, expiresAt } = newOtp();
  const allowed = db.createPasswordResetRequest(eKey, user.id, otpHash, expiresAt);
  if (!allowed) {
    return errJson(res, 'Too many password reset codes requested. Try again later.', 429, {
      error_code: 'AUTH_RATE_LIMITED',
    });
  }
  if (!mail.configured) {
    return res.json({
      message: `Outbound email is not configured in this workspace. Enter reset code ${code} below.`,
      code_sent: true,
      dev_otp: code,
    });
  }
  const sent = await sendEmail(
    email,
    'Your NexGuard password reset code',
    `Your NexGuard password reset code is ${code}. It expires in 10 minutes.\n\nIf you did not ask for this code, you can ignore this email.`,
  );
  if (!sent) {
    db.invalidatePasswordResets(eKey);
    return errJson(res, 'The reset email could not be delivered. Try again later.', 503, {
      error_code: 'EMAIL_DELIVERY_FAILED',
    });
  }
  const resp: Record<string, unknown> = { message: RESET_MESSAGE, code_sent: true };
  if (devOtpExposureAllowed(req) && allowed) {
    resp.dev_otp = code;
  }
  res.json(resp);
});

app.post('/api/verify-reset-code', (req: Request, res: Response) => {
  const data = (req.body || {}) as Record<string, unknown>;
  const [rawEmail, okEmail] = optStr(data, 'email');
  const [otp, okOtp] = optStr(data, 'otp');
  if (!okEmail || !okOtp || rawEmail.includes('\x00') || otp.includes('\x00')) {
    return errJson(res, RESET_CODE_ERROR, 400);
  }
  const email = rawEmail.toLowerCase().slice(0, 254);
  if (!EMAIL_RE.test(email) || !/^\d{6}$/.test(otp)) {
    return errJson(res, RESET_CODE_ERROR, 400);
  }
  const eKey = emailRateKey(email);
  if (db.rateLimitExceeded('reset_verify_email', eKey, 5, 600)) {
    return errJson(res, 'Too many code attempts for this email. Request a new code later.', 429, {
      error_code: 'AUTH_RATE_LIMITED',
    });
  }
  const otpHash = crypto.createHash('sha256').update(otp).digest('hex');
  if (!db.verifyPasswordReset(email, eKey, otpHash)) {
    return errJson(res, RESET_CODE_ERROR, 400);
  }
  res.json({ message: 'Code verified.' });
});

app.post('/api/reset-password', async (req: Request, res: Response) => {
  const data = (req.body || {}) as Record<string, unknown>;
  const [rawEmail, okEmail] = optStr(data, 'email');
  const [otp, okOtp] = optStr(data, 'otp');
  if (!okEmail || !okOtp || rawEmail.includes('\x00') || otp.includes('\x00')) {
    return errJson(res, RESET_CODE_ERROR, 400);
  }
  const email = rawEmail.toLowerCase().slice(0, 254);
  const password = data.new_password;
  if (
    typeof password !== 'string' ||
    password.includes('\x00') ||
    password.length < 8 ||
    password.length > 256
  ) {
    return errJson(res, 'Your new password must be between 8 and 256 characters.', 400);
  }
  if (!EMAIL_RE.test(email) || !/^\d{6}$/.test(otp)) {
    return errJson(res, RESET_CODE_ERROR, 400);
  }
  const eKey = emailRateKey(email);
  if (db.rateLimitExceeded('reset_verify_email', eKey, 5, 600)) {
    return errJson(res, 'Too many code attempts for this email. Request a new code later.', 429, {
      error_code: 'AUTH_RATE_LIMITED',
    });
  }
  const otpHash = crypto.createHash('sha256').update(otp).digest('hex');
  const pwHash = await bcrypt.hash(password, 10);
  if (!db.resetPassword(email, eKey, otpHash, pwHash)) {
    return errJson(res, RESET_CODE_ERROR, 400);
  }
  clearSessionCookie(req, res);
  res.json({ message: 'Password updated. Please log in.' });
});

app.post('/api/account/delete/request', async (req: Request, res: Response) => {
  const userId = getSessionUserId(req);
  const user = userId !== null ? db.getUserById(userId) : undefined;
  if (!user) {
    return errJson(res, 'Sign in to request account deletion.', 401, {
      error_code: 'AUTH_REQUIRED',
    });
  }
  const mail = emailProviderSettings();
  if (db.rateLimitExceeded('account_delete_send', emailRateKey(user.email), 3, 600)) {
    return errJson(res, 'Too many deletion codes requested. Try again later.', 429, {
      error_code: 'AUTH_RATE_LIMITED',
    });
  }
  const { code, otpHash, expiresAt } = newOtp();
  const challengeId = db.createAccountDeleteOtp(user.id, otpHash, expiresAt);
  if (!mail.configured) {
    return res.json({
      message: `Outbound email is not configured in this workspace. Enter deletion code ${code} to confirm.`,
      dev_otp: code,
    });
  }
  const sent = await sendEmail(
    user.email,
    'Confirm deleting your NexGuard account',
    `Your NexGuard account deletion code is ${code}. It expires in 10 minutes.\n\nIf you did not request deletion, ignore this email. Your account will remain unchanged.`,
  );
  if (!sent) {
    db.discardAccountDeleteOtp(challengeId);
    return errJson(
      res,
      'Email could not be sent. Your account was not deleted; try again later.',
      503,
      { error_code: 'EMAIL_DELIVERY_FAILED' },
    );
  }
  res.json({ message: 'A deletion code was sent to the email address on your account.' });
});

app.post('/api/account/delete/confirm', (req: Request, res: Response) => {
  const userId = getSessionUserId(req);
  const user = userId !== null ? db.getUserById(userId) : undefined;
  if (!user) {
    clearSessionCookie(req, res);
    return errJson(res, 'Sign in to request account deletion.', 401, {
      error_code: 'AUTH_REQUIRED',
    });
  }
  const data = (req.body || {}) as Record<string, unknown>;
  const [code, ok] = optStr(data, 'otp');
  if (!ok || !/^\d{6}$/.test(code)) {
    return errJson(
      res,
      'That code is invalid or expired. Request a new code and try again.',
      400,
      { error_code: 'INVALID_DELETE_CODE' },
    );
  }
  if (db.rateLimitExceeded('account_delete_check', emailRateKey(user.email), 5, 600)) {
    return errJson(res, 'Too many code attempts. Request a new code later.', 429, {
      error_code: 'AUTH_RATE_LIMITED',
    });
  }
  const otpHash = crypto.createHash('sha256').update(code).digest('hex');
  if (!db.deleteAccountWithOtp(user.id, otpHash)) {
    return errJson(
      res,
      'That code is invalid or expired. Request a new code and try again.',
      400,
      { error_code: 'INVALID_DELETE_CODE' },
    );
  }
  clearSessionCookie(req, res);
  res.json({ message: 'Your account and account-linked data were deleted.' });
});

// ---------- Support, Complaints, Admin, Feedback ----------

app.post('/api/support', async (req: Request, res: Response) => {
  const data = (req.body || {}) as Record<string, unknown>;
  const [honeypot, okHp] = optStr(data, 'website');
  if (!okHp || honeypot.includes('\x00') || honeypot.length > 120 || honeypot) {
    return errJson(res, 'Support request could not be processed.', 400, {
      error_code: 'INVALID_SUPPORT',
    });
  }
  const fields: Record<string, string> = {};
  for (const field of ['name', 'email', 'topic', 'message']) {
    const [val, ok] = optStr(data, field);
    if (!ok || val.includes('\x00')) {
      return errJson(res, 'Support fields must be plain text.', 400, {
        error_code: 'INVALID_SUPPORT',
      });
    }
    fields[field] = val;
  }

  const name = fields.name.replace(/[\r\n]+/g, ' ').trim();
  const email = fields.email.replace(/[\r\n]+/g, ' ').trim().toLowerCase();
  const topic = fields.topic.replace(/[\r\n]+/g, ' ').trim();
  const message = fields.message;

  if (!name || name.length > 80) {
    return errJson(res, 'Enter your name (up to 80 characters).', 400);
  }
  if (email.length > 254 || !EMAIL_RE.test(email)) {
    return errJson(res, 'Enter a valid email address.', 400);
  }
  if (!topic || topic.length > 80) {
    return errJson(res, 'Choose a valid support topic.', 400);
  }
  if (message.length < 10 || message.length > 1500) {
    return errJson(res, 'Your message must be between 10 and 1500 characters.', 400);
  }
  if (containsSensitiveSecret(name, topic, message)) {
    return errJson(
      res,
      'Do not enter passwords, PINs, OTPs, CVVs, or card numbers in support messages.',
      400,
      {
        error_code: 'SUPPORT_SENSITIVE_DATA_BLOCKED',
        next_action: 'Remove any sensitive credentials before sending your message.',
      },
    );
  }

  const [scanId, okScan] = optStr(data, 'scan_id');
  if (!okScan || scanId.includes('\x00') || scanId.length > 32) {
    return errJson(res, 'Choose a valid saved scan or leave it unattached.', 400, {
      error_code: 'INVALID_SUPPORT_SCAN',
    });
  }
  let scanFacts: Record<string, unknown> | null = null;
  if (scanId) {
    scanFacts = buildScanFacts(scanId, getSessionUserId(req));
    if (!scanFacts) {
      return errJson(
        res,
        'The selected scan is not available in your account. Sign in to attach a saved scan.',
        404,
        { error_code: 'SUPPORT_SCAN_NOT_FOUND' },
      );
    }
  }

  const messageId = db.addSupportMessage(
    name,
    email,
    topic,
    message,
    scanFacts ? String(scanFacts.scan_id) : null,
    scanFacts,
  );
  const created = new Date().toISOString().replace(/\.\d{3}Z$/, '+00:00');
  const scanNote = scanFacts
    ? `\nAttached NexGuard scan: ${scanFacts.scan_id}\nTarget type: ${scanFacts.target_type}\nRecorded verdict: ${scanFacts.status}\nRisk level: ${scanFacts.risk_level}\nThese scan fields are NexGuard records; the message remains user-provided.`
    : '\nAttached NexGuard scan: None';

  const emailSent = await notifyOperator(
    'support',
    messageId,
    'NexGuard support request',
    `Support message ID: ${messageId}\nTime: ${created}\nName: ${name}\nUser email: ${email}\nTopic: ${topic}${scanNote}\n\nMessage:\n${message}`,
  );
  const responseMessage = emailSent
    ? 'Your support request was received and saved; an email copy was sent to the NexGuard team.'
    : 'Your support request was received and saved, but its email copy could not be sent. Please contact the operator directly if it needs prompt attention.';

  res.status(201).json({
    message: responseMessage,
    message_id: messageId,
    email_delivery: emailSent ? 'sent' : 'failed',
    attached_scan: scanFacts,
  });
});

app.post('/api/complaints', async (req: Request, res: Response) => {
  db.deleteComplaintsOlderThan(COMPLAINT_RETENTION_DAYS);
  if (req.is('multipart/form-data')) {
    return errJson(
      res,
      'Complaint reports are text-only. File attachments are not supported.',
      400,
      { error_code: 'COMPLAINT_ATTACHMENTS_UNSUPPORTED' },
    );
  }
  const data = (req.body || {}) as Record<string, unknown>;
  if (['attachments', 'files', 'file'].some((k) => data[k] !== undefined && data[k] !== null && data[k] !== '' && !(Array.isArray(data[k]) && data[k].length === 0))) {
    return errJson(
      res,
      'Complaint reports are text-only. File attachments are not supported.',
      400,
      { error_code: 'COMPLAINT_ATTACHMENTS_UNSUPPORTED' },
    );
  }

  const fields: Record<string, string> = {};
  for (const field of [
    'category',
    'incident_date',
    'suspect_identifier',
    'description',
    'loss_amount',
    'evidence_notes',
    'contact_email',
    'scan_id',
    'edited_draft',
  ]) {
    const [val, ok] = optStr(data, field);
    if (!ok || val.includes('\x00')) {
      return errJson(res, 'Complaint fields must be plain text.', 400, {
        error_code: 'INVALID_COMPLAINT',
      });
    }
    fields[field] = val;
  }

  const category = fields.category.toLowerCase();
  const incidentDate = fields.incident_date;
  const suspectIdentifier = fields.suspect_identifier;
  const description = fields.description;
  const lossAmount = fields.loss_amount;
  const evidenceNotes = fields.evidence_notes;
  const contactEmail = fields.contact_email.replace(/[\r\n]+/g, ' ').trim().toLowerCase();
  const scanId = fields.scan_id.replace(/[\r\n]+/g, ' ').trim().toUpperCase();
  const editedDraft = fields.edited_draft;
  const consent = data.consent === true;

  if (!db.COMPLAINT_CATEGORIES.includes(category as (typeof db.COMPLAINT_CATEGORIES)[number])) {
    return errJson(res, 'Choose a complaint type.', 400, {
      error_code: 'INVALID_COMPLAINT_CATEGORY',
    });
  }
  if (!suspectIdentifier || suspectIdentifier.length > 500) {
    return errJson(
      res,
      'Enter the suspected URL, app, phone number, handle, or payment identifier (up to 500 characters).',
      400,
      { error_code: 'INVALID_COMPLAINT_IDENTIFIER' },
    );
  }
  if (description.length < 20 || description.length > 5000) {
    return errJson(res, 'Describe what happened in 20 to 5000 characters.', 400, {
      error_code: 'INVALID_COMPLAINT_DESCRIPTION',
    });
  }
  if (
    evidenceNotes.length > 2000 ||
    lossAmount.length > 80 ||
    editedDraft.length > 12000
  ) {
    return errJson(res, 'Evidence notes, amount, or edited draft are too long.', 400, {
      error_code: 'INVALID_COMPLAINT_DETAILS',
    });
  }
  if (
    containsSensitiveSecret(
      suspectIdentifier,
      description,
      evidenceNotes,
      lossAmount,
      contactEmail,
      editedDraft,
    )
  ) {
    return errJson(
      res,
      'Do not include passwords, PINs, OTPs, CVVs, or payment card numbers in your report. Redact them and try again.',
      400,
      {
        error_code: 'COMPLAINT_SENSITIVE_DATA_BLOCKED',
        next_action:
          'Use the redaction button or replace any numeric OTP, PIN, password, CVV, or card number with [REDACTED].',
      },
    );
  }
  if (incidentDate && !/^\d{4}-\d{2}-\d{2}$/.test(incidentDate)) {
    return errJson(res, 'Choose a valid incident date.', 400, {
      error_code: 'INVALID_COMPLAINT_DATE',
    });
  }
  if (contactEmail && (contactEmail.length > 254 || !EMAIL_RE.test(contactEmail))) {
    return errJson(res, 'Enter a valid contact email or leave it blank.', 400, {
      error_code: 'INVALID_COMPLAINT_EMAIL',
    });
  }
  if (!consent) {
    return errJson(res, 'Confirm that you understand how this report is handled.', 400, {
      error_code: 'COMPLAINT_CONSENT_REQUIRED',
    });
  }

  const userId = getSessionUserId(req);
  let scanFacts: Record<string, unknown> | null = null;
  if (scanId) {
    if (scanId.length <= 32) {
      scanFacts = buildScanFacts(scanId, userId);
    }
    if (!scanFacts) {
      return errJson(
        res,
        'The selected NexGuard scan record was not found in your account.',
        404,
        {
          error_code: 'SCAN_NOT_FOUND',
          next_action: 'Sign in to link one of your saved scans, or leave Linked Scan empty.',
        },
      );
    }
  }

  const reference = 'NGC-' + crypto.randomBytes(6).toString('hex').toUpperCase();
  const trackingToken = crypto.randomBytes(32).toString('base64url');
  const tokenHash = crypto.createHash('sha256').update(trackingToken).digest('hex');

  db.createComplaint(
    reference,
    tokenHash,
    category,
    incidentDate || null,
    suspectIdentifier,
    description,
    lossAmount,
    evidenceNotes,
    contactEmail || null,
    userId,
    scanFacts ? String(scanFacts.scan_id) : null,
    scanFacts,
    editedDraft || null,
  );

  const row = db.getComplaintForTracking(reference, tokenHash);
  const notification = row
    ? `Complaint reference: ${reference}\nTime: ${row.created_at}\nCategory: ${category}\nIncident date: ${incidentDate || 'Not provided'}\nContact email: ${contactEmail || 'Not provided'}\nLoss amount: ${lossAmount || 'Not provided'}\nSuspect identifier: ${suspectIdentifier}\nDescription:\n${description}\n\nEvidence notes:\n${evidenceNotes || 'None provided'}\n\nScan ID: ${scanFacts ? scanFacts.scan_id : 'Not provided'}`
    : '';
  const emailSent = row
    ? await notifyOperator('complaint', row.id, 'NexGuard complaint received', notification)
    : false;
  const responseMessage = emailSent
    ? 'Your report was saved and an email copy was sent to the NexGuard team. Save your private tracking code; it is shown only once.'
    : 'Your report was saved, but the team email copy could not be sent. Save your private tracking code; it is shown only once.';

  res.status(201).json({
    message: responseMessage,
    email_delivery: emailSent ? 'sent' : 'failed',
    tracking_token: trackingToken,
    complaint: row ? publicComplaint(row) : null,
  });
});

function parseTrackingRequest(
  req: Request,
  res: Response,
): { reference: string; tokenHash: string } | null {
  const data = (req.body || {}) as Record<string, unknown>;
  const [refRaw, okRef] = optStr(data, 'reference');
  const [tokRaw, okTok] = optStr(data, 'tracking_token');
  if (!okRef || !okTok) {
    errJson(res, 'Enter your complaint reference and tracking code.', 400, {
      error_code: 'INVALID_TRACKING_REQUEST',
    });
    return null;
  }
  const reference = refRaw.toUpperCase();
  const token = tokRaw;
  if (!/^NGC-[A-F0-9]{12}$/.test(reference) || !/^[A-Za-z0-9_-]{40,50}$/.test(token)) {
    errJson(res, 'No complaint matched those details.', 404, {
      error_code: 'COMPLAINT_NOT_FOUND',
    });
    return null;
  }
  const refKey = crypto.createHash('sha256').update(reference).digest('hex');
  if (db.rateLimitExceeded('complaint_ref', refKey, 8, 600)) {
    errJson(
      res,
      'Too many tracking attempts for this reference. Please wait 10 minutes before trying again.',
      429,
      {
        error_code: 'COMPLAINT_RATE_LIMITED',
        next_action: 'Verify your reference and one-time tracking code before retrying.',
      },
    );
    return null;
  }
  const tokenHash = crypto.createHash('sha256').update(token).digest('hex');
  return { reference, tokenHash };
}

app.post('/api/complaints/status', (req: Request, res: Response) => {
  db.deleteComplaintsOlderThan(COMPLAINT_RETENTION_DAYS);
  const parsed = parseTrackingRequest(req, res);
  if (!parsed) return;
  const row = db.getComplaintForTracking(parsed.reference, parsed.tokenHash);
  if (!row) {
    return errJson(res, 'No complaint matched those details.', 404, {
      error_code: 'COMPLAINT_NOT_FOUND',
    });
  }
  res.json({ complaint: publicComplaint(row) });
});

app.delete('/api/complaints/status', (req: Request, res: Response) => {
  db.deleteComplaintsOlderThan(COMPLAINT_RETENTION_DAYS);
  const parsed = parseTrackingRequest(req, res);
  if (!parsed) return;
  if (!db.deleteComplaintForTracking(parsed.reference, parsed.tokenHash)) {
    return errJson(res, 'No complaint matched those details.', 404, {
      error_code: 'COMPLAINT_NOT_FOUND',
    });
  }
  res.json({
    message: 'Your complaint and its tracking record were deleted.',
    reference: parsed.reference,
  });
});

function requireAdmin(req: Request, res: Response, routeName: string): boolean {
  const ipKey = req.ip || 'unknown';
  const ipHash = crypto.createHash('sha256').update(ipKey).digest('hex').slice(0, 12);
  if (db.rateLimitIsBlocked('admin_auth_fail', ipKey, 10, 600)) {
    db.logAdminAction(
      'admin_auth_locked',
      routeName,
      `ip:${ipHash}`,
      'too many failed staff auth attempts',
    );
    errJson(res, 'Too many failed staff authentication attempts. Please try again later.', 429, {
      error_code: 'ADMIN_RATE_LIMITED',
    });
    return false;
  }
  const expected = (process.env.NEXGUARD_ADMIN_TOKEN || '').trim();
  const supplied = String(req.headers['x-admin-token'] || '');
  const bufExp = Buffer.from(expected, 'utf8');
  const bufSup = Buffer.from(supplied, 'utf8');
  const authorized =
    expected.length >= 16 &&
    supplied.length > 0 &&
    bufExp.length === bufSup.length &&
    crypto.timingSafeEqual(bufExp, bufSup);
  if (authorized) return true;

  db.recordRateLimitHit('admin_auth_fail', ipKey, 600);
  db.logAdminAction(
    'admin_auth_denied',
    routeName,
    `ip:${ipHash}`,
    'missing or invalid staff token',
  );
  errJson(res, 'Staff access is not configured or was denied.', 401, {
    error_code: 'ADMIN_UNAUTHORIZED',
  });
  return false;
}

function adminActor(req: Request): string {
  const supplied = String(req.headers['x-admin-token'] || '');
  const digest = supplied
    ? crypto.createHash('sha256').update(supplied).digest('hex').slice(0, 8)
    : 'none';
  return `staff:${digest}`;
}

app.get('/api/admin/complaints', (req: Request, res: Response) => {
  if (!requireAdmin(req, res, 'list_complaints')) return;
  db.deleteComplaintsOlderThan(COMPLAINT_RETENTION_DAYS);
  const limit = Math.max(1, Math.min(Number(req.query.limit || 50) || 50, 100));
  const statusFilter = String(req.query.status || '').trim().toLowerCase() || undefined;
  if (
    statusFilter &&
    !db.COMPLAINT_STATUSES.includes(statusFilter as (typeof db.COMPLAINT_STATUSES)[number])
  ) {
    return errJson(res, 'Choose a valid complaint status.', 400, {
      error_code: 'INVALID_COMPLAINT_STATUS',
    });
  }
  const rows = db.listComplaints(limit, statusFilter);
  db.logAdminAction(
    'list_complaints',
    statusFilter || 'all',
    adminActor(req),
    `returned ${rows.length} rows`,
  );
  res.json({
    complaints: rows.map((r) => ({
      ...publicComplaint(r, false),
      suspect_identifier: r.suspect_identifier,
      description: r.description,
      incident_date: r.incident_date,
      loss_amount: r.loss_amount,
      evidence_notes: r.evidence_notes,
      contact_email: r.contact_email,
    })),
  });
});

app.patch('/api/admin/complaints/:complaintRef', (req: Request, res: Response) => {
  if (!requireAdmin(req, res, 'update_complaint')) return;
  db.deleteComplaintsOlderThan(COMPLAINT_RETENTION_DAYS);
  const refUpper = String(req.params.complaintRef || '').trim().toUpperCase();
  if (!/^NGC-[A-F0-9]{12}$/.test(refUpper)) {
    return errJson(res, 'Complaint not found.', 404, {
      error_code: 'COMPLAINT_NOT_FOUND',
    });
  }
  const data = (req.body || {}) as Record<string, unknown>;
  const [statusRaw, okStatus] = optStr(data, 'status');
  const [note, okNote] = optStr(data, 'note');
  if (!okStatus || !okNote || statusRaw.includes('\x00') || note.includes('\x00')) {
    return errJson(res, 'Invalid complaint update.', 400, {
      error_code: 'INVALID_COMPLAINT_UPDATE',
    });
  }
  const status = statusRaw.toLowerCase();
  if (
    !db.COMPLAINT_STATUSES.includes(status as (typeof db.COMPLAINT_STATUSES)[number]) ||
    note.length > 500
  ) {
    return errJson(
      res,
      'Choose a valid status and keep the update note under 500 characters.',
      400,
      { error_code: 'INVALID_COMPLAINT_STATUS' },
    );
  }
  if (containsSensitiveSecret(note)) {
    return errJson(
      res,
      'Staff notes must not include OTPs, PINs, passwords, CVVs, or card numbers.',
      400,
      { error_code: 'COMPLAINT_SENSITIVE_DATA_BLOCKED' },
    );
  }
  const actor = adminActor(req);
  if (!db.updateComplaintStatus(refUpper, status, note, actor)) {
    db.logAdminAction(
      'update_complaint_not_found',
      refUpper,
      actor,
      'complaint not found',
    );
    return errJson(res, 'Complaint not found.', 404, {
      error_code: 'COMPLAINT_NOT_FOUND',
    });
  }
  db.logAdminAction('update_complaint', refUpper, actor, `status=${status}`);
  res.json({ message: 'Complaint status updated.' });
});

app.get('/api/admin/support', (req: Request, res: Response) => {
  if (!requireAdmin(req, res, 'list_support')) return;
  const limit = Math.max(1, Math.min(Number(req.query.limit || 50) || 50, 100));
  const rows = db.listSupportMessages(limit);
  db.logAdminAction(
    'list_support',
    'support_messages',
    adminActor(req),
    `returned ${rows.length} rows`,
  );
  res.json({
    messages: rows.map((r) => ({
      id: r.id,
      name: r.name,
      email: r.email,
      topic: r.topic,
      message: r.message,
      created_at: r.created_at,
      scan_id: r.scan_id,
      scan_facts: r.scan_facts_json ? JSON.parse(r.scan_facts_json) : null,
    })),
  });
});

app.post('/api/feedback', (req: Request, res: Response) => {
  const data = (req.body || {}) as Record<string, unknown>;
  const [catRaw, okCat] = optStr(data, 'category');
  const [scanIdRaw, okScan] = optStr(data, 'scan_id');
  const [targetRaw, okTarget] = optStr(data, 'target_type');
  const [commentRaw, okComment] = optStr(data, 'comment');
  if (
    !okCat ||
    !okScan ||
    !okTarget ||
    !okComment ||
    [catRaw, scanIdRaw, targetRaw, commentRaw].some((v) => v.includes('\x00'))
  ) {
    return errJson(res, 'Feedback fields must be plain text.', 400, {
      error_code: 'INVALID_FEEDBACK',
    });
  }
  const category = catRaw.toLowerCase();
  if (!db.FEEDBACK_CATEGORIES.includes(category as (typeof db.FEEDBACK_CATEGORIES)[number])) {
    return errJson(res, 'Choose a valid feedback category.', 400, {
      error_code: 'INVALID_FEEDBACK_CATEGORY',
      next_action: `Use one of: ${db.FEEDBACK_CATEGORIES.join(', ')}.`,
    });
  }
  if (commentRaw.length > 1000) {
    return errJson(res, 'Feedback note must be 1000 characters or fewer.', 400, {
      error_code: 'INVALID_FEEDBACK',
    });
  }
  if (containsSensitiveSecret(commentRaw)) {
    return errJson(
      res,
      'Do not include OTPs, passwords, PINs, CVVs, or card details in feedback.',
      400,
      { error_code: 'FEEDBACK_SENSITIVE_DATA_BLOCKED' },
    );
  }
  db.deleteFeedbackOlderThan(FEEDBACK_RETENTION_DAYS);
  const scanId = scanIdRaw.slice(0, 64) || null;
  const targetType = targetRaw.toUpperCase().slice(0, 16) || null;
  const feedbackId = db.addFeedback(
    scanId,
    targetType,
    category,
    commentRaw,
    getSessionUserId(req),
  );
  res.status(201).json({
    message:
      'Thank you. Your feedback was recorded for quality review and does not automatically alter scan verdicts.',
    feedback_id: feedbackId,
  });
});

app.get('/api/feedback/summary', (_req: Request, res: Response) => {
  db.deleteFeedbackOlderThan(FEEDBACK_RETENTION_DAYS);
  res.json(db.feedbackSummary());
});

// Serve original NexGuard static frontend
app.use(express.static(PUBLIC_DIR));

app.use((req: Request, res: Response) => {
  if (req.path.startsWith('/api/')) {
    return errJson(res, 'API route not found.', 404, { error_code: 'NOT_FOUND' });
  }
  const notFoundPage = path.join(PUBLIC_DIR, '404.html');
  if (fs.existsSync(notFoundPage)) {
    return res.status(404).sendFile(notFoundPage);
  }
  return res.status(404).send('Not found');
});

app.use((err: unknown, _req: Request, res: Response, _next: NextFunction) => {
  const diagId = newDiagnosticsId();
  console.error(`[${diagId}] Unhandled error:`, err instanceof Error ? err.name : 'Error');
  return errJson(res, 'Internal server error.', 500, {
    error_code: 'INTERNAL_SERVER_ERROR',
    next_action: 'Try again shortly. Share the diagnostics ID with support if this persists.',
    diagnostics_id: diagId,
  });
});

app.listen(PORT, HOST, () => {
  console.log(`NexGuard server listening on http://${HOST}:${PORT}`);
});

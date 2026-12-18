import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import type { Indicator, PipelineStep, ProviderResult } from '../types.ts';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const SERVER_DIR = path.resolve(__dirname, '..');
const DEFAULT_BLOCKLIST_PATH = path.join(SERVER_DIR, 'feeds', 'blocklist.txt');

const SHORTENERS = new Set([
  'bit.ly',
  'tinyurl.com',
  't.co',
  'goo.gl',
  'is.gd',
  'cutt.ly',
  'rb.gy',
  'shorturl.at',
  'ow.ly',
  'buff.ly',
  'tiny.cc',
  'rebrand.ly',
  's.id',
  'v.gd',
  't.ly',
]);

const RISKY_TLD =
  /\.(zip|mov|tk|ml|ga|cf|gq|xyz|top|click|work|rest|icu|buzz|cam|monster|online)$/;

const TWO_LEVEL = new Set([
  'co.in',
  'co.uk',
  'com.au',
  'org.in',
  'net.in',
  'gov.in',
  'ac.in',
  'edu.in',
  'nic.in',
  'res.in',
  'com.br',
  'co.jp',
  'co.za',
  'com.cn',
  'co.nz',
  'com.sg',
]);

const BRANDS: Record<string, Set<string>> = {
  paypal: new Set(['paypal.com', 'paypal.me']),
  google: new Set([
    'google.com',
    'google.co.in',
    'googleapis.com',
    'gstatic.com',
    'googleusercontent.com',
    'googlevideo.com',
    'goo.gl',
  ]),
  amazon: new Set(['amazon.com', 'amazon.in', 'amazonaws.com', 'amazon.co.uk']),
  microsoft: new Set([
    'microsoft.com',
    'microsoftonline.com',
    'live.com',
    'office.com',
    'windows.net',
  ]),
  apple: new Set(['apple.com', 'icloud.com']),
  facebook: new Set(['facebook.com', 'fb.com']),
  instagram: new Set(['instagram.com']),
  whatsapp: new Set(['whatsapp.com', 'whatsapp.net']),
  netflix: new Set(['netflix.com']),
  paytm: new Set(['paytm.com']),
  phonepe: new Set(['phonepe.com']),
  sbi: new Set(['sbi.co.in', 'onlinesbi.sbi', 'sbi.bank.in']),
  hdfcbank: new Set(['hdfcbank.com']),
  icicibank: new Set(['icicibank.com']),
  flipkart: new Set(['flipkart.com']),
  irctc: new Set(['irctc.co.in']),
};

const WORDS = [
  'login',
  'verify',
  'secure',
  'wallet',
  'kyc',
  'signin',
  'password',
  'account-update',
  'account-verify',
  'verify-account',
  'password-reset',
  'reset-password',
];

const KEYWORD_GROUPS: Record<string, string[]> = {
  INVESTMENT: [
    'invest',
    'profit',
    'double',
    'forex',
    'trading',
    'bonus',
    'crypto',
    'mining',
    'returns',
    'guaranteed',
  ],
  'JOB SCAM': [
    'job',
    'earn',
    'work-from-home',
    'vacancy',
    'telegram',
    'parttime',
    'daily-payment',
  ],
  'GIVEAWAY / SHOPPING': [
    'free',
    'gift',
    'winner',
    'giveaway',
    'iphone',
    'prize',
    'coupon',
    'lottery',
    'offer-claim',
  ],
  'LOAN FRAUD': [
    'loan',
    'instant-approval',
    'credit-score',
    'no-credit-check',
    'quick-money',
  ],
  'FAKE SUPPORT': [
    'customercare',
    'customer-care',
    'helpline',
    'tollfree',
    'toll-free',
    'care-number',
  ],
};

const RDAP_CACHE_TTL_MS = 24 * 3600 * 1000;
const RDAP_NEW_DOMAIN_DAYS = 30;
const rdapCache = new Map<
  string,
  { fetchedAt: number; ageDays: number | null; registeredAt: string | null }
>();

const blocklistState: {
  mtimeMs: number | null;
  hosts: Set<string>;
  urls: Set<string>;
} = {
  mtimeMs: null,
  hosts: new Set(),
  urls: new Set(),
};

function getGsbKey(): string {
  return (process.env.GSB_API_KEY || '').trim();
}

function getPhishtankKey(): string {
  return (process.env.PHISHTANK_API_KEY || '').trim();
}

function getPhishtankUa(): string {
  return (process.env.PHISHTANK_USER_AGENT || 'phishtank/nexguard').trim() || 'phishtank/nexguard';
}

function getBlocklistPath(): string {
  return (process.env.NEXGUARD_BLOCKLIST || DEFAULT_BLOCKLIST_PATH).trim();
}

function translateLeet(s: string): string {
  return s
    .replace(/0/g, 'o')
    .replace(/1/g, 'l')
    .replace(/3/g, 'e')
    .replace(/5/g, 's')
    .replace(/rn/g, 'm')
    .replace(/vv/g, 'w');
}

export function registrable(host: string): string {
  const parts = host.split('.');
  if (parts.length >= 3 && TWO_LEVEL.has(parts.slice(-2).join('.'))) {
    return parts.slice(-3).join('.');
  }
  return parts.slice(-2).join('.');
}

export function normalizeUrlKey(rawUrl: string): string {
  try {
    const u = new URL(rawUrl);
    const pathname = u.pathname.replace(/\/+$/, '');
    return `${u.hostname.toLowerCase()}${pathname}${u.search}`;
  } catch {
    return rawUrl.toLowerCase();
  }
}

function domainParts(host: string, reg: string): string[] {
  const parts = host.split('.');
  const registeredParts = reg.split('.');
  const eligible = [registeredParts[0]];
  if (parts.length > registeredParts.length) {
    eligible.push(parts[0]);
  }
  return eligible;
}

function hasKeyword(part: string, keyword: string): boolean {
  const tokens = part
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter(Boolean);
  const phrase = keyword.split('-');
  for (let i = 0; i <= tokens.length - phrase.length; i++) {
    if (phrase.every((w, idx) => tokens[i + idx] === w)) {
      return true;
    }
  }
  const compactKeyword = keyword.replace(/-/g, '');
  if (keyword === 'free') return false;
  if (tokens.join('').includes(compactKeyword)) return true;
  if (keyword === 'loan' && tokens.some((t) => t.includes('loan'))) return true;
  return keyword === 'invest' && tokens.some((t) => t.startsWith('invest'));
}

function loadBlocklist(): boolean {
  const blPath = getBlocklistPath();
  try {
    const stat = fs.statSync(blPath);
    if (stat.mtimeMs !== blocklistState.mtimeMs) {
      const hosts = new Set<string>();
      const urls = new Set<string>();
      const lines = fs.readFileSync(blPath, 'utf8').split(/\r?\n/);
      for (const raw of lines) {
        let line = raw.trim();
        if (!line || line.startsWith('#')) continue;
        if (!line.includes('://')) line = 'http://' + line;
        try {
          const p = new URL(line);
          if (!p.hostname) continue;
          if ((p.pathname === '' || p.pathname === '/') && !p.search) {
            hosts.add(p.hostname.toLowerCase());
          } else {
            urls.add(normalizeUrlKey(line));
          }
        } catch {
          // skip malformed blocklist line
        }
      }
      blocklistState.mtimeMs = stat.mtimeMs;
      blocklistState.hosts = hosts;
      blocklistState.urls = urls;
    }
    return true;
  } catch {
    blocklistState.mtimeMs = null;
    blocklistState.hosts = new Set();
    blocklistState.urls = new Set();
    return false;
  }
}

export function blocklistStatus(): {
  loaded: boolean;
  count: number;
  age_days: number | null;
  mtime: number | null;
} {
  const loaded = loadBlocklist();
  const mtimeMs = blocklistState.mtimeMs;
  const age =
    mtimeMs !== null ? Math.max(0, (Date.now() - mtimeMs) / (86400 * 1000)) : null;
  return {
    loaded,
    count: blocklistState.hosts.size + blocklistState.urls.size,
    age_days: age !== null ? Math.round(age * 100) / 100 : null,
    mtime: mtimeMs !== null ? mtimeMs / 1000 : null,
  };
}

export function sources(): {
  blocklist: boolean;
  blocklist_count: number;
  blocklist_age_days: number | null;
  safe_browsing: boolean;
  phishtank: boolean;
  rdap: boolean;
} {
  const bl = blocklistStatus();
  return {
    blocklist: bl.loaded,
    blocklist_count: bl.count,
    blocklist_age_days: bl.age_days,
    safe_browsing: Boolean(getGsbKey()),
    phishtank: Boolean(getPhishtankKey()),
    rdap: true,
  };
}

function scrubProviderKeys(text: unknown): string {
  let out = String(text ?? '');
  for (const secret of [getGsbKey(), getPhishtankKey()]) {
    if (secret) out = out.replaceAll(secret, '[REDACTED]');
  }
  return out;
}

async function checkGsb(url: string): Promise<string[]> {
  const key = getGsbKey();
  const resp = await fetch(
    `https://safebrowsing.googleapis.com/v4/threatMatches:find?key=${encodeURIComponent(key)}`,
    {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        client: { clientId: 'nexguard', clientVersion: '1.0' },
        threatInfo: {
          threatTypes: [
            'MALWARE',
            'SOCIAL_ENGINEERING',
            'UNWANTED_SOFTWARE',
            'POTENTIALLY_HARMFUL_APPLICATION',
          ],
          platformTypes: ['ANY_PLATFORM'],
          threatEntryTypes: ['URL'],
          threatEntries: [{ url }],
        },
      }),
      signal: AbortSignal.timeout(4000),
    },
  );
  if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
  const payload = (await resp.json()) as { matches?: Array<{ threatType?: string }> };
  return (payload.matches || []).map((m) => m.threatType || '').filter(Boolean);
}

async function checkPhishtank(url: string): Promise<boolean> {
  const key = getPhishtankKey();
  const form = new URLSearchParams({ url, format: 'json' });
  if (key) form.set('app_key', key);

  const resp = await fetch('https://checkurl.phishtank.com/checkurl/', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/x-www-form-urlencoded',
      'User-Agent': getPhishtankUa(),
    },
    body: form.toString(),
    signal: AbortSignal.timeout(5000),
  });
  if (!resp.ok) {
    const err = new Error(resp.status === 509 ? 'PhishTank rate limit reached (HTTP 509).' : `PhishTank HTTP ${resp.status}`);
    (err as Error & { status?: number }).status = resp.status;
    throw err;
  }
  const payload = (await resp.json()) as Record<string, unknown>;
  const meta = (payload.meta as Record<string, unknown>) || {};
  if (payload.errortext || String(meta.status || '').toLowerCase() === 'error') {
    throw new Error(String(payload.errortext || 'PhishTank API returned an error'));
  }
  const res = payload.results as Record<string, unknown> | undefined;
  if (!res || typeof res !== 'object') {
    throw new Error('Missing PhishTank results object');
  }
  return (
    res.in_database === true &&
    ['y', 'yes', 'true'].includes(String(res.verified || '').toLowerCase()) &&
    ['y', 'yes', 'true'].includes(String(res.valid || '').toLowerCase())
  );
}

async function rdapDomainAge(
  reg: string,
): Promise<{ ageDays: number | null; registeredAt: string | null; cached: boolean }> {
  const now = Date.now();
  const cached = rdapCache.get(reg);
  if (cached && now - cached.fetchedAt < RDAP_CACHE_TTL_MS) {
    return {
      ageDays: cached.ageDays,
      registeredAt: cached.registeredAt,
      cached: true,
    };
  }
  const resp = await fetch(`https://rdap.org/domain/${encodeURIComponent(reg)}`, {
    headers: {
      Accept: 'application/rdap+json, application/json',
      'User-Agent': 'NexGuard/1.0 (Academic RDAP lookup)',
    },
    signal: AbortSignal.timeout(3000),
  });
  if (!resp.ok) throw new Error(`RDAP HTTP ${resp.status}`);
  const payload = (await resp.json()) as {
    events?: Array<{ eventAction?: string; eventDate?: string }>;
  };
  let registeredAt: string | null = null;
  for (const ev of payload.events || []) {
    if (String(ev.eventAction || '').toLowerCase() === 'registration' && ev.eventDate) {
      registeredAt = String(ev.eventDate);
      break;
    }
  }
  let ageDays: number | null = null;
  if (registeredAt) {
    const parsed = Date.parse(registeredAt);
    if (!Number.isNaN(parsed)) {
      ageDays = Math.max(0, Math.floor((Date.now() - parsed) / (86400 * 1000)));
    }
  }
  if (rdapCache.size >= 1000) rdapCache.clear();
  rdapCache.set(reg, { fetchedAt: now, ageDays, registeredAt });
  return { ageDays, registeredAt, cached: false };
}

export async function analyzeUrl(
  rawUrl: string,
  allowExternalLookups = false,
): Promise<{
  indicators: Indicator[];
  error: string | null;
  ran: boolean;
  sources: string[];
  pipeline_steps: PipelineStep[];
  external_lookups?: Record<string, unknown>;
  source_statuses: Record<string, unknown>;
}> {
  const consented = allowExternalLookups === true;
  let u: URL;
  try {
    u = new URL(rawUrl);
  } catch {
    return {
      indicators: [],
      error: 'Only http and https links are allowed',
      ran: false,
      sources: [],
      pipeline_steps: [],
      source_statuses: {},
    };
  }
  const scheme = u.protocol.replace(/:$/, '').toLowerCase();
  const host = u.hostname.toLowerCase();
  if (!['http', 'https'].includes(scheme) || !host) {
    return {
      indicators: [],
      error: 'Only http and https links are allowed',
      ran: false,
      sources: [],
      pipeline_steps: [],
      source_statuses: {},
    };
  }

  const found: Indicator[] = [];
  const stepWarnings: Record<string, string[]> = {
    url_parsing: [],
    feature_extraction: [],
    domain_lookalike: [],
    https_domain_age: [],
    threat_feed: [],
  };

  const add = (
    sev: string,
    title: string,
    why: string,
    typ = 'suspicious_url',
    step = 'feature_extraction',
    source?: string,
  ) => {
    const item: Indicator = { type: typ, severity: sev, title, evidence: why };
    if (source) item.source = source;
    found.push(item);
    if (step in stepWarnings) stepWarnings[step].push(title);
  };

  const checked: string[] = [];
  const notes: string[] = [];

  const blocklistLoaded = loadBlocklist();
  let blocklistHit = false;
  if (blocklistLoaded) {
    checked.push('blocklist');
    if (
      blocklistState.hosts.has(host) ||
      blocklistState.urls.has(normalizeUrlKey(rawUrl))
    ) {
      blocklistHit = true;
      add(
        'high',
        'Listed as a known malicious or phishing link',
        'Found in the local threat blocklist.',
        'known_bad_url',
        'threat_feed',
        'Local Threat Blocklist',
      );
    }
  }

  const gsbKey = getGsbKey();
  let gsbState = !consented ? 'not_run' : 'unavailable';
  let gsbHit = false;
  if (gsbKey && consented) {
    try {
      const hits = await checkGsb(rawUrl);
      checked.push('safe_browsing');
      gsbState = 'completed';
      if (hits.length > 0) {
        gsbHit = true;
        add(
          'high',
          'Google Safe Browsing lists this link',
          'Threat type: ' + Array.from(new Set(hits)).sort().join(', '),
          'known_bad_url',
          'threat_feed',
          'Google Safe Browsing',
        );
      }
    } catch (err) {
      const isTimeout =
        err instanceof Error &&
        (err.name === 'TimeoutError' || err.message.toLowerCase().includes('timed out'));
      gsbState = isTimeout ? 'timed_out' : 'failed';
      notes.push(
        `Safe Browsing lookup ${isTimeout ? 'timed out' : 'failed'}: ${scrubProviderKeys(err)}`,
      );
    }
  }

  const ptKey = getPhishtankKey();
  let ptState = !consented ? 'not_run' : 'unavailable';
  let ptHit = false;
  if (ptKey && consented) {
    try {
      const match = await checkPhishtank(rawUrl);
      checked.push('phishtank');
      ptState = 'completed';
      if (match) {
        ptHit = true;
        add(
          'high',
          'PhishTank lists this URL as verified phishing',
          "PhishTank's community database marks the URL as verified and currently valid.",
          'known_bad_url',
          'threat_feed',
          'PhishTank',
        );
      }
    } catch (err) {
      const isTimeout =
        err instanceof Error &&
        (err.name === 'TimeoutError' || err.message.toLowerCase().includes('timed out'));
      ptState = isTimeout ? 'timed_out' : 'failed';
      notes.push(
        isTimeout
          ? 'PhishTank lookup timed out.'
          : `PhishTank lookup failed: ${scrubProviderKeys(err)}`,
      );
    }
  }

  // Layer 1: link shape
  const reg = registrable(host);
  const labels = host.split(/[.\-_]/).filter(Boolean);
  const dParts = domainParts(host, reg);
  const pth = (u.pathname + ' ' + u.search).toLowerCase();
  const genericKeyword = dParts.some((part) =>
    WORDS.some((word) => hasKeyword(part, word)),
  );
  const pathKeyword = WORDS.some((word) => hasKeyword(pth, word));
  const categoryMatches = Object.entries(KEYWORD_GROUPS)
    .filter(([, words]) =>
      dParts.some((part) => words.some((word) => hasKeyword(part, word))) ||
      words.some((word) => hasKeyword(pth, word)),
    )
    .map(([category]) => category);
  const domainKeyword = genericKeyword || pathKeyword || categoryMatches.length > 0;
  const rawIp = /^\d{1,3}(\.\d{1,3}){3}$/.test(host);

  let domainAgeState = rawIp
    ? 'unavailable'
    : !consented
      ? 'not_run'
      : 'unavailable';
  let domainAgeDays: number | null = null;
  let domainAgeHit = false;
  let rdapMissingDate = false;
  let domainAgeCached = false;

  if (!rawIp && consented) {
    try {
      const rdap = await rdapDomainAge(reg);
      domainAgeDays = rdap.ageDays;
      domainAgeCached = rdap.cached;
      if (domainAgeDays !== null) {
        domainAgeState = domainAgeCached ? 'cached' : 'completed';
        if (domainAgeDays < RDAP_NEW_DOMAIN_DAYS) {
          domainAgeHit = true;
          add(
            'medium',
            'Newly registered domain',
            `Domain '${reg}' was registered ${domainAgeDays} day(s) ago according to RDAP. Newly created domains are often used in short-lived scams.`,
            'suspicious_url',
            'https_domain_age',
            'RDAP Domain Registration',
          );
        }
      } else {
        rdapMissingDate = true;
        domainAgeState = 'unavailable';
      }
    } catch (err) {
      const isTimeout =
        err instanceof Error &&
        (err.name === 'TimeoutError' || err.message.toLowerCase().includes('timed out'));
      domainAgeState = isTimeout ? 'timed_out' : 'failed';
      notes.push(
        isTimeout
          ? 'RDAP domain-age lookup timed out.'
          : `RDAP lookup failed: ${scrubProviderKeys(err)}`,
      );
    }
  }

  if (scheme === 'http') {
    add(
      'medium',
      'Link is not encrypted (HTTP)',
      'Anything typed on this page can be seen by others.',
      'unencrypted_http',
      'https_domain_age',
    );
  }
  if (rawIp) {
    add(
      'high',
      'Numbers instead of a name',
      'Real websites rarely use a raw IP address.',
      'deceptive_url_structure',
      'domain_lookalike',
    );
  }
  if (u.username || u.password || rawUrl.split('/')[2]?.includes('@')) {
    add(
      'high',
      'Contains @ before the site name',
      'The real destination is hidden after the @.',
      'deceptive_url_structure',
      'url_parsing',
    );
  }
  if (host.includes('xn--')) {
    add(
      'high',
      'Look-alike characters',
      'The name can imitate a trusted brand.',
      'deceptive_url_structure',
      'domain_lookalike',
    );
  }
  if (SHORTENERS.has(host)) {
    add(
      'medium',
      'Shortened link',
      'You cannot see where it really leads.',
      'suspicious_url',
      'domain_lookalike',
    );
  }
  if (RISKY_TLD.test(host) && (scheme !== 'https' || domainKeyword || rawIp)) {
    add(
      'medium',
      'Risky domain ending',
      'Often used by short-lived scam sites.',
      'suspicious_url',
      'domain_lookalike',
    );
  }

  let brandFlagged = false;
  for (const [brand, real] of Object.entries(BRANDS)) {
    if (real.has(reg) || Array.from(real).some((r) => reg.endsWith('.' + r))) {
      continue;
    }
    const lookalikeHost = translateLeet(host);
    const exact = labels.some((t) => translateLeet(t) === brand);
    const inside =
      brand.length >= 6 && lookalikeHost.replace(/[.-]/g, '').includes(brand);
    if (exact || inside) {
      const cap = brand.charAt(0).toUpperCase() + brand.slice(1);
      add(
        exact ? 'high' : 'medium',
        `May imitate ${cap}`,
        `The name contains '${brand}' but the real site is not ${Array.from(real).sort()[0]}.`,
        'brand_impersonation',
        'domain_lookalike',
      );
      brandFlagged = true;
      break;
    }
  }
  if (!brandFlagged) {
    const pthSearch = (u.pathname + u.search).toLowerCase();
    for (const [brand, real] of Object.entries(BRANDS)) {
      if (brand.length >= 5 && pthSearch.includes(brand) && !real.has(reg)) {
        const cap = brand.charAt(0).toUpperCase() + brand.slice(1);
        add(
          'medium',
          `${cap} name used in the page path`,
          'Scam links often hide a brand name after the real site.',
          'brand_impersonation',
          'domain_lookalike',
        );
        break;
      }
    }
  }

  if (genericKeyword || pathKeyword) {
    add(
      'medium',
      genericKeyword ? 'Alarming words in the site name' : 'Sensitive account action in URL path',
      'Words like login, verify, or account are frequently used in credential-harvesting links.',
      'credential_phishing',
      'domain_lookalike',
    );
  }
  for (const category of categoryMatches) {
    const cap = category.toLowerCase().replace(/\b\w/g, (c) => c.toUpperCase());
    add(
      'medium',
      `${cap} wording in link`,
      `The address contains wording commonly used in ${category.toLowerCase()} scams.`,
      'credential_phishing',
      'domain_lookalike',
    );
  }
  if (host.split('.').length - 1 > 3) {
    add(
      'medium',
      'Too many sub-parts',
      'Long chains of dots hide the real site name.',
      'suspicious_url',
      'feature_extraction',
    );
  }
  if (rawUrl.length > 150) {
    add(
      'medium',
      'Very long link',
      'Long links can hide the real destination.',
      'suspicious_url',
      'feature_extraction',
    );
  }
  const portNum = u.port ? Number(u.port) : null;
  if (portNum && portNum !== 80 && portNum !== 443) {
    add(
      'medium',
      'Unusual port number',
      'Normal websites rarely need a custom port.',
      'suspicious_url',
      'feature_extraction',
    );
  }
  if (/[?&](url|redirect|redirect_uri|next|goto|link|target)=https?/i.test(u.search)) {
    add(
      'medium',
      'Link hides another link',
      'The address passes visitors on to a different website.',
      'deceptive_url_structure',
      'feature_extraction',
    );
  }

  let threatStepStatus = 'unavailable';
  let threatStepSummary = '';
  if (stepWarnings.threat_feed.length > 0) {
    threatStepStatus = 'warning_found';
    threatStepSummary = `Matched ${stepWarnings.threat_feed.length} threat-feed entry.`;
  } else if (
    !blocklistLoaded &&
    [gsbState, ptState].includes('timed_out') &&
    ![gsbState, ptState].includes('completed')
  ) {
    threatStepStatus = 'timed_out';
    threatStepSummary =
      'External reputation lookup timed out and local threat feed is unavailable.';
  } else if (
    !blocklistLoaded &&
    ['unavailable', 'not_run', 'failed'].includes(gsbState) &&
    ['unavailable', 'not_run', 'failed'].includes(ptState)
  ) {
    threatStepStatus = 'unavailable';
    threatStepSummary =
      'No reputation source completed: the local threat feed is unavailable and external checks are not configured, were not consented to, or failed.';
  } else {
    threatStepStatus = 'completed';
    threatStepSummary = `Checked ${checked.join(', ')} with no known threat match.`;
  }

  let ageNote = 'RDAP domain-age lookup could not be completed.';
  if (domainAgeState === 'completed') {
    ageNote = `RDAP reports domain age of ${domainAgeDays} day(s).`;
  } else if (domainAgeState === 'not_run') {
    ageNote = 'RDAP domain-age lookup was not run (external lookup consent unchecked).';
  } else if (rawIp) {
    ageNote = 'Domain-age lookup is not applicable to raw IP addresses.';
  } else if (rdapMissingDate) {
    ageNote = 'RDAP lookup returned no domain registration date.';
  } else if (domainAgeState === 'timed_out') {
    ageNote = 'RDAP domain-age lookup timed out.';
  } else if (domainAgeCached) {
    ageNote =
      'Domain-age result came from cached RDAP data; no RDAP request was made for this scan.';
  }

  const httpsPrefix =
    scheme === 'http'
      ? 'Unencrypted HTTP connection detected.'
      : 'Uses HTTPS encryption (note: scammers can also use HTTPS).';

  const httpsAgeStatus =
    scheme === 'http' || domainAgeHit
      ? 'warning_found'
      : ['timed_out', 'failed', 'not_run', 'unavailable'].includes(domainAgeState)
        ? domainAgeState
        : 'completed';

  const pipelineSteps: PipelineStep[] = [
    {
      id: 'url_parsing',
      name: 'URL parsing & normalization',
      status: stepWarnings.url_parsing.length ? 'warning_found' : 'completed',
      summary: stepWarnings.url_parsing.length
        ? `Normalized URL and flagged: ${stepWarnings.url_parsing.join(', ')}.`
        : 'Parsed scheme, host, and path without visiting the site.',
    },
    {
      id: 'feature_extraction',
      name: 'URL feature extraction',
      status: stepWarnings.feature_extraction.length ? 'warning_found' : 'completed',
      summary: stepWarnings.feature_extraction.length
        ? `Found ${stepWarnings.feature_extraction.length} structural warning(s): ${stepWarnings.feature_extraction.join(', ')}.`
        : 'No structural anomalies found in length, subdomains, port, or redirect parameters.',
    },
    {
      id: 'domain_lookalike',
      name: 'Domain & lookalike checks',
      status: stepWarnings.domain_lookalike.length ? 'warning_found' : 'completed',
      summary: stepWarnings.domain_lookalike.length
        ? `Flagged lookalike/domain risk: ${stepWarnings.domain_lookalike.join(', ')}.`
        : 'No brand imitation, punycode, raw IP, or scam-keyword patterns found.',
    },
    {
      id: 'https_domain_age',
      name: 'HTTPS & domain-age checks',
      status: httpsAgeStatus,
      summary: `${httpsPrefix} ${ageNote}`,
    },
    {
      id: 'threat_feed',
      name: 'Threat-feed lookup',
      status: threatStepStatus,
      summary: threatStepSummary,
    },
  ];

  const externalRan: string[] = [];
  const externalCached: string[] = [];
  if (gsbState === 'completed') externalRan.push('Google Safe Browsing');
  if (ptState === 'completed') externalRan.push('PhishTank');
  if (domainAgeState === 'completed') externalRan.push('Domain Age / RDAP');
  else if (domainAgeState === 'cached') externalCached.push('Domain Age / RDAP');

  const localRan = [
    'URL Structure & Lookalike Checks',
    ...(blocklistLoaded ? ['Local Threat Feed'] : []),
  ];
  const configuredExt = {
    safe_browsing: Boolean(gsbKey),
    phishtank: Boolean(ptKey),
    rdap: !rawIp,
  };

  const providerResults: ProviderResult[] = (
    [
      ['safe_browsing', gsbHit ? 'warning_found' : gsbState, 'url'],
      ['phishtank', ptHit ? 'warning_found' : ptState, 'url'],
      ['rdap', domainAgeHit ? 'warning_found' : domainAgeState, 'domain'],
    ] as const
  ).map(([provider, legacyStatus, dataSent]) => {
    const statusMap: Record<string, string> = {
      completed: 'ok',
      warning_found: 'ok',
      cached: 'ok',
      unavailable: 'not_configured',
      not_run: !consented ? 'skipped_no_consent' : 'not_run',
    };
    const normalizedStatus =
      statusMap[legacyStatus] ??
      (['failed', 'timed_out', 'rate_limited', 'quota_exhausted'].includes(legacyStatus)
        ? legacyStatus
        : 'failed');
    const verdict =
      legacyStatus === 'warning_found'
        ? 'match'
        : provider === 'rdap' && ['completed', 'cached'].includes(legacyStatus)
          ? 'context'
          : ['completed', 'cached'].includes(legacyStatus)
            ? 'no_match'
            : 'unknown';
    const summaries: Record<string, string> = {
      safe_browsing: 'Google Safe Browsing URL reputation lookup.',
      phishtank: 'PhishTank URL reputation lookup.',
      rdap: 'Domain registration metadata lookup.',
    };
    return {
      provider,
      status: normalizedStatus,
      verdict,
      summary: summaries[provider],
      data_sent: consented && configuredExt[provider] ? dataSent : 'none',
      cached: legacyStatus === 'cached',
    };
  });

  let extSummary = '';
  if (!consented) {
    extSummary =
      'External lookups were not run because external lookup consent was off. ' +
      (blocklistLoaded
        ? 'Local URL heuristics and the local threat feed still ran.'
        : 'Local URL heuristics still ran (local threat feed is unavailable).');
  } else if (externalRan.length > 0 || externalCached.length > 0) {
    const parts: string[] = [];
    if (externalRan.length > 0) {
      parts.push(`External providers that ran: ${externalRan.join(', ')}.`);
    }
    if (externalCached.length > 0) {
      parts.push(
        `Cached provider results used (no request this scan): ${externalCached.join(', ')}.`,
      );
    }
    extSummary = parts.join(' ');
  } else {
    extSummary =
      'External consent was granted, but no external provider could complete a lookup ' +
      '(API keys may be unconfigured, or RDAP/provider requests failed or timed out). ' +
      (blocklistLoaded
        ? 'Local URL heuristics and the local threat feed still ran.'
        : 'Local URL heuristics still ran.');
  }

  const sevRank: Record<string, number> = { high: 0, medium: 1, low: 2 };
  const prioritized = [...found].sort((a, b) => {
    const aKnown = a.type === 'known_bad_url' ? 0 : 1;
    const bKnown = b.type === 'known_bad_url' ? 0 : 1;
    if (aKnown !== bKnown) return aKnown - bKnown;
    return (sevRank[a.severity] ?? 3) - (sevRank[b.severity] ?? 3);
  });

  const heuristicsHit =
    stepWarnings.url_parsing.length > 0 ||
    stepWarnings.feature_extraction.length > 0 ||
    stepWarnings.domain_lookalike.length > 0 ||
    scheme === 'http';

  return {
    indicators: prioritized.slice(0, 8),
    error: notes.join('; ') || null,
    ran: checked.length > 0,
    sources: checked,
    pipeline_steps: pipelineSteps,
    external_lookups: {
      consented,
      configured: configuredExt,
      ran: externalRan,
      cached: externalCached,
      local_ran: localRan,
      summary: extSummary,
      provider_results: providerResults,
      statuses: {
        safe_browsing: gsbHit ? 'warning_found' : gsbState,
        phishtank: ptHit ? 'warning_found' : ptState,
        domain_age: domainAgeHit ? 'warning_found' : domainAgeState,
      },
    },
    source_statuses: {
      blocklist: blocklistLoaded ? 'completed' : 'unavailable',
      safe_browsing: gsbState,
      phishtank: ptState,
      domain_age: domainAgeState,
      domain_age_cached: domainAgeCached,
      domain_age_days: domainAgeDays,
      domain_age_raw_ip: rawIp,
      domain_age_missing_date: rdapMissingDate,
      blocklist_hit: blocklistHit,
      gsb_hit: gsbHit,
      phishtank_hit: ptHit,
      domain_age_hit: domainAgeHit,
      heuristics_hit: heuristicsHit,
    },
  };
}

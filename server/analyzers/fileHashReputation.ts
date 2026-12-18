import type { EngineStatus, Indicator, ProviderResult } from '../types.ts';

export function malwarebazaarKey(): string {
  return (process.env.MALWAREBAZAAR_AUTH_KEY || '').trim();
}

export function configured(): { circl_hashlookup: boolean; malwarebazaar: boolean } {
  return {
    circl_hashlookup: true,
    malwarebazaar: Boolean(malwarebazaarKey()),
  };
}

async function queryCircl(
  hashValue: string,
): Promise<{ status: string; detail: string }> {
  const url = `https://hashlookup.circl.lu/lookup/sha256/${encodeURIComponent(hashValue)}`;
  const resp = await fetch(url, {
    headers: { Accept: 'application/json', 'User-Agent': 'NexGuard/1.0' },
    signal: AbortSignal.timeout(4000),
  });
  if (resp.status === 404) {
    return {
      status: 'completed',
      detail: 'No record for this SHA-256 in CIRCL hashlookup.',
    };
  }
  if (resp.status === 429) {
    return {
      status: 'failed',
      detail: 'CIRCL hashlookup rate limit reached.',
    };
  }
  if (!resp.ok) throw new Error(`CIRCL HTTP ${resp.status}`);
  const payload = (await resp.json()) as Record<string, unknown>;
  if (String(payload['SHA-256'] || '').toLowerCase() !== hashValue.toLowerCase()) {
    throw new Error('Unexpected CIRCL hashlookup response');
  }
  const source = String(payload.source || payload.db || 'known-file database').slice(0, 80);
  return {
    status: 'completed',
    detail: `Hash record found in CIRCL hashlookup (${source}); this does not indicate malware.`,
  };
}

async function queryMalwareBazaar(
  hashValue: string,
): Promise<{ status: string; detail: string }> {
  const key = malwarebazaarKey();
  if (!key) {
    return { status: 'unavailable', detail: 'MalwareBazaar is not configured.' };
  }
  const form = new URLSearchParams({ query: 'get_info', hash: hashValue });
  const resp = await fetch('https://mb-api.abuse.ch/api/v1/', {
    method: 'POST',
    headers: {
      'Auth-Key': key,
      'Content-Type': 'application/x-www-form-urlencoded',
      'User-Agent': 'NexGuard/1.0',
    },
    body: form.toString(),
    signal: AbortSignal.timeout(4000),
  });
  if (!resp.ok) throw new Error(`MalwareBazaar HTTP ${resp.status}`);
  const payload = (await resp.json()) as Record<string, unknown>;
  const status = payload.query_status;
  if (status === 'hash_not_found') {
    return {
      status: 'completed',
      detail: 'No matching known malware sample in MalwareBazaar.',
    };
  }
  if (status !== 'ok' || !Array.isArray(payload.data)) {
    throw new Error('MalwareBazaar did not return a valid hash result');
  }
  const sample = (payload.data[0] as Record<string, unknown>) || {};
  const family = String(sample.signature || '').slice(0, 80);
  let detail = 'SHA-256 matched a sample listed in MalwareBazaar.';
  if (family) detail += ` Reported family/signature: ${family}.`;
  return { status: 'warning_found', detail };
}

export async function lookupSha256(
  hashValue: string,
  consent = false,
): Promise<{
  consented: boolean;
  data_sent: string;
  configured: { circl_hashlookup: boolean; malwarebazaar: boolean };
  ran: string[];
  cached: string[];
  statuses: Record<string, string>;
  details: Record<string, string>;
  provider_results: ProviderResult[];
  summary: string;
  engines: EngineStatus[];
  indicators: Indicator[];
}> {
  const consented = consent === true;
  const cfg = configured();
  const statuses: Record<string, string> = {
    circl_hashlookup: !consented ? 'not_run' : 'failed',
    malwarebazaar: !consented
      ? 'not_run'
      : cfg.malwarebazaar
        ? 'failed'
        : 'unavailable',
  };
  const details: Record<string, string> = {
    circl_hashlookup: !consented
      ? 'Not run because external hash lookup consent is off.'
      : 'CIRCL lookup failed.',
    malwarebazaar: !consented
      ? 'Not run because external hash lookup consent is off.'
      : 'MalwareBazaar is not configured.',
  };

  if (consented && hashValue.length === 64) {
    const tasks: Array<
      ['circl_hashlookup' | 'malwarebazaar', (h: string) => Promise<{ status: string; detail: string }>]
    > = [['circl_hashlookup', queryCircl]];
    if (cfg.malwarebazaar) tasks.push(['malwarebazaar', queryMalwareBazaar]);

    await Promise.all(
      tasks.map(async ([provider, fn]) => {
        try {
          const res = await fn(hashValue);
          statuses[provider] = res.status;
          details[provider] = res.detail;
        } catch (err) {
          const isTimeout =
            err instanceof Error &&
            (err.name === 'TimeoutError' || err.message.toLowerCase().includes('timed out'));
          statuses[provider] = isTimeout ? 'timed_out' : 'failed';
          details[provider] = isTimeout
            ? `${provider} lookup timed out.`
            : `${provider} lookup failed or was rate-limited.`;
        }
      }),
    );
  }

  const engines: EngineStatus[] = [
    {
      id: 'circl_hashlookup',
      name: 'CIRCL hashlookup',
      scope: 'external',
      status: statuses.circl_hashlookup,
      detail: details.circl_hashlookup,
    },
    {
      id: 'malwarebazaar',
      name: 'MalwareBazaar hash reputation',
      scope: 'external',
      status: statuses.malwarebazaar,
      detail: details.malwarebazaar,
    },
  ];

  const indicators: Indicator[] = [];
  if (statuses.malwarebazaar === 'warning_found') {
    indicators.push({
      type: 'known_malware_hash',
      severity: 'high',
      title: 'File hash matches a known malware sample',
      evidence: details.malwarebazaar,
      source: 'MalwareBazaar',
    });
  }

  const ran = engines
    .filter((e) => e.status === 'completed' || e.status === 'warning_found')
    .map((e) => e.name);

  let summary = '';
  if (!consented) {
    summary =
      'External hash lookups were not run because consent is off. The file itself was not sent to any reputation provider.';
  } else {
    summary =
      'Only this file\'s SHA-256 fingerprint was sent to the external provider(s); file contents were not uploaded. A hash can still identify a known file. ';
    summary +=
      ran.length > 0
        ? 'Providers that completed: ' + ran.join(', ') + '.'
        : 'No external hash lookup completed; local checks still ran.';
  }

  const providerResults: ProviderResult[] = (['circl_hashlookup', 'malwarebazaar'] as const).map(
    (provider) => {
      const oldStatus = statuses[provider];
      const statusMap: Record<string, string> = {
        completed: 'ok',
        warning_found: 'ok',
        unavailable: 'not_configured',
        not_run: !consented ? 'skipped_no_consent' : 'not_run',
      };
      const normStatus = statusMap[oldStatus] ?? oldStatus;
      const verdict =
        provider === 'circl_hashlookup' && oldStatus === 'completed'
          ? 'context'
          : oldStatus === 'warning_found'
            ? 'match'
            : oldStatus === 'completed'
              ? 'no_match'
              : 'unknown';
      return {
        provider,
        status: normStatus,
        verdict,
        summary: details[provider],
        data_sent:
          consented && (cfg[provider] || provider === 'circl_hashlookup')
            ? 'sha256_only'
            : 'none',
      };
    },
  );

  return {
    consented,
    data_sent: consented ? 'sha256_only' : 'none',
    configured: cfg,
    ran,
    cached: [],
    statuses,
    details,
    provider_results: providerResults,
    summary,
    engines,
    indicators,
  };
}

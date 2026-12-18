import type { Indicator, WhyBreakdown, WhyBreakdownItem } from './types.ts';

export const POINTS: Record<string, number> = {
  extension_mismatch: 25,
  suspicious_archive: 25,
  office_macro: 25,
  yara_match: 35,
  high_entropy_packed: 25,
  pe_packer: 25,
  brand_impersonation: 30,
  credential_phishing: 25,
  deceptive_url_structure: 25,
  suspicious_url: 20,
  unencrypted_http: 15,
  sensitive_permissions: 15,
  apk_risk: 20,
  known_bad_url: 100,
  known_malware_hash: 100,
};

export const SOURCE_LABELS: Record<string, string> = {
  yara_match: 'YARA Pattern Rules',
  extension_mismatch: 'File Structure Analyzer',
  suspicious_archive: 'Archive Safety Analyzer',
  office_macro: 'Office Macro Analyzer',
  high_entropy_packed: 'Entropy & Packing Analyzer',
  pe_packer: 'PE Binary Section Analyzer',
  sensitive_permissions: 'APK Permission Analyzer',
  apk_risk: 'APK Static Analyzer',
  known_bad_url: 'Threat Feed / Reputation',
  known_malware_hash: 'MalwareBazaar Hash Reputation',
  brand_impersonation: 'Brand Lookalike Detector',
  credential_phishing: 'Phishing Intent Analyzer',
  deceptive_url_structure: 'URL Structure Analyzer',
  unencrypted_http: 'Transport Security Check',
  suspicious_url: 'URL Heuristic Analyzer',
};

export const CONFIDENCE_LABELS: Record<string, string> = {
  known_bad_url: 'High',
  known_malware_hash: 'High',
  extension_mismatch: 'High',
  suspicious_archive: 'High',
  brand_impersonation: 'High',
  deceptive_url_structure: 'High',
  credential_phishing: 'Medium',
  high_entropy_packed: 'Medium',
  pe_packer: 'Medium',
  office_macro: 'Medium',
  yara_match: 'Medium',
  sensitive_permissions: 'Medium',
  apk_risk: 'Medium',
  suspicious_url: 'Medium',
  unencrypted_http: 'Low',
};

export function computeRisk(indicators: Indicator[]): { score: number; level: string } {
  const uniqueTypes = new Set(indicators.map((i) => i.type));
  let score = 0;
  for (const t of uniqueTypes) {
    score += POINTS[t] ?? 0;
  }

  let level =
    score <= 30 ? 'LOW' : score <= 60 ? 'MEDIUM' : score <= 80 ? 'HIGH' : 'CRITICAL';

  if (indicators.some((i) => i.severity === 'high') && level === 'LOW') {
    level = 'MEDIUM';
  }
  if (level === 'MEDIUM' && score < 31) {
    score = 31;
  }
  if (level === 'HIGH' && score < 61) {
    score = 61;
  }
  return { score: Math.min(100, score), level };
}

export function buildWhyBreakdown(
  indicators: Indicator[],
  risk?: { score: number; level: string },
): WhyBreakdown {
  const resolvedRisk = risk ?? computeRisk(indicators);
  const seenTypes = new Set<string>();
  const items: WhyBreakdownItem[] = [];

  for (const ind of indicators) {
    const typ = ind.type || 'unknown';
    const sev = String(ind.severity || 'low').toLowerCase();
    const source = ind.source || SOURCE_LABELS[typ] || 'NexGuard Analyzer';
    const confidence =
      ind.confidence || (sev === 'high' ? 'High' : CONFIDENCE_LABELS[typ] || 'Low');
    const basePoints = POINTS[typ] ?? 0;
    let contribution = 0;
    let note = '';

    if (!seenTypes.has(typ)) {
      seenTypes.add(typ);
      contribution = basePoints;
      note = contribution ? `+${contribution} points` : 'Severity rule';
    } else {
      contribution = 0;
      note = `Included in ${typ.replace(/_/g, ' ')} category (+${basePoints} already counted)`;
    }

    items.push({
      type: typ,
      severity: sev,
      title: ind.title || 'Finding',
      evidence: ind.evidence || '',
      source,
      confidence,
      score_contribution: contribution,
      contribution_note: note,
    });
  }

  return {
    score: resolvedRisk.score,
    level: resolvedRisk.level,
    findings: items,
  };
}

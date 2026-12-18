import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import type { Indicator } from '../types.ts';

interface YaraStringPattern {
  id: string;
  value: string;
  nocase: boolean;
}

interface ParsedYaraRule {
  name: string;
  description: string;
  strings: YaraStringPattern[];
  condition: 'any' | 'all';
}

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const RULES_PATH = path.resolve(__dirname, '..', 'rules.yar');

let compiledRules: ParsedYaraRule[] | null = null;
let loadError: string | null = null;

function unescapeYaraLiteral(raw: string): string {
  return raw
    .replace(/\\\\/g, '\\')
    .replace(/\\"/g, '"')
    .replace(/\\n/g, '\n')
    .replace(/\\r/g, '\r')
    .replace(/\\t/g, '\t');
}

function parseYaraFile(content: string): ParsedYaraRule[] {
  const rules: ParsedYaraRule[] = [];
  const headerRegex = /rule\s+([A-Za-z0-9_]+)\s*\{/g;
  let match: RegExpExecArray | null;

  while ((match = headerRegex.exec(content)) !== null) {
    const name = match[1];
    const bodyStart = headerRegex.lastIndex;
    let depth = 1;
    let inString = false;
    let escaped = false;
    let i = bodyStart;

    while (i < content.length && depth > 0) {
      const ch = content[i];
      if (inString) {
        if (escaped) {
          escaped = false;
        } else if (ch === '\\') {
          escaped = true;
        } else if (ch === '"') {
          inString = false;
        }
      } else if (ch === '"') {
        inString = true;
      } else if (ch === '{') {
        depth += 1;
      } else if (ch === '}') {
        depth -= 1;
        if (depth === 0) break;
      }
      i += 1;
    }

    if (depth !== 0) break;
    const body = content.slice(bodyStart, i);
    headerRegex.lastIndex = i + 1;

    const descMatch = body.match(/description\s*=\s*"((?:[^"\\]|\\.)*)"/);
    const description = descMatch ? unescapeYaraLiteral(descMatch[1]) : '';

    const stringsSectionMatch = body.match(/strings:\s*([\s\S]*?)(?:condition:|$)/);
    const conditionMatch = body.match(/condition:\s*([\s\S]*?)$/);
    const condText = (conditionMatch?.[1] || '').trim().toLowerCase();
    const condition: 'any' | 'all' = condText.includes('all of') ? 'all' : 'any';

    const strings: YaraStringPattern[] = [];
    if (stringsSectionMatch) {
      const strRegex = /(\$[A-Za-z0-9_]+)\s*=\s*"((?:[^"\\]|\\.)*)"(\s+nocase)?/g;
      let strMatch: RegExpExecArray | null;
      while ((strMatch = strRegex.exec(stringsSectionMatch[1])) !== null) {
        strings.push({
          id: strMatch[1],
          value: unescapeYaraLiteral(strMatch[2]),
          nocase: Boolean(strMatch[3]),
        });
      }
    }

    if (strings.length > 0) {
      rules.push({ name, description, strings, condition });
    }
  }
  return rules;
}

try {
  if (fs.existsSync(RULES_PATH)) {
    const raw = fs.readFileSync(RULES_PATH, 'utf8');
    compiledRules = parseYaraFile(raw);
  } else {
    loadError = 'rules.yar not found';
  }
} catch (err) {
  loadError = `rules.yar could not be compiled: ${err instanceof Error ? err.message : String(err)}`;
}

export const AVAILABLE = compiledRules !== null && compiledRules.length > 0;
export const ERROR = loadError;

const HIGH_SEVERITY_YARA_RULES = new Set([
  'EICAR_Test_File',
  'Suspicious_Download_And_Run_Commands',
  'Suspicious_Shell_Reverse_Command',
  'Cryptominer_Stratum_Indicator',
]);

export function yaraScan(filePath: string): {
  indicators: Indicator[];
  error: string | null;
  ran: boolean;
  engine_status: string;
} {
  if (!AVAILABLE || !compiledRules) {
    return { indicators: [], error: null, ran: false, engine_status: 'unavailable' };
  }

  try {
    const buf = fs.readFileSync(filePath);
    const textLatin1 = buf.toString('latin1');
    const textLower = textLatin1.toLowerCase();
    const indicators: Indicator[] = [];

    for (const rule of compiledRules) {
      let matchedCount = 0;
      for (const pat of rule.strings) {
        const found = pat.nocase
          ? textLower.includes(pat.value.toLowerCase())
          : textLatin1.includes(pat.value);
        if (found) matchedCount += 1;
      }
      const ruleHit =
        rule.condition === 'all'
          ? matchedCount === rule.strings.length
          : matchedCount > 0;

      if (ruleHit) {
        indicators.push({
          type: 'yara_match',
          severity: HIGH_SEVERITY_YARA_RULES.has(rule.name) ? 'high' : 'medium',
          title: `Rule matched: ${rule.name}`,
          evidence: rule.description,
        });
      }
    }

    return {
      indicators,
      error: null,
      ran: true,
      engine_status: 'completed',
    };
  } catch (err) {
    return {
      indicators: [],
      error: `YARA failed: ${err instanceof Error ? err.message : String(err)}`,
      ran: false,
      engine_status: 'failed',
    };
  }
}

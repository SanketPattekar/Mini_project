import crypto from 'node:crypto';
import AdmZip from 'adm-zip';
import type { Indicator } from '../types.ts';

export const AVAILABLE = true;

const MAX_MANIFEST = 1024 * 1024;
const NO_INDEX = 0xffffffff;

const SENSITIVE: Record<string, [string, string]> = {
  'android.permission.CAMERA': ['medium', 'Can use the camera'],
  'android.permission.RECORD_AUDIO': ['medium', 'Can record sound with the microphone'],
  'android.permission.READ_SMS': ['medium', 'Can read your text messages'],
  'android.permission.SEND_SMS': ['medium', 'Can send text messages (may cost money)'],
  'android.permission.RECEIVE_SMS': ['high', 'Can intercept incoming SMS messages'],
  'android.permission.READ_CONTACTS': ['medium', 'Can read your contacts'],
  'android.permission.READ_CALL_LOG': ['medium', 'Can read call history'],
  'android.permission.ACCESS_FINE_LOCATION': ['medium', 'Can know your exact location'],
  'android.permission.REQUEST_INSTALL_PACKAGES': [
    'high',
    'Can request installation of other apps',
  ],
  'android.permission.SYSTEM_ALERT_WINDOW': ['high', 'Can draw overlays on top of other apps'],
  'android.permission.BIND_ACCESSIBILITY_SERVICE': [
    'high',
    'Requests Accessibility Service control',
  ],
  'android.permission.WRITE_SETTINGS': ['medium', 'Can modify system settings'],
};

interface ManifestElement {
  tag: string;
  attrs: Record<string, string>;
}

function parseBinaryXmlElements(data: Buffer): ManifestElement[] {
  const u16 = (p: number) => data.readUInt16LE(p);
  const u32 = (p: number) => data.readUInt32LE(p);

  const length8 = (p: number, end: number): [number, number] => {
    if (p >= end) throw new Error('Truncated string');
    const n = data[p];
    if (n & 0x80) {
      if (p + 1 >= end) throw new Error('Truncated string');
      return [((n & 0x7f) << 8) | data[p + 1], p + 2];
    }
    return [n, p + 1];
  };

  const length16 = (p: number, end: number): [number, number] => {
    if (p + 2 > end) throw new Error('Truncated string');
    const n = u16(p);
    if (n & 0x8000) {
      if (p + 4 > end) throw new Error('Truncated string');
      return [((n & 0x7fff) << 16) | u16(p + 2), p + 4];
    }
    return [n, p + 2];
  };

  if (data.length < 8 || u16(0) !== 3 || u32(4) !== data.length) {
    throw new Error('Invalid binary XML');
  }

  let strings: string[] = [];
  const getStr = (index: number): string => {
    if (index === NO_INDEX) return '';
    if (index >= strings.length) throw new Error('Invalid string index');
    return strings[index];
  };

  let p = u16(2);
  let chunks = 0;
  if (p < 8) throw new Error('Invalid header');

  const elements: ManifestElement[] = [];

  while (p < data.length) {
    chunks += 1;
    if (chunks > 8192 || p + 8 > data.length) {
      throw new Error('Too many or truncated chunks');
    }
    const typ = u16(p);
    const header = u16(p + 2);
    const size = u32(p + 4);
    const end = p + size;
    if (header < 8 || size < header || end > data.length) {
      throw new Error('Invalid chunk');
    }

    if (typ === 1) {
      if (header < 28) throw new Error('Invalid string pool');
      const count = u32(p + 8);
      const flags = u32(p + 16);
      const start = u32(p + 20);
      if (count > 4096 || header + count * 4 > start || start > size) {
        throw new Error('Invalid string offsets');
      }
      strings = [];
      for (let i = 0; i < count; i++) {
        let q = p + start + u32(p + header + 4 * i);
        if (q < p + start || q >= end) throw new Error('Invalid string offset');
        let n = 0;
        let encoding: BufferEncoding = 'utf16le';
        if (flags & 0x100) {
          [, q] = length8(q, end);
          [n, q] = length8(q, end);
          encoding = 'utf8';
        } else {
          [n, q] = length16(q, end);
          n *= 2;
          encoding = 'utf16le';
        }
        if (n > 65536 || q + n > end) throw new Error('Invalid string length');
        strings.push(data.subarray(q, q + n).toString(encoding));
      }
    } else if (typ === 0x102) {
      if (header < 16 || p + 36 > end) throw new Error('Invalid element');
      const ext = p + header;
      if (ext + 20 > end) throw new Error('Invalid attributes');
      const name = getStr(u32(ext + 4));
      const offset = u16(ext + 8);
      const width = u16(ext + 10);
      const count = u16(ext + 12);
      if (width < 20 || count > 256 || offset < 20 || ext + offset + width * count > end) {
        throw new Error('Invalid attributes');
      }
      const attrs: Record<string, string> = {};
      for (let i = 0; i < count; i++) {
        const a = ext + offset + i * width;
        const key = getStr(u32(a + 4));
        const raw = u32(a + 8);
        const kind = data[a + 15];
        const value = u32(a + 16);
        let val: string;
        if (raw !== NO_INDEX) {
          val = getStr(raw);
        } else if (kind === 3) {
          val = getStr(value);
        } else if (kind === 0x12) {
          val = value ? 'true' : 'false';
        } else if (kind === 0x10 || kind === 0x11) {
          val = String(value);
        } else {
          continue;
        }
        attrs[key] = val.slice(0, 300);
      }
      elements.push({ tag: name, attrs });
    }
    p = end;
  }

  return elements;
}

function parsePlainXmlElements(xmlText: string): ManifestElement[] {
  if (/<!DOCTYPE|<!ENTITY/i.test(xmlText)) {
    throw new Error('Unsupported XML declarations');
  }
  const elements: ManifestElement[] = [];
  const tagRe = /<([A-Za-z0-9_.:-]+)([^>]*?)\/?>/g;
  let m: RegExpExecArray | null;
  while ((m = tagRe.exec(xmlText)) !== null) {
    if (m[1].startsWith('?') || m[1].startsWith('!')) continue;
    const tag = m[1].split(':').pop() || m[1];
    const attrStr = m[2];
    const attrs: Record<string, string> = {};
    const attrRe = /([A-Za-z0-9_.:-]+)\s*=\s*"([^"]*)"/g;
    let a: RegExpExecArray | null;
    while ((a = attrRe.exec(attrStr)) !== null) {
      const k = a[1].split(':').pop() || a[1];
      attrs[k] = a[2].slice(0, 300);
    }
    elements.push({ tag, attrs });
  }
  return elements;
}

export function apkAnalyze(filePath: string): {
  indicators: Indicator[];
  metadata: Record<string, unknown> | null;
  error: string | null;
} {
  try {
    const zip = new AdmZip(filePath);
    const entries = zip.getEntries();
    const manifests = entries.filter((e) => e.entryName === 'AndroidManifest.xml');
    if (manifests.length !== 1) {
      throw new Error('Manifest missing or duplicated');
    }
    const entry = manifests[0];
    if (
      entry.header.size > MAX_MANIFEST ||
      entry.header.size > Math.max(4096, entry.header.compressedSize * 50)
    ) {
      throw new Error('Manifest exceeds limits');
    }
    const data = entry.getData();
    if (data.length > MAX_MANIFEST) {
      throw new Error('Manifest exceeds limits');
    }

    const trimmed = data.toString('utf8').trimStart();
    const elements = trimmed.startsWith('<')
      ? parsePlainXmlElements(data.toString('utf8'))
      : parseBinaryXmlElements(data);

    const metadata: Record<string, unknown> = {
      manifest_parsed: false,
      debuggable: false,
      exported_activities: 0,
      exported_services: 0,
      exported_receivers: 0,
      exported_providers: 0,
      requested_permissions: 0,
      cert_sha256: 'Not verified',
      cert_subject: 'Unavailable',
    };

    const certEntries = entries.filter((e) => {
      const up = e.entryName.toUpperCase();
      return (
        up.startsWith('META-INF/') &&
        (up.endsWith('.RSA') || up.endsWith('.DSA') || up.endsWith('.EC'))
      );
    });
    metadata.v1_signature_block_present = certEntries.length > 0;
    if (certEntries.length > 0) {
      try {
        const certBytes = certEntries[0].getData();
        if (certBytes.length > 0) {
          metadata.cert_sha256 = crypto
            .createHash('sha256')
            .update(certBytes)
            .digest('hex');
        }
      } catch {
        // Keep Not verified
      }
    }

    const permissions: string[] = [];
    for (let index = 0; index < elements.length; index++) {
      if (index >= 8192) throw new Error('Too many manifest elements');
      const { tag, attrs } = elements[index];
      if (tag === 'manifest') {
        metadata.manifest_parsed = true;
        metadata.package_name = attrs.package || 'Unknown';
        metadata.version_name = attrs.versionName || 'Unknown';
        metadata.version_code = attrs.versionCode || 'Unknown';
      } else if (tag === 'uses-sdk') {
        metadata.min_sdk = attrs.minSdkVersion || 'Unknown';
        metadata.target_sdk = attrs.targetSdkVersion || 'Unknown';
      } else if (tag === 'uses-permission' || tag === 'uses-permission-sdk-23') {
        if (attrs.name) permissions.push(attrs.name);
      } else if (tag === 'application') {
        metadata.debuggable = (attrs.debuggable || '').toLowerCase() === 'true';
      } else if (
        ['activity', 'activity-alias', 'service', 'receiver', 'provider'].includes(tag) &&
        (attrs.exported || '').toLowerCase() === 'true'
      ) {
        const map: Record<string, string> = {
          activity: 'exported_activities',
          'activity-alias': 'exported_activities',
          service: 'exported_services',
          receiver: 'exported_receivers',
          provider: 'exported_providers',
        };
        const key = map[tag];
        metadata[key] = Number(metadata[key] || 0) + 1;
      }
    }

    if (!metadata.manifest_parsed) {
      throw new Error('Invalid manifest');
    }

    metadata.requested_permissions = permissions.length;
    metadata.exported_total =
      Number(metadata.exported_activities) +
      Number(metadata.exported_services) +
      Number(metadata.exported_receivers) +
      Number(metadata.exported_providers);
    metadata.exported_scope = 'Explicit declarations only';

    const indicators: Indicator[] = [];
    for (const p of permissions) {
      if (p in SENSITIVE) {
        const [sev, title] = SENSITIVE[p];
        indicators.push({
          type: sev === 'high' ? 'apk_risk' : 'sensitive_permissions',
          severity: sev,
          title,
          evidence: `${p} (static permission signal; legitimate apps may also request this).`,
        });
      }
    }

    if (metadata.debuggable) {
      indicators.push({
        type: 'apk_risk',
        severity: 'medium',
        title: 'APK is marked debuggable',
        evidence:
          'Manifest sets android:debuggable=true. Static signal only; debugging builds should not be distributed as release apps.',
      });
    }

    if (Number(metadata.exported_providers) > 0) {
      indicators.push({
        type: 'apk_risk',
        severity: 'medium',
        title: 'APK exposes exported ContentProvider(s)',
        evidence: `${metadata.exported_providers} exported provider(s) can be queried by other apps if unprotected. Static signal only; does not prove maliciousness.`,
      });
    }

    return { indicators, metadata, error: null };
  } catch {
    return {
      indicators: [],
      metadata: null,
      error: 'APK manifest could not be read within safety limits.',
    };
  }
}

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import AdmZip from 'adm-zip';
import type { Indicator } from '../types.ts';

const MAGIC: Array<[string, Buffer]> = [
  ['PDF', Buffer.from('%PDF')],
  ['ZIP', Buffer.from([0x50, 0x4b, 0x03, 0x04])],
  ['EXE', Buffer.from('MZ')],
  ['PNG', Buffer.from([0x89, 0x50, 0x4e, 0x47])],
  ['JPG', Buffer.from([0xff, 0xd8, 0xff])],
  ['GIF', Buffer.from('GIF8')],
  ['RAR', Buffer.from('Rar!')],
  ['7Z', Buffer.from([0x37, 0x7a, 0xbc, 0xaf])],
  ['ELF', Buffer.from([0x7f, 0x45, 0x4c, 0x46])],
  ['BMP', Buffer.from('BM')],
  ['GZ', Buffer.from([0x1f, 0x8b])],
  ['RTF', Buffer.from('{\\rtf')],
  ['OLE', Buffer.from([0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1])],
];

const EXPECTED: Record<string, string> = {
  pdf: 'PDF',
  png: 'PNG',
  jpg: 'JPG',
  jpeg: 'JPG',
  gif: 'GIF',
  zip: 'ZIP',
  apk: 'ZIP',
  docx: 'ZIP',
  xlsx: 'ZIP',
  pptx: 'ZIP',
  docm: 'ZIP',
  xlsm: 'ZIP',
  pptm: 'ZIP',
  jar: 'ZIP',
  exe: 'EXE',
  dll: 'EXE',
  scr: 'EXE',
  rar: 'RAR',
  '7z': '7Z',
  bmp: 'BMP',
  gz: 'GZ',
  rtf: 'RTF',
  webp: 'WEBP',
  tar: 'TAR',
  doc: 'OLE',
  xls: 'OLE',
  ppt: 'OLE',
  msi: 'OLE',
};

export const DOC_THEN_PROGRAM =
  /\.(pdf|docx?|xlsx?|pptx?|jpe?g|png|gif|txt|mp3|mp4)\.(exe|scr|bat|cmd|js|vbs|jar|msi|ps1|apk)$/i;

const ARCHIVE_MAX_ENTRIES = Number(process.env.ARCHIVE_MAX_ENTRIES || '2000');
const ARCHIVE_MAX_UNCOMPRESSED_BYTES =
  Number(process.env.ARCHIVE_MAX_UNCOMPRESSED_MB || '2048') * 1024 * 1024;
const ARCHIVE_MAX_RATIO = Number(process.env.ARCHIVE_MAX_RATIO || '100');
const ARCHIVE_RATIO_MIN_BYTES = 10 * 1024 * 1024;
const ARCHIVE_MAX_DEPTH = Number(process.env.ARCHIVE_MAX_DEPTH || '2');
const ARCHIVE_SCAN_SECONDS = Number(process.env.ARCHIVE_SCAN_SECONDS || '5.0');
const ARCHIVE_NESTED_MAX_BYTES =
  Number(process.env.ARCHIVE_NESTED_MAX_MB || '16') * 1024 * 1024;

const ZIP_NESTED_EXT = ['.zip', '.tar', '.tgz', '.gz'];
const UNSUPPORTED_NESTED_EXT = ['.rar', '.7z', '.iso'];
const ZIP_EXEC_EXT = [
  '.exe',
  '.scr',
  '.bat',
  '.cmd',
  '.vbs',
  '.ps1',
  '.js',
  '.msi',
  '.dll',
  '.hta',
];
const MACRO_TRIGGER_BYTES = [
  'autoopen',
  'auto_open',
  'document_open',
  'workbook_open',
  'wscript.shell',
  'powershell',
  'createobject',
];
const OFFICE_ZIP_EXT = new Set(['docx', 'xlsx', 'pptx', 'docm', 'xlsm', 'pptm']);
const OFFICE_OLE_EXT = new Set(['doc', 'xls', 'ppt']);

export function getSha256(filePath: string): string {
  const hash = crypto.createHash('sha256');
  const buf = fs.readFileSync(filePath);
  hash.update(buf);
  return hash.digest('hex');
}

export function realType(filePath: string): string | null {
  const fd = fs.openSync(filePath, 'r');
  try {
    const head = Buffer.alloc(262);
    const bytesRead = fs.readSync(fd, head, 0, 262, 0);
    const slice = head.subarray(0, bytesRead);
    for (const [name, sig] of MAGIC) {
      if (slice.length >= sig.length && slice.subarray(0, sig.length).equals(sig)) {
        return name;
      }
    }
    if (
      slice.length >= 12 &&
      slice.subarray(0, 4).toString('ascii') === 'RIFF' &&
      slice.subarray(8, 12).toString('ascii') === 'WEBP'
    ) {
      return 'WEBP';
    }
    if (slice.length >= 262 && slice.subarray(257, 262).toString('ascii') === 'ustar') {
      return 'TAR';
    }
    return null;
  } finally {
    fs.closeSync(fd);
  }
}

function hasTraversal(memberName: string): boolean {
  const norm = (memberName || '').replace(/\\/g, '/');
  return norm.startsWith('/') || norm.split('/').includes('..');
}

interface ArchiveStats {
  entries: number;
  uncompressed: number;
  encrypted: number;
  traversal: boolean;
  execs: string[];
  unsupported_nested: string[];
  nested_too_large: boolean;
  nested_unreadable: boolean;
  vba_members: Buffer[];
  depth_exceeded: boolean;
  limit_exceeded: 'entry_count' | 'uncompressed_size' | null;
  high_ratio: boolean;
  timed_out: boolean;
  stop_deep_scan: boolean;
  has_vba: boolean;
  vba_auto_exec: boolean;
}

function inspectZipBufferOrPath(
  source: string | Buffer,
  ext: string,
  deadlineMs: number,
  depth: number,
  stats: ArchiveStats,
  compressedSize: number,
): void {
  const zip = typeof source === 'string' ? new AdmZip(source) : new AdmZip(source);
  const entries = zip.getEntries();

  for (const entry of entries) {
    if (Date.now() > deadlineMs) {
      stats.timed_out = true;
      stats.stop_deep_scan = true;
      return;
    }
    stats.entries += 1;
    if (stats.entries > ARCHIVE_MAX_ENTRIES) {
      stats.limit_exceeded = 'entry_count';
      stats.stop_deep_scan = true;
      return;
    }

    const header = entry.header;
    const fileSize = Math.max(0, Number(header.size || 0));
    const compSize = Math.max(0, Number(header.compressedSize || 0));

    stats.uncompressed += fileSize;
    if (stats.uncompressed > ARCHIVE_MAX_UNCOMPRESSED_BYTES) {
      stats.limit_exceeded = 'uncompressed_size';
      stats.stop_deep_scan = true;
      return;
    }

    if (
      (compSize > 0 &&
        fileSize >= ARCHIVE_RATIO_MIN_BYTES &&
        fileSize / compSize > ARCHIVE_MAX_RATIO) ||
      (compressedSize > 0 &&
        stats.uncompressed >= ARCHIVE_RATIO_MIN_BYTES &&
        stats.uncompressed / compressedSize > ARCHIVE_MAX_RATIO)
    ) {
      stats.high_ratio = true;
      stats.stop_deep_scan = true;
      return;
    }

    if (header.flags & 0x1) {
      stats.encrypted += 1;
    }

    const fname = entry.entryName || '';
    if (hasTraversal(fname)) {
      stats.traversal = true;
    }

    const low = fname.toLowerCase();
    const isContainer = ['zip', 'jar', 'tar', 'gz'].includes(ext);

    if (isContainer && ZIP_EXEC_EXT.some((e) => low.endsWith(e))) {
      stats.execs.push(path.basename(fname).slice(0, 60));
    }
    if (isContainer && UNSUPPORTED_NESTED_EXT.some((e) => low.endsWith(e))) {
      stats.unsupported_nested.push(path.basename(fname).slice(0, 60));
    }

    if (OFFICE_ZIP_EXT.has(ext) && low.endsWith('vbaproject.bin')) {
      try {
        if (fileSize <= 2 * 1024 * 1024) {
          const vbaBuf = entry.getData();
          if (vbaBuf.length <= 2 * 1024 * 1024) {
            stats.vba_members.push(vbaBuf);
          }
        }
      } catch {
        // Ignore unreadable vbaProject.bin; presence still recorded if pushed
      }
    }

    if (isContainer && !entry.isDirectory && ZIP_NESTED_EXT.some((e) => low.endsWith(e))) {
      if (header.flags & 0x1) continue;
      if (depth >= ARCHIVE_MAX_DEPTH) {
        stats.depth_exceeded = true;
        stats.stop_deep_scan = true;
        return;
      }
      if (compSize <= ARCHIVE_NESTED_MAX_BYTES && fileSize <= ARCHIVE_NESTED_MAX_BYTES) {
        try {
          const raw = entry.getData();
          if (raw.length > ARCHIVE_NESTED_MAX_BYTES) {
            stats.nested_too_large = true;
          } else if (low.endsWith('.zip')) {
            inspectZipBufferOrPath(raw, 'zip', deadlineMs, depth + 1, stats, raw.length);
            if (stats.stop_deep_scan) return;
          } else {
            stats.unsupported_nested.push(path.basename(fname).slice(0, 60));
          }
        } catch {
          stats.nested_unreadable = true;
        }
      } else {
        stats.nested_too_large = true;
      }
    }
  }
}

function inspectArchiveBounded(
  filePath: string,
  ext: string,
  kind: string | null,
): {
  findings: Indicator[];
  info: {
    status: string;
    detail: string | null;
    stop_deep_scan: boolean;
    stats?: ArchiveStats;
  };
} {
  const isZipLike = kind === 'ZIP' || ['zip', 'jar', 'apk'].includes(ext) || OFFICE_ZIP_EXT.has(ext);
  const isUninspectedFormat = ['rar', '7z', 'iso', 'tar', 'gz'].includes(ext) || ['RAR', '7Z', 'TAR', 'GZ'].includes(kind || '');

  if (!isZipLike && !isUninspectedFormat) {
    return {
      findings: [],
      info: { status: 'not_applicable', detail: null, stop_deep_scan: false },
    };
  }

  if (isUninspectedFormat && !isZipLike) {
    return {
      findings: [],
      info: {
        status: 'unavailable',
        detail: `Bounded archive inspection supports ZIP/OOXML/APK containers; .${ext || 'archive'} inspection is limited to structure and YARA checks.`,
        stop_deep_scan: false,
      },
    };
  }

  const stats: ArchiveStats = {
    entries: 0,
    uncompressed: 0,
    encrypted: 0,
    traversal: false,
    execs: [],
    unsupported_nested: [],
    nested_too_large: false,
    nested_unreadable: false,
    vba_members: [],
    depth_exceeded: false,
    limit_exceeded: null,
    high_ratio: false,
    timed_out: false,
    stop_deep_scan: false,
    has_vba: false,
    vba_auto_exec: false,
  };

  const deadlineMs = Date.now() + ARCHIVE_SCAN_SECONDS * 1000;
  try {
    const fileSize = fs.statSync(filePath).size;
    inspectZipBufferOrPath(filePath, ext, deadlineMs, 0, stats, fileSize);
  } catch (err) {
    return {
      findings: [
        {
          type: 'suspicious_archive',
          severity: 'medium',
          title: 'Archive could not be parsed safely',
          evidence: `Static container inspection failed (${err instanceof Error ? err.message.slice(0, 120) : 'corrupted archive'}).`,
        },
      ],
      info: {
        status: 'failed',
        detail: 'Archive container was malformed or unreadable.',
        stop_deep_scan: false,
      },
    };
  }

  const found: Indicator[] = [];
  if (stats.timed_out) {
    return {
      findings: [
        {
          type: 'suspicious_archive',
          severity: 'medium',
          title: 'Archive inspection timed out',
          evidence: `Stopped inspecting container after ${ARCHIVE_SCAN_SECONDS}s safety limit; deeper scanning was skipped.`,
        },
      ],
      info: {
        status: 'timed_out',
        detail: `Stopped after ${ARCHIVE_SCAN_SECONDS}s limit; deeper scanning was skipped.`,
        stop_deep_scan: true,
      },
    };
  }

  if (stats.limit_exceeded === 'entry_count') {
    found.push({
      type: 'suspicious_archive',
      severity: 'high',
      title: 'Excessive archive entry count',
      evidence: `Archive exceeded ${ARCHIVE_MAX_ENTRIES} entries; deeper scanning was skipped to prevent resource exhaustion.`,
    });
  }
  if (stats.limit_exceeded === 'uncompressed_size' || stats.high_ratio) {
    found.push({
      type: 'suspicious_archive',
      severity: 'high',
      title: 'Archive decompression size or ratio warning',
      evidence:
        'Declared uncompressed size or compression ratio exceeds safe limits (zip-bomb indicator); deeper scanning was skipped.',
    });
  }
  if (stats.depth_exceeded) {
    found.push({
      type: 'suspicious_archive',
      severity: 'high',
      title: 'Archive nesting depth exceeded',
      evidence: `Nested archives exceed maximum depth (${ARCHIVE_MAX_DEPTH}); deeper scanning was skipped.`,
    });
  }
  if (stats.traversal) {
    found.push({
      type: 'suspicious_archive',
      severity: 'high',
      title: 'Archive path-traversal entry detected',
      evidence:
        "An archive entry contains '..' or an absolute path that could escape extraction folders.",
    });
  }
  if (stats.encrypted > 0) {
    found.push({
      type: 'suspicious_archive',
      severity: 'medium',
      title: 'Encrypted archive entries',
      evidence: `${stats.encrypted} entry(ies) are password-protected and cannot be inspected statically.`,
    });
  }
  if (stats.execs.length > 0) {
    found.push({
      type: 'suspicious_archive',
      severity: 'medium',
      title: 'Archive contains executable or script files',
      evidence: 'Found runnable member(s): ' + stats.execs.slice(0, 4).join(', '),
    });
  }
  if (stats.unsupported_nested.length > 0 || stats.nested_too_large) {
    found.push({
      type: 'suspicious_archive',
      severity: 'medium',
      title: 'Uninspected nested archive inside container',
      evidence:
        'A nested archive was oversized or in an unsupported format (.rar/.7z/.iso) for in-memory inspection.',
    });
  }
  if (stats.nested_unreadable) {
    found.push({
      type: 'suspicious_archive',
      severity: 'medium',
      title: 'Unreadable nested archive inside container',
      evidence: 'A nested archive inside this container was malformed or unreadable.',
    });
  }

  let vbaAutoExec = false;
  for (const vbaBuf of stats.vba_members.slice(0, 2)) {
    const low = vbaBuf.toString('latin1').toLowerCase();
    if (MACRO_TRIGGER_BYTES.some((tok) => low.includes(tok))) {
      vbaAutoExec = true;
      break;
    }
  }
  stats.has_vba = stats.vba_members.length > 0;
  stats.vba_auto_exec = vbaAutoExec;

  if (found.length > 0) {
    let detail = `Inspected ${stats.entries} entry(ies) in-memory without disk extraction and flagged ${found.length} warning(s).`;
    if (stats.stop_deep_scan) {
      detail += ' Deeper scanning was skipped due to archive safety limits.';
    }
    return {
      findings: found,
      info: {
        status: 'warning_found',
        detail,
        stop_deep_scan: stats.stop_deep_scan,
        stats,
      },
    };
  }

  return {
    findings: [],
    info: {
      status: 'completed',
      detail: `Inspected ${stats.entries} entry(ies) within depth ${ARCHIVE_MAX_DEPTH}, size, and time bounds without extraction.`,
      stop_deep_scan: false,
      stats,
    },
  };
}

function inspectOfficeMacros(
  ext: string,
  archiveInfo: { status: string; stop_deep_scan: boolean; stats?: ArchiveStats },
): { findings: Indicator[]; info: { status: string; detail: string | null } } {
  const isOoxml = OFFICE_ZIP_EXT.has(ext);
  const isLegacy = OFFICE_OLE_EXT.has(ext) || ext === 'rtf';
  if (!isOoxml && !isLegacy) {
    return { findings: [], info: { status: 'not_applicable', detail: null } };
  }

  if (isOoxml) {
    if (archiveInfo.status === 'failed') {
      return {
        findings: [],
        info: { status: 'failed', detail: 'OOXML container could not be parsed for macro storage.' },
      };
    }
    if (archiveInfo.status === 'timed_out') {
      return {
        findings: [],
        info: {
          status: 'timed_out',
          detail: 'OOXML macro inspection stopped because archive inspection timed out.',
        },
      };
    }
    const stats = archiveInfo.stats;
    if (stats?.has_vba) {
      const autoExec = Boolean(stats.vba_auto_exec);
      const ind: Indicator = {
        type: 'office_macro',
        severity: autoExec ? 'high' : 'medium',
        title: 'Office document contains VBA macros' + (autoExec ? ' with auto-exec triggers' : ''),
        evidence: 'Found embedded vbaProject.bin macro storage in OOXML package.',
      };
      return {
        findings: [ind],
        info: { status: 'warning_found', detail: ind.evidence },
      };
    }
    if (archiveInfo.stop_deep_scan) {
      return {
        findings: [],
        info: {
          status: 'not_run',
          detail: 'OOXML macro inspection stopped early due to archive safety limits.',
        },
      };
    }
    return {
      findings: [],
      info: {
        status: 'completed',
        detail: 'No vbaProject.bin macro storage found in OOXML package.',
      },
    };
  }

  return {
    findings: [],
    info: {
      status: 'unavailable',
      detail: `Static macro parser (oletools) is unavailable for legacy .${ext} files in Node runtime.`,
    },
  };
}

const ENTROPY_TARGET_EXT = new Set([
  'exe',
  'dll',
  'scr',
  'ps1',
  'js',
  'vbs',
  'bat',
  'cmd',
  'hta',
]);
const PE_PACKER_MARKERS = ['UPX0', 'UPX1', 'UPX!', '.aspack', '.themida', '.vmp0', '.vmp1'];

function computeShannonEntropy(buf: Buffer): number {
  if (!buf.length) return 0;
  const counts = new Uint32Array(256);
  for (let i = 0; i < buf.length; i += 1) {
    counts[buf[i]] += 1;
  }
  let entropy = 0;
  const len = buf.length;
  for (let i = 0; i < 256; i += 1) {
    const c = counts[i];
    if (!c) continue;
    const p = c / len;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

function inspectBinaryEntropyAndPackers(
  filePath: string,
  ext: string,
  realKind: string | null,
): Indicator[] {
  const isExe = realKind === 'EXE';
  if (!isExe && !ENTROPY_TARGET_EXT.has(ext)) {
    return [];
  }
  const findings: Indicator[] = [];
  const fd = fs.openSync(filePath, 'r');
  try {
    const maxSample = 512 * 1024;
    const buf = Buffer.allocUnsafe(maxSample);
    const bytesRead = fs.readSync(fd, buf, 0, maxSample, 0);
    if (bytesRead <= 0) return findings;
    const slice = buf.subarray(0, bytesRead);

    if (bytesRead >= 1024) {
      const entropy = computeShannonEntropy(slice);
      if (entropy >= 7.35) {
        findings.push({
          type: 'high_entropy_packed',
          severity: 'medium',
          title: 'High entropy (possibly packed or obfuscated)',
          evidence: `Shannon entropy is ${entropy.toFixed(2)} bits/byte (threshold 7.35), which can indicate packed, encrypted, or obfuscated code.`,
        });
      }
    }

    if (isExe) {
      const headerText = slice.subarray(0, Math.min(bytesRead, 65536)).toString('latin1');
      const matched = PE_PACKER_MARKERS.filter((m) => headerText.includes(m));
      if (matched.length > 0) {
        findings.push({
          type: 'pe_packer',
          severity: 'medium',
          title: 'Packed executable signature detected',
          evidence: `Found packer section or signature marker (${matched.join(', ')}) inside PE executable.`,
        });
      }
    }
  } finally {
    fs.closeSync(fd);
  }
  return findings;
}

export function analyzeFile(
  filePath: string,
  originalName?: string,
  sha256?: string,
): {
  sha256: string;
  real_type: string | null;
  indicators: Indicator[];
  error: string | null;
  archive: { status: string; detail: string | null; stop_deep_scan: boolean };
  macro: { status: string; detail: string | null };
} {
  const name = originalName || path.basename(filePath);
  const ext = path.extname(name).replace(/^\./, '').toLowerCase();
  const kind = realType(filePath);
  const want = EXPECTED[ext];
  const found: Indicator[] = [];

  if (want && kind && kind !== want) {
    found.push({
      type: 'extension_mismatch',
      severity: 'high',
      title: 'File type does not match its name',
      evidence: `The name says .${ext}, but the contents look like ${kind}.`,
    });
  }

  if (DOC_THEN_PROGRAM.test(name)) {
    found.push({
      type: 'extension_mismatch',
      severity: 'high',
      title: 'Double extension',
      evidence: 'A document-like name that really ends as a program (for example invoice.pdf.exe).',
    });
  }

  const { findings: archiveFindings, info: archiveInfo } = inspectArchiveBounded(filePath, ext, kind);
  found.push(...archiveFindings);

  const { findings: macroFindings, info: macroInfo } = inspectOfficeMacros(ext, archiveInfo);
  found.push(...macroFindings);

  found.push(...inspectBinaryEntropyAndPackers(filePath, ext, kind));

  return {
    sha256: sha256 || getSha256(filePath),
    real_type: kind,
    indicators: found,
    error: null,
    archive: {
      status: archiveInfo.status,
      detail: archiveInfo.detail,
      stop_deep_scan: archiveInfo.stop_deep_scan,
    },
    macro: macroInfo,
  };
}

// Masks ConfigMaps in Argo CD API responses. No DOM, no network.
import { findSecrets } from './detect';

export const MASK = '********';
// On a ConfigMap: comma separated keys never to mask, and always to mask.
export const IGNORE = 'mask.argocd-extension.io/ignore';
export const ALWAYS = 'mask.argocd-extension.io/always';
const LAST_APPLIED = 'kubectl.kubernetes.io/last-applied-configuration';

// Where a secret is. Never holds the value.
export interface Finding {
  key: string;
  line: number;
  name: string;
  reason: string;
}

interface ConfigMap {
  kind?: string;
  metadata?: { name?: string; namespace?: string; annotations?: Record<string, string> };
  data?: Record<string, string>;
  binaryData?: Record<string, string>;
}

export const mapKey = (namespace = '', name = '') => `${namespace}/${name}`;

// Different values of one setting get different masks. Without that, Argo CD's
// diff would hide a changed password: it drops resources whose sides look equal.
const seen = new Map<string, string[]>();
function maskFor(setting: string, value: string): string {
  let values = seen.get(setting);
  if (!values) seen.set(setting, (values = []));
  let i = values.indexOf(value);
  if (i < 0) i = values.push(value) - 1;
  return i === 0 ? MASK : `${MASK} (${i + 1})`;
}

const list = (s?: string) => new Set((s || '').split(',').map((x) => x.trim()).filter(Boolean));

function decode(base64: string): string {
  try {
    return atob(base64);
  } catch {
    return '';
  }
}

export function maskConfigMap(cm: ConfigMap): { masked: ConfigMap; findings: Finding[] } {
  const findings: Finding[] = [];
  const annotations = cm.metadata?.annotations;
  const ignore = list(annotations?.[IGNORE]);
  const always = list(annotations?.[ALWAYS]);
  const id = mapKey(cm.metadata?.namespace, cm.metadata?.name);
  const masked: ConfigMap = { ...cm };

  if (cm.data) {
    masked.data = {};
    for (const [key, value] of Object.entries(cm.data)) {
      if (typeof value !== 'string' || ignore.has(key)) {
        masked.data[key] = value;
        continue;
      }
      const secrets = always.has(key) ? [{ start: 0, end: value.length, name: key, reason: 'the "always" annotation' }] : findSecrets(key, value);
      const nth = new Map<string, number>();
      let out = '';
      let pos = 0;
      for (const s of secrets) {
        const label = s.name || s.reason;
        const n = (nth.get(label) || 0) + 1;
        nth.set(label, n);
        out += value.slice(pos, s.start) + maskFor([id, key, label, n].join('\n'), value.slice(s.start, s.end));
        pos = s.end;
        findings.push({ key, line: value.slice(0, s.start).split('\n').length, name: s.name, reason: s.reason });
      }
      masked.data[key] = out + value.slice(pos);
    }
  }
  if (cm.binaryData) {
    masked.binaryData = {};
    for (const [key, value] of Object.entries(cm.binaryData)) {
      const secret = !ignore.has(key) && (always.has(key) || findSecrets(key, decode(value)).length > 0);
      masked.binaryData[key] = secret ? maskFor([id, key, 'binary'].join('\n'), value) : value;
      if (secret) findings.push({ key, line: 1, name: key, reason: 'binary data with a secret' });
    }
  }
  // kubectl and Argo CD keep a full copy of the ConfigMap in this annotation.
  if (annotations?.[LAST_APPLIED]) {
    let copy = MASK;
    try {
      const applied = JSON.parse(annotations[LAST_APPLIED]) as ConfigMap;
      // Its own annotations may lack a rule added since.
      const rules = { [IGNORE]: annotations[IGNORE] || '', [ALWAYS]: annotations[ALWAYS] || '' };
      const m = maskConfigMap({ ...applied, metadata: { ...applied.metadata, annotations: rules } }).masked;
      copy = JSON.stringify({ ...m, metadata: applied.metadata });
    } catch {
      // Not JSON: hide all of it.
    }
    masked.metadata = { ...cm.metadata, annotations: { ...annotations, [LAST_APPLIED]: copy } };
  }
  return { masked, findings };
}

// API responses that carry manifests, as JSON strings inside JSON.
export function carriesManifests(url: string): boolean {
  return /\/api\/v1\/applications\/[^/?]+\/(resource|managed-resources|manifests|server-side-diff)(\?|$)/.test(url);
}

export type OnFindings = (id: string, findings: Finding[]) => void;

export function maskResponse(text: string, onFindings?: OnFindings): string {
  if (!text.includes('ConfigMap')) return text;
  let body: unknown;
  try {
    body = JSON.parse(text);
  } catch {
    return text;
  }
  return JSON.stringify(walk(body, onFindings));
}

function walk(node: unknown, onFindings?: OnFindings): unknown {
  if (typeof node === 'string') return maskString(node, onFindings) ?? node;
  if (Array.isArray(node)) return node.map((n) => walk(n, onFindings));
  if (!node || typeof node !== 'object') return node;
  const item = node as Record<string, unknown>;
  if (item.kind === 'ConfigMap' && (item.data || item.binaryData)) return report(item as ConfigMap, onFindings);
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(item)) {
    out[k] = walk(v, onFindings);
    // A textual diff of a ConfigMap can't be masked reliably. The UI does not use it.
    if (k === 'diff' && item.kind === 'ConfigMap' && typeof v === 'string' && maskString(v) === undefined) out[k] = '';
  }
  return out;
}

function maskString(s: string, onFindings?: OnFindings): string | undefined {
  if (!s.trimStart().startsWith('{') || !s.includes('"ConfigMap"')) return undefined;
  try {
    const obj = JSON.parse(s);
    return obj?.kind === 'ConfigMap' ? JSON.stringify(report(obj, onFindings)) : undefined;
  } catch {
    return undefined;
  }
}

function report(cm: ConfigMap, onFindings?: OnFindings): ConfigMap {
  const { masked, findings } = maskConfigMap(cm);
  onFindings?.(mapKey(cm.metadata?.namespace, cm.metadata?.name), findings);
  return masked;
}

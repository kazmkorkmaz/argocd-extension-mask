import * as React from 'react';
import { originalFetch } from './install';
import { Finding, maskConfigMap } from './mask';

export interface Application {
  metadata: { name: string; namespace?: string };
  spec: { project: string };
  status?: { sync?: { revision?: string }; operationState?: { finishedAt?: string } };
}

export interface Found {
  namespace: string;
  name: string;
  // Findings in the cluster and in the manifests from Git.
  live: Finding[];
  git: Finding[];
}

async function get(path: string, query: Record<string, string>): Promise<any> {
  const url = new URL(path, document.baseURI);
  for (const [k, v] of Object.entries(query)) if (v) url.searchParams.set(k, v);
  const res = await originalFetch(url.toString(), { credentials: 'same-origin' });
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  return res.json();
}

const findings = (manifest?: string): Finding[] => {
  const obj = manifest ? JSON.parse(manifest) : null;
  return obj ? maskConfigMap(obj).findings : [];
};

// Reads the unmasked manifests, but keeps only where the secrets are.
async function scanApp(app: Application): Promise<Found[]> {
  const res = await get(`api/v1/applications/${encodeURIComponent(app.metadata.name)}/managed-resources`, {
    appNamespace: app.metadata.namespace || '',
    project: app.spec.project,
    kind: 'ConfigMap',
  });
  return (res.items || [])
    .filter((i: any) => i.kind === 'ConfigMap' && !i.group)
    .map((i: any) => ({ namespace: i.namespace || '', name: i.name, live: findings(i.liveState), git: findings(i.targetState) }))
    .filter((f: Found) => f.live.length || f.git.length);
}

async function scanOne(app: Application, namespace: string, name: string): Promise<Found> {
  const managed = (await scanApp(app)).find((f) => f.name === name && f.namespace === namespace);
  if (managed) return managed;
  const res = await get(`api/v1/applications/${encodeURIComponent(app.metadata.name)}/resource`, {
    appNamespace: app.metadata.namespace || '',
    project: app.spec.project,
    namespace,
    resourceName: name,
    version: 'v1',
    kind: 'ConfigMap',
  });
  return { namespace, name, live: findings(res.manifest), git: [] };
}

function useLoad<T>(key: string, load: () => Promise<T>): { data?: T; error?: string } {
  const [state, setState] = React.useState<{ key: string; data?: T; error?: string }>({ key: '' });
  React.useEffect(() => {
    let live = true;
    load().then(
      (data) => live && setState({ key, data }),
      (e) => live && setState({ key, error: e instanceof Error ? e.message : String(e) }),
    );
    return () => {
      live = false;
    };
  }, [key]);
  return state.key === key ? state : {};
}

const appKey = (a: Application) => [a.metadata.namespace, a.metadata.name, a.status?.sync?.revision, a.status?.operationState?.finishedAt].join('|');

export const useOne = (app: Application, namespace: string, name: string) => useLoad([appKey(app), namespace, name].join('|'), () => scanOne(app, namespace, name));

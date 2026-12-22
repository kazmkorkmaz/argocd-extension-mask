import * as React from 'react';
import { Application, Found, useOne } from './api';
import { install, recoverIfLate, revealedUntil, setRevealed, showBadge } from './install';
import { ALWAYS, Finding, IGNORE } from './mask';

const CSS = `
.msk { --msk-line: #dfe6ea; --msk-muted: #6d7f8b; --msk-red: #c5404b; --msk-green: #0e8a69; --msk-tag: #fbe3e5; font-size: 13px; color: #363c4a; }
.theme-dark .msk { --msk-line: #2e3e49; --msk-muted: #93a7b4; --msk-red: #ff8a93; --msk-green: #4fd8b2; --msk-tag: #55282d; color: #dee6eb; }
.msk h4 { font-size: 15px; font-weight: 500; margin: 0 0 2px; color: inherit; }
.msk p { margin: 0 0 14px; line-height: 1.55; }
.msk code { font-family: 'Roboto Mono', Menlo, Consolas, monospace; font-size: 12px; overflow-wrap: anywhere; background: none; border: 0; padding: 0; color: inherit; }
.msk__muted { color: var(--msk-muted); }
.msk table { width: 100%; border-collapse: collapse; margin-top: 8px; }
.msk th { text-align: left; font-weight: 500; font-size: 12px; color: var(--msk-muted); padding: 5px 8px 5px 0; }
.msk td { padding: 7px 8px 7px 0; border-top: 1px solid var(--msk-line); vertical-align: top; }
.msk-tag { display: inline-block; border-radius: 10px; padding: 1px 9px; font-size: 11px; font-weight: 500; background: var(--msk-tag); color: var(--msk-red); }
.msk-btn { border: 1px solid var(--msk-line); border-radius: 6px; background: transparent; color: inherit; font: inherit; height: 32px; padding: 0 14px; cursor: pointer; }
.msk-btn:hover { border-color: var(--msk-red); color: var(--msk-red); }
`;
const Styles = () => <style>{CSS}</style>;
const plural = (n: number, s: string) => `${n} ${s}${n === 1 ? '' : 's'}`;

const same = (a: Finding) => (b: Finding) => a.key === b.key && a.name === b.name && a.reason === b.reason;

const Findings = ({ found }: { found: Found }) => {
  const onlyGit = found.git.filter((g) => !found.live.some(same(g)));
  const rows = [...found.live.map((f) => ({ f, live: true, git: found.git.some(same(f)) })), ...onlyGit.map((f) => ({ f, live: false, git: true }))];
  return (
    <table>
      <thead>
        <tr>
          <th>Key</th>
          <th>Line</th>
          <th>Found by</th>
          <th>Where</th>
        </tr>
      </thead>
      <tbody>
        {rows.map(({ f, live, git }, i) => (
          <tr key={i}>
            <td>
              <code>{f.key}</code>
            </td>
            <td>{f.line}</td>
            <td>{f.reason}</td>
            <td>
              {live && 'cluster '}
              {git && <span className='msk-tag'>in Git</span>}
            </td>
          </tr>
        ))}
      </tbody>
    </table>
  );
};

const Advice = () => (
  <p className='msk__muted'>
    Masking only hides these values on this screen: anyone who can see the application can still read them through the API. Move them to a Secret (for example with External Secrets or Sealed Secrets), and change
    the ones that were in Git.
  </p>
);

const Reveal = () =>
  revealedUntil() ? (
    <button className='msk-btn' onClick={() => setRevealed(false)}>
      Hide values
    </button>
  ) : (
    <button className='msk-btn' title='Reloads the page and shows the values for 5 minutes, in this browser tab only' onClick={() => setRevealed(true)}>
      Show values for 5 minutes
    </button>
  );

const Tab = ({ application, resource }: { application: Application; resource: { metadata?: { name?: string; namespace?: string } } }) => {
  const { data, error } = useOne(application, resource.metadata?.namespace || '', resource.metadata?.name || '');
  const n = data ? Math.max(data.live.length, data.git.length) : 0;
  return (
    <div className='msk'>
      <Styles />
      {error && <p>Could not be checked: {error}</p>}
      {!data && !error && <p className='msk__muted'>Loading…</p>}
      {data && n === 0 && (
        <p>
          <i className='fa fa-check-circle' style={{ color: 'var(--msk-green)' }} /> No secret found in this ConfigMap.
        </p>
      )}
      {data && n > 0 && (
        <>
          <h4>{plural(n, 'secret')} in this ConfigMap</h4>
          <Advice />
          <Findings found={data} />
          <div style={{ marginTop: 16 }}>
            <Reveal />
          </div>
        </>
      )}
      {data && (
        <p className='msk__muted' style={{ marginTop: 18 }}>
          Found too much or too little? List the keys in an annotation of the ConfigMap: <code>{IGNORE}</code> or <code>{ALWAYS}</code>.
        </p>
      )}
    </div>
  );
};

((window: any) => {
  install();
  recoverIfLate();
  showBadge();
  const api = window.extensionsAPI;
  if (!api) return;
  api.registerResourceExtension(Tab, '', 'ConfigMap', 'Secrets', { icon: 'fa fa-eye-slash' });
})(window);

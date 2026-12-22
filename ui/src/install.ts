// Puts the masking between Argo CD's API and its UI. Argo CD has no extension
// point for this, so responses are masked as the page reads them.
import { carriesManifests, MASK, maskResponse } from './mask';

const REVEAL_KEY = 'argocd-extension-mask/reveal-until';
const REVEAL_MS = 5 * 60_000;

export const originalFetch = window.fetch.bind(window);

export function revealedUntil(): number {
  const until = Number(sessionStorage.getItem(REVEAL_KEY)) || 0;
  return until > Date.now() ? until : 0;
}

// Reloads, because the page has already read the masked manifests.
export function setRevealed(on: boolean) {
  if (on) sessionStorage.setItem(REVEAL_KEY, String(Date.now() + REVEAL_MS));
  else sessionStorage.removeItem(REVEAL_KEY);
  window.location.reload();
}

// Saving an edited manifest sends whole values. A file with a masked line in
// it would replace the password with asterisks.
function checkSave(method: string, url: string, body: unknown) {
  if (method.toUpperCase() !== 'GET' && carriesManifests(url) && typeof body === 'string' && body.includes(MASK)) {
    const text = `Not saved: the change contains a masked value (${MASK}), which would overwrite the real one. Use "Show values" in the ConfigMap's Secrets tab, then edit again.`;
    window.alert(text);
    throw new Error(text);
  }
}

export function install() {
  const proto = XMLHttpRequest.prototype;
  const cache = new WeakMap<XMLHttpRequest, { raw: unknown; masked: unknown }>();
  for (const prop of ['responseText', 'response'] as const) {
    const original = Object.getOwnPropertyDescriptor(proto, prop)!;
    Object.defineProperty(proto, prop, {
      ...original,
      get(this: XMLHttpRequest) {
        const raw = original.get!.call(this);
        if (!raw || revealedUntil() || !carriesManifests(this.responseURL)) return raw;
        if (typeof raw !== 'string' && this.responseType !== 'json') return raw;
        // Not complete yet, so it can't be parsed and masked.
        if (this.readyState !== XMLHttpRequest.DONE) return typeof raw === 'string' ? '' : null;
        const hit = cache.get(this);
        if (hit && hit.raw === raw) return hit.masked;
        const masked = typeof raw === 'string' ? maskResponse(raw) : JSON.parse(maskResponse(JSON.stringify(raw)));
        cache.set(this, { raw, masked });
        return masked;
      },
    });
  }

  const requests = new WeakMap<XMLHttpRequest, { method: string; url: string }>();
  const { open, send } = proto;
  proto.open = function (this: XMLHttpRequest, method: string, url: string | URL, ...rest: unknown[]) {
    requests.set(this, { method, url: new URL(String(url), document.baseURI).toString() });
    return (open as (...a: unknown[]) => void).call(this, method, url, ...rest);
  } as typeof proto.open;
  proto.send = function (this: XMLHttpRequest, body?: Document | XMLHttpRequestBodyInit | null) {
    const r = requests.get(this);
    if (r) checkSave(r.method, r.url, body);
    return send.call(this, body);
  };

  // Argo CD's UI uses XMLHttpRequest for these; other extensions may use fetch.
  window.fetch = async (input, init) => {
    const url = new URL(input instanceof Request ? input.url : String(input), document.baseURI).toString();
    checkSave(init?.method || (input instanceof Request ? input.method : 'GET'), url, init?.body);
    const res = await originalFetch(input, init);
    if (revealedUntil() || !carriesManifests(url)) return res;
    const headers = new Headers(res.headers);
    headers.delete('content-length');
    headers.delete('content-encoding');
    const empty = res.status === 204 || res.status === 304;
    return new Response(empty ? null : maskResponse(await res.text()), { status: res.status, statusText: res.statusText, headers });
  };
}

const LATE_KEY = 'argocd-extension-mask/late';

// Argo CD starts before its extensions. When this one arrives after manifests
// were already read, they are on screen unmasked: load the page again, now
// with the script in the browser's cache. If that is late too, close the panel.
export function recoverIfLate() {
  if (revealedUntil() || !performance.getEntriesByType('resource').some((e) => carriesManifests(e.name))) return;
  const last = Number(sessionStorage.getItem(LATE_KEY)) || 0;
  sessionStorage.setItem(LATE_KEY, String(Date.now()));
  document.body.style.visibility = 'hidden';
  if (Date.now() - last > 60_000) window.location.reload();
  else if (window.location.search) window.location.replace(window.location.pathname);
  else document.body.style.visibility = '';
}

// While values are shown, a badge says so on every page and ends it on time.
export function showBadge() {
  const until = revealedUntil();
  if (!until) return;
  const badge = document.createElement('button');
  badge.style.cssText =
    'position:fixed;right:20px;bottom:20px;z-index:2000;border:0;border-radius:18px;padding:9px 16px;background:#c5404b;color:#fff;font:500 13px sans-serif;cursor:pointer;box-shadow:0 4px 16px rgba(0,0,0,.35)';
  badge.addEventListener('click', () => setRevealed(false));
  const tick = () => {
    const s = Math.ceil((until - Date.now()) / 1000);
    if (s <= 0) return setRevealed(false);
    badge.textContent = `ConfigMap secrets are shown (${Math.floor(s / 60)}:${String(s % 60).padStart(2, '0')}) · Hide now`;
  };
  tick();
  window.setInterval(tick, 1000);
  document.body.append(badge);
}

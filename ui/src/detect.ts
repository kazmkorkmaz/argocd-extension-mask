// Finds passwords, tokens and keys in ConfigMap values. No DOM, no network.
export interface Secret {
  start: number;
  end: number;
  // The setting it belongs to, for example "db.password".
  name: string;
  reason: string;
}

const SENSITIVE = /passw(or)?d|passphrase|passcode|pwd|secret|credential|token(?!i[sz])|apikey|accesskey|privatekey|signingkey|encryptionkey|authkey|masterkey|sharedkey|accountkey|[sş]ifre|parola|requirepass|masterauth/;
const NOT_PASS = /(bypass|compass|trespass|proxypass|fastcgipass|uwsgipass|grpcpass|scgipass)$/;
// "tokenTTL" or "secretName" describe a secret, they don't contain it.
const DESCRIBES = new Set(
  ('name names file files filename path dir directory url uri endpoint host port ttl expiry expiration expires expire timeout interval duration lifetime age length size count limit ' +
    'policy policies enabled enable disabled required type kind ref reference header issuer audience algorithm algo alg format encoding encoder encryption provider class field param parameter ' +
    'prefix suffix seconds minutes hours days ms sec version store manager namespace yaml yml json properties conf config cfg ini xml toml env sh tpl').split(' '),
);

function words(name: string): string[] {
  return name
    .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
    .replace(/([A-Z]+)([A-Z][a-z])/g, '$1 $2')
    .toLowerCase()
    .split(/[^a-z0-9ğüşıöç]+/)
    .filter(Boolean);
}

export function isSensitiveName(name: string): boolean {
  const w = words(name);
  if (!w.length || DESCRIBES.has(w[w.length - 1]) || w.includes('max') || w.includes('min')) return false;
  const joined = w.join('');
  if (SENSITIVE.test(joined)) return true;
  return w.some((x) => x.endsWith('pw') || x === 'psk' || x.endsWith('pass')) && !NOT_PASS.test(joined);
}

// Values that can't be a secret: empty, a switch, or a reference to a variable.
function harmless(v: string): boolean {
  const s = v.trim();
  return (
    /^(|true|false|yes|no|on|off|null|nil|none|~|\{\s*\}|\[\s*\]|""|''|[|>][+-]?|\*+)$/i.test(s) ||
    /^(\$\{[\w.-]+:?-?\}|\$\([\w.-]+\)|\{\{[^{}]*\}\}|\$[A-Z_][A-Z0-9_]*|%[A-Z_][A-Z0-9_]*%)$/.test(s)
  );
}

// Secrets recognised by their shape, wherever they are. Group 1, if any, is
// what comes before the secret.
const SHAPES: [string, RegExp][] = [
  ['private key', /(-----BEGIN [A-Z ]*PRIVATE KEY(?: BLOCK)?-----)[\s\S]*?(?=-----END|$(?![\s\S]))/g],
  ['password in a URL', /([a-z][a-z0-9+.-]{0,40}:\/\/[^\s:/@"'<>]*:)[^\s"'<>]{1,500}(?=@)/gi],
  ['JWT', /()\beyJ[\w-]{8,}\.[\w-]{8,}\.[\w-]*/g],
  ['AWS access key', /()\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g],
  ['GitHub token', /()\b(?:gh[pousr]_\w{30,}|github_pat_\w{30,})/g],
  ['GitLab token', /()\bglpat-[\w-]{20,}/g],
  ['Slack token', /()\bxox[abeoprs]-[\w-]{10,}/g],
  ['Slack webhook', /(hooks\.slack\.com\/services\/)[\w/]+/g],
  ['API key', /()\b(?:sk-[\w-]{20,}|[sr]k_(?:live|test)_\w{16,}|AIza[\w-]{35}|SG\.[\w-]{16,}\.[\w-]{16,}|npm_\w{30,}|hf_\w{30,}|dop_v1_\w{40,})/g],
  ['authorization header', /(\b(?:Bearer|Basic)\s+)[\w+/=.~-]{12,}/g],
  // Oracle: user/password@database, in JDBC URLs, commands and scripts.
  ['Oracle login', /(jdbc:oracle:\w+:[\w$#"]+\/)(?:"[^"\n]+"|[^\s"']{1,200})(?=@)/gi],
  ['Oracle login', /((?:^|[\s"'=,(])[\w$#]+\/)(?:"[^"\n]+"|[^\s"']{1,200})(?=@(?:\/\/)?[\w.-]+:\d{2,5}[/:])/gm],
  ['Oracle login', /(\b(?:sqlplus|sqlldr|sqlcl|expdp|impdp|rman)\b[^\n]{0,400}?[\s"'=][\w$#]+\/)(?:"[^"\n]+"(?=@|\s|$)|[^\s"']{1,200}(?=@)|[^\s"'./@]+(?=[\s"']|$))/g],
  ['Oracle login', /(^[ \t]*conn(?:ect)?[ \t]+[\w$#]+\/)(?:"[^"\n]+"|[^\s"';]+(?=@)|[^\s"';@]+)/gim],
  ['SQL statement', /(\bidentified\s+by\s+(?:values\s+)?")[^"\n]+/gi],
  ['SQL statement', /(\bidentified\s+by\s+(?:values\s+)?')(?:[^'\n]|'')+/gi],
  ['SQL statement', /(\b(?:user|role|link|grant)\b[^;]{0,200}?\bidentified\s+by\s+)(?!values\b|["'])[^\s;"']+/gi],
  // SQL Server and PostgreSQL: CREATE LOGIN / ROLE ... PASSWORD '...'
  ['SQL statement', /(\bpassword\s*=?\s*N?')(?:[^'\n]|'')+/gi],
  ['sqlcmd password', /(\b(?:sqlcmd|bcp|osql|isql)\b[^\n]{0,400}?\s-P\s*["'])[^"'\n]+/g],
  ['sqlcmd password', /(\b(?:sqlcmd|bcp|osql|isql)\b[^\n]{0,400}?\s-P\s*)[^\s"'-]\S*/g],
  ['sqlcmd password', /(\bsqlcmd\b[\s\S]{0,400}?["']-P["']\s*,\s*["'])[^"'\n]+/g],
  ['sqlcmd password', /(\bsqlcmd\b[\s\S]{0,400}?-[ \t]+["']?-P["']?[ \t]*\r?\n[ \t]*-[ \t]+["']?)[^\s"']+/g],
  ['mysql password', /(\b(?:mysql|mysqldump|mysqladmin|mariadb)\b[^\n]{0,400}?\s-p)[^\s"']+/g],
  // A URL-encoded ODBC connection string.
  ['password in a URL', /((?:%3B|[?&=]|\b)(?:pwd|password)%3D)(?:(?!%3B)[^\s&"'<>])+/gi],
  // .pgpass: host:port:database:user:password
  ['.pgpass line', /(^[ \t]*(?:[\w.*\-]+|\[[^\]\n]+\]):(?:\d{2,5}|\*):[^:\n]+:[^:\n]*[a-z*][^:\n]*:)[^\r\n]+/gim],
  ['password hash', /()\bmd5[0-9a-f]{32}\b/g],
  ['password hash', /()\bSCRAM-SHA-256\$[\w+/=$:]{16,}/gi],
  ['password hash', /()\$(?:2[abxy]|argon2(?:id|i|d)|5|6|apr1)\$[\w./$=,+-]{12,}/g],
];

export function findSecrets(key: string, text: string): Secret[] {
  const found: Secret[] = [];
  const add = (start: number, end: number, name: string, reason: string) => {
    if (end > start && !harmless(text.slice(start, end))) found.push({ start, end, name, reason });
  };
  const byName = (name: string) => `the name "${name}"`;
  // The value at pos: the inside of quotes, or up to the end given.
  const addValue = (pos: number, end: number, name: string) => {
    while (pos < end && /[ \t]/.test(text[pos])) pos++;
    const quoted = /^(\\*["'])([\s\S]*)$/.exec(text.slice(pos, end));
    if (quoted) {
      const q = quoted[1];
      const from = pos + q.length;
      let close = text.indexOf(q, from);
      while (close > 0 && close < end && q.length === 1 && text[close - 1] === '\\' && text[close - 2] !== '\\') close = text.indexOf(q, close + 1);
      add(from, close >= 0 && close < end ? close : end, name, byName(name));
      return;
    }
    while (end > pos && /[\s,]/.test(text[end - 1])) end--;
    add(pos, end, name, byName(name));
  };

  if (isSensitiveName(key)) {
    add(0, text.trimEnd().length, key, byName(key));
    if (found.length) return found;
  }

  for (const [reason, re] of SHAPES) {
    for (const m of text.matchAll(re)) {
      const start = m.index! + (m[1]?.length || 0);
      const value = text.slice(start, m.index! + m[0].length);
      // A port, not a password: http://host:8080/mail@example.com, db:5432/app?mail=a@b, sqlserver://db:1433;...
      if (reason === 'password in a URL' && (/^\d+(;|,|\/[^@]*\?)/.test(value) || (/^https?:/i.test(m[0]) && /^\d+\//.test(value)))) continue;
      add(start, m.index! + m[0].length, '', reason);
    }
  }

  // "name": value, also inside JSON that is itself a JSON string.
  for (const m of text.matchAll(/(\\*["'])([\w.\-/ ]{1,120})\1\s*:\s*/g)) {
    if (!isSensitiveName(m[2])) continue;
    const pos = m.index! + m[0].length;
    if (/^\\*["']/.test(text.slice(pos, pos + 9))) {
      const q = /^\\*["']/.exec(text.slice(pos, pos + 9))![0];
      const re = new RegExp(q.length === 1 ? `(?:\\\\[\\s\\S]|[^\\\\${q}])*` : `[\\s\\S]*?(?=${q.replace(/\\/g, '\\\\')})`, 'y');
      re.lastIndex = pos + q.length;
      const v = re.exec(text);
      add(pos + q.length, v ? pos + q.length + v[0].length : text.length, m[2], byName(m[2]));
    } else {
      const v = /^[^\s,{}[\]]+/.exec(text.slice(pos, pos + 500));
      if (v) add(pos, pos + v[0].length, m[2], byName(m[2]));
    }
  }
  // name=value anywhere in a line: connection strings, query strings, XML attributes, flags.
  let done = 0;
  let lineStart = 0;
  let lineEnd = -1;
  for (const m of text.matchAll(/([\w.\-]{1,120})[ \t]*=(?!=)[ \t]*/g)) {
    // Part of a value that is hidden already.
    if (m.index! < done) continue;
    const name = m[1].replace(/^-+/, '');
    if (!isSensitiveName(name)) continue;
    const pos = m.index! + m[0].length;
    if (pos > lineEnd) {
      lineStart = text.lastIndexOf('\n', m.index!) + 1;
      lineEnd = text.indexOf('\n', pos);
      if (lineEnd < 0) lineEnd = text.length;
    }
    const line = text.slice(pos, lineEnd);
    const before = text.slice(Math.max(lineStart, m.index! - 1000), m.index!).trimEnd();
    // Quoted; a doubled quote is part of the value. ODBC also quotes with {}.
    const quoted = /^N?"((?:[^"\\]|\\.|"")*)"/.exec(line) || /^N?'((?:[^'\\]|\\.|'')*)'/.exec(line) || /^\{(?!\{)((?:[^}]|\}\})*)\}/.exec(line);
    if (quoted) {
      const from = pos + quoted[0].length - 1 - quoted[1].length;
      add(from, from + quoted[1].length, name, byName(name));
      done = pos + quoted[0].length;
      continue;
    }
    if (/^\\*["']/.test(line)) {
      addValue(pos, pos + line.length, name);
      continue;
    }
    let v: string;
    if (/[?&]$/.test(before)) v = /^[^&\s"'<>;]*/.exec(line)![0];
    // A connection string: the value may have spaces and any sign but ";".
    else if (before.endsWith(';') || /^[^"\n]{0,300}?;\s*[\w .]{1,60}=/.test(line)) v = /^(?:&\w+;|[^;"<\n])*/.exec(line)![0].trimEnd();
    else v = /^[^\s"<>]*/.exec(line)![0].replace(/;$/, '');
    // Inside '...': the closing quote is not part of the value.
    if (before.split("'").length % 2 === 0) v = v.replace(/'[,)\]}\s]*$/, '');
    add(pos, pos + v.length, name, byName(name));
    done = pos + v.length;
  }
  for (const m of text.matchAll(/--([\w-]{1,80})[ \t]+(?!-)([^\s"']+|"[^"\n]*"|'[^'\n]*')/g)) {
    if (isSensitiveName(m[1])) addValue(m.index! + m[0].length - m[2].length, m.index! + m[0].length, m[1]);
  }
  for (const m of text.matchAll(/<([\w:.-]{1,80})(?:\s[^<>]*)?>([^<]+)<\/\1>/g)) {
    const start = m.index! + m[0].length - m[1].length - 3 - m[2].length;
    if (isSensitiveName(m[1])) add(start, start + m[2].length, m[1], byName(m[1]));
  }
  // name/value pairs: <add key="DbPassword" value="..."/> and {"name":"DB_PASSWORD","value":"..."}
  for (const m of text.matchAll(/\b(?:name|key)["']?\s*[=:]\s*["']([^"'\n]{1,120})["']\s*,?\s*["']?value["']?\s*[=:]\s*(["'])/gi)) {
    if (isSensitiveName(m[1])) {
      const pos = m.index! + m[0].length;
      const close = text.indexOf(m[2], pos);
      add(pos, close < 0 ? text.length : close, m[1], byName(m[1]));
    }
  }

  const oracle = (name: string, start: number, value: string) => {
    const m = /^(\s*["']?[\w$#]+\/)(\S+)@[\w./:-]+["']?\s*$/.exec(value);
    if (m && !value.includes('@sha256:') && /ora|tns|dsn|conn|database|db/i.test(name)) add(start + m[1].length, start + m[1].length + m[2].length, '', 'Oracle login');
  };
  oracle(key, 0, text);
  // pgbouncer's userlist.txt: "user" "password"
  if (/userlist|auth_file/i.test(key)) {
    for (const m of text.matchAll(/^([ \t]*"[^"\n]*"[ \t]+")([^"\n]+)/gm)) add(m.index! + m[1].length, m.index! + m[0].length, '', 'pgbouncer user list');
  }

  // Line by line: YAML, properties, .env, INI. Commented lines count too.
  let pos = 0;
  let parent: { indent: number; name: string; block: boolean } | undefined;
  let pair = '';
  for (const line of text.split('\n')) {
    const start = pos;
    const end = start + line.length;
    pos = end + 1;
    if (!line.trim()) continue;
    const indent = line.length - line.trimStart().length;
    const m = /^([ \t]*(?:(?:#+|\/\/|;)[ \t]*)?(?:-[ \t]+)?(?:export[ \t]+|set[ \t]+)?)(["']?)([\wğüşıöçĞÜŞİÖÇ.\-/]{1,120})\2([ \t]*[:=][ \t]*)(.*)$/.exec(line.replace(/\r$/, ' '));
    if (parent && (indent > parent.indent || (indent === parent.indent && /^\s*- /.test(line) && !parent.block))) {
      if (parent.block) {
        add(start + indent, end, parent.name, byName(parent.name));
        continue;
      }
      const item = /^\s*-[ \t]+/.exec(line);
      if (item && !m) {
        addValue(start + item[0].length, end, parent.name);
        continue;
      }
      if (m && /^(value|default|plain|data|raw)$/i.test(m[3])) {
        addValue(end - m[5].length, end, parent.name);
        continue;
      }
    } else parent = undefined;

    const redis = /^\s*(requirepass|masterauth)[ \t]+/.exec(line);
    if (redis) addValue(start + redis[0].length, end, redis[1]);
    if (!m) continue;
    const [, , , name, , rest] = m;
    const from = start + (line.replace(/\r$/, ' ').length - rest.length);
    if (/^value$/i.test(name) && pair) addValue(from, end, pair);
    pair = /^(name|key)$/i.test(name) && isSensitiveName(rest.replace(/["',]/g, '').trim()) ? rest.replace(/["',]/g, '').trim() : '';
    oracle(name, from, rest);
    if (!isSensitiveName(name)) continue;
    const value = rest.trim();
    if (!value || /^[|>][+-]?\d*$/.test(value)) parent = { indent, name, block: !!value };
    else if (!/^[{[]$/.test(value)) addValue(from, end, name);
  }
  return merge(found);
}

function merge(list: Secret[]): Secret[] {
  const out: Secret[] = [];
  for (const s of [...list].sort((a, b) => a.start - b.start || b.end - a.end)) {
    const last = out[out.length - 1];
    if (last && s.start < last.end) {
      last.end = Math.max(last.end, s.end);
      if (!last.name && s.name) last.name = s.name;
    } else out.push({ ...s });
  }
  return out;
}

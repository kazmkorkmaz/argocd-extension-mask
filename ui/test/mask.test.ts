import * as assert from 'node:assert/strict';
import { test } from 'node:test';
import { findSecrets, isSensitiveName } from '../src/detect';
import { ALWAYS, carriesManifests, IGNORE, MASK, maskConfigMap, maskResponse } from '../src/mask';

const S = 'hunter2-Zx9';
const mask = (key: string, value: string) => findSecrets(key, value).reduceRight((t, s) => t.slice(0, s.start) + '***' + t.slice(s.end), value);

test('names', () => {
  for (const n of ['password', 'DB_PASSWORD', 'dbPassword', 'DBPASS', 'db.pass', 'DB_PW', 'apiKey', 'API_KEY', 'api-key', 'accessToken', 'clientSecret', 'AWS_SECRET_ACCESS_KEY', 'SIFRE', 'db_sifre', 'parola', 'spring.datasource.password', 'privateKey', 'credentials', 'token.txt'])
    assert.ok(isSensitiveName(n), n);
  for (const n of ['LOG_LEVEL', 'secretName', 'TOKEN_TTL', 'tokenUrl', 'password_policy', 'PASSWORD_MIN_LENGTH', 'max_tokens', 'tokenizer', 'bypass', 'compass', 'proxy_pass', 'key', 'monkey', 'author', 'application.yaml', 'secrets.yaml', 'passenger', 'passive', ''])
    assert.ok(!isSensitiveName(n), n);
});

// Each entry: key, value. The secret S must disappear, the rest must stay.
const HIDDEN: [string, string][] = [
  ['DB_PASSWORD', S],
  ['DATABASE_URL', `postgres://app:${S}@db:5432/app?sslmode=disable`],
  ['REDIS', `redis://:${S}@cache:6379/0`],
  ['MONGO', `mongodb+srv://u:${S}@a,b/x`],
  ['CONN', `Server=db;User Id=app;Password=${S};Encrypt=true`],
  ['CONN2', `Server=db;Password=two words ${S};Encrypt=true`],
  ['LINK', `https://x.example.com/hook?user=a&token=${S}&b=1`],
  ['application.yaml', `spring:\n  datasource:\n    username: app\n    password: ${S}\n  port: 8080`],
  ['application.yaml', `db:\n  password: "${S}" # comment\n  host: x`],
  ['application.yaml', `db:\n  password: |\n    ${S}\n    more-${S}\n  host: x`],
  ['application.yaml', `tokens:\n  - ${S}\n  - "${S}"\nhost: x`],
  ['application.yaml', `password:\n  value: ${S}\nhost: x`],
  ['application.yaml', `env:\n- name: DB_PASSWORD\n  value: ${S}\n- name: HOST\n  value: x`],
  ['application.yaml', `# password: ${S}\nhost: x`],
  ['application.yaml', `password: \${DB_PASSWORD:${S}}\nhost: x`],
  ['windows.ini', `[db]\r\npassword = ${S}\r\nhost = x\r\n`],
  ['.env', `export DB_PASSWORD='${S}'\nHOST=x`],
  ['app.properties', `db.password=two words ${S}\nhost=x`],
  ['config.json', `{"db":{"user":"a","password":"${S}"},"port":1}`],
  ['config.json', `{"password":"a\\"${S}","port":1}`],
  ['config.json', JSON.stringify({ inner: JSON.stringify({ password: S, host: 'x' }) })],
  ['config.json', `{\n  "apiKey": "${S}",\n  "port": 1\n}`],
  ['config.json', `{"env":[{"name":"DB_PASSWORD","value":"${S}"}]}`],
  ['web.config', `<add key="DbPassword" value="${S}"/><add key="Host" value="x"/>`],
  ['settings.xml', `<server><username>u</username><password>${S}</password></server>`],
  ['run.sh', `mysql --user app --password ${S} --host x`],
  ['run.sh', `mysql --password=${S} --host x`],
  ['redis.conf', `port 6379\nrequirepass ${S}\n`],
  ['config.toml', `[db]\npassword = "${S}"\nhost = "x"`],
  ['headers', `Authorization: Bearer ${S}${S}`],
];
test('secrets are hidden', () => {
  for (const [k, v] of HIDDEN) {
    const m = mask(k, v);
    assert.ok(!m.includes('hunter2'), `${k}: ${m}`);
  }
});
test('the rest stays readable', () => {
  assert.equal(mask('U', `postgres://app:${S}@db:5432/app`), 'postgres://app:***@db:5432/app');
  assert.equal(mask('a.yaml', `db:\n  user: app\n  password: "${S}" # c\n  host: x`), 'db:\n  user: app\n  password: "***" # c\n  host: x');
  assert.equal(mask('c.json', `{"user":"a","password":"${S}","port":1}`), '{"user":"a","password":"***","port":1}');
  assert.equal(mask('C', `Server=db;Password=${S};Encrypt=true`), 'Server=db;Password=***;Encrypt=true');
  assert.equal(mask('r.sh', `mysql --password ${S} --host x`), 'mysql --password *** --host x');
});
test('known token shapes', () => {
  const pem = '-----BEGIN RSA PRIVATE KEY-----\nMIIEhunter2\nabc\n-----END RSA PRIVATE KEY-----\n';
  assert.equal(mask('x', pem), '-----BEGIN RSA PRIVATE KEY-----***-----END RSA PRIVATE KEY-----\n');
  // Built at run time, so that secret scanners don't flag this file.
  for (const t of ['AKIA' + 'ABCDEFGHIJKLMNOP', 'ghp' + '_' + 'a'.repeat(36), 'glpat' + '-' + 'a'.repeat(20), 'xoxb' + '-1234567890-abc', 'eyJ' + 'hbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abc123', 'sk' + '_live_' + 'a'.repeat(24)])
    assert.equal(mask('note', `see ${t} here`), 'see *** here', t);
});
test('ordinary settings are not touched', () => {
  for (const [k, v] of [
    ['LOG_LEVEL', 'debug'],
    ['PASSWORD_FILE', '/run/secrets/db'],
    ['DB_PASSWORD', '${DB_PASSWORD}'],
    ['DB_PASSWORD', ''],
    ['TOKEN_ENABLED', 'true'],
    ['URL', 'http://host:8080/mail@example.com'],
    ['URL', 'https://example.com/a?b=c'],
    ['nginx.conf', 'location / {\n  proxy_pass http://backend:8080;\n  proxy_set_header Host $host;\n}'],
    ['app.yaml', 'auth:\n  tokenTTL: 30m\n  secretName: db\n  password: ${DB_PASSWORD}\n  existingSecret:\n    name: x\n'],
    ['prometheus.yml', 'scrape_configs:\n- job_name: node\n  bearer_token_file: /var/run/token\n  static_configs:\n  - targets: ["a:9100"]'],
    ['ca.crt', '-----BEGIN CERTIFICATE-----\nMIIabc\n-----END CERTIFICATE-----'],
  ])
    assert.equal(mask(k, v), v, k);
});

const cm = (data: Record<string, string>, annotations?: Record<string, string>) => ({ apiVersion: 'v1', kind: 'ConfigMap', metadata: { name: 'app', namespace: 'x', annotations }, data });

test('a changed password still shows as a change, an equal one does not', () => {
  const a = maskConfigMap(cm({ P_TOKEN: 'one' })).masked.data!.P_TOKEN;
  const b = maskConfigMap(cm({ P_TOKEN: 'two' })).masked.data!.P_TOKEN;
  assert.equal(a, MASK);
  assert.notEqual(a, b);
  assert.equal(maskConfigMap(cm({ P_TOKEN: 'one' })).masked.data!.P_TOKEN, a);
});
test('annotations', () => {
  const m = maskConfigMap(cm({ MY_TOKEN: 'public', NOTE: 'kedi123', X_PASSWORD: S }, { [IGNORE]: 'MY_TOKEN', [ALWAYS]: 'a, NOTE' })).masked.data!;
  assert.deepEqual(m, { MY_TOKEN: 'public', NOTE: MASK, X_PASSWORD: MASK });
});
test('responses: every copy of the ConfigMap is masked, other kinds are not', () => {
  const live = cm({ DB_PASSWORD: S, HOST: 'x' }, { 'kubectl.kubernetes.io/last-applied-configuration': JSON.stringify(cm({ DB_PASSWORD: S })) });
  const deploy = JSON.stringify({ kind: 'Deployment', metadata: { name: 'd' }, spec: { password: 'left alone', ref: 'ConfigMap' } });
  const s = JSON.stringify(live);
  const found: string[] = [];
  const out = maskResponse(JSON.stringify({ items: [{ kind: 'ConfigMap', liveState: s, normalizedLiveState: s, predictedLiveState: s, targetState: s, diff: `+ ${S}` }, { kind: 'Deployment', liveState: deploy }], manifests: [s], manifest: s }), (id, f) => found.push(id + ' ' + f.length));
  assert.ok(!out.includes('hunter2'));
  assert.ok(out.includes('left alone'));
  assert.equal(JSON.parse(JSON.parse(out).manifest).data.HOST, 'x');
  assert.equal(found[0], 'x/app 1');
  assert.equal(maskResponse('not json ConfigMap'), 'not json ConfigMap');
  const broken = cm({}, { 'kubectl.kubernetes.io/last-applied-configuration': `{broken ${S}` });
  assert.ok(!maskResponse(JSON.stringify({ manifest: JSON.stringify(broken) })).includes('hunter2'));
});
test('urls', () => {
  assert.ok(carriesManifests('http://h/argocd/api/v1/applications/a/resource?name=x'));
  assert.ok(carriesManifests('/api/v1/applications/a/managed-resources'));
  assert.ok(!carriesManifests('/api/v1/applications/a/resource-tree'));
  assert.ok(!carriesManifests('/api/v1/applications/a'));
});
test('large values are fast', () => {
  const big = Array.from({ length: 20000 }, (_, i) => `some.setting.number${i} = value ${i} aaaaaaaaaaaaaaaaaaaa`).join('\n');
  for (const text of [big, 'a'.repeat(1_000_000), '"'.repeat(200_000), 'x=' .repeat(200_000), '<a>'.repeat(200_000), ',a/'.repeat(200_000), 'sqlcmd '.repeat(50_000), 'sqlplus a/'.repeat(50_000), 'user identified by '.repeat(30_000), 'x://a:'.repeat(100_000), "password '".repeat(50_000), 'a:1:'.repeat(100_000), 'password=a;'.repeat(50_000), 'password='.repeat(50_000), 'password="a" '.repeat(50_000)]) {
    const t = Date.now();
    findSecrets('big', text);
    assert.ok(Date.now() - t < 1500, `${text.slice(0, 5)} took ${Date.now() - t} ms`);
  }
});

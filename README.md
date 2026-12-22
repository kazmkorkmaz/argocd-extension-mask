<p align="center">
  <img src="docs/logo.svg" alt="argocd-extension-mask logo" width="120">
</p>

<h1 align="center">argocd-extension-mask</h1>

<p align="center">Passwords in ConfigMaps show as <code>********</code> in the Argo CD UI, found automatically.</p>

> Community project, not affiliated with the Argo project.

**This is not access control.** Argo CD masks Secrets on the server, but not ConfigMaps, and an extension can't change that. The real values still reach the browser: anyone who may see the application can read them with the developer tools, the API or the CLI. It helps against screen sharing and people looking over your shoulder, and it shows which passwords should move to a Secret.

![A ConfigMap in Argo CD with its database passwords masked](docs/screenshot.png)

## What it does

- **Masks** ConfigMaps in the live manifest, the diff and the desired manifest, including the copy in `last-applied-configuration`. A changed password still shows as a change: `********` → `******** (2)`.
- **Finds** secrets by setting name (`DB_PASSWORD`, `apiKey`, `client.secret`, `sifre` ...), by shape (passwords in URLs, private keys, JWTs, AWS, GitHub, GitLab and Slack tokens, password hashes ...) and inside files stored in a ConfigMap (YAML, JSON, properties, `.env`, INI, TOML, XML, connection strings).
- **Databases:** Oracle (`scott/tiger@db` in JDBC URLs, DSNs, `sqlplus`, `expdp`; `IDENTIFIED BY`), SQL Server (`Password=`, `Pwd={...}`, `sqlcmd -P`, `CREATE LOGIN`), PostgreSQL (URLs, libpq strings, `PGPASSWORD`, `.pgpass`, pgbouncer user lists, `CREATE ROLE`).
- **Reports** them: a *Secrets* tab on each ConfigMap lists key, line, and whether the value is also in Git.
- **Shows** the values on request, for 5 minutes, in one browser tab.
- **Protects edits:** saving a manifest whose change contains a masked value is refused, so asterisks never overwrite a password.

Wrong guess? Annotate the ConfigMap:

```yaml
metadata:
  annotations:
    mask.argocd-extension.io/ignore: "PUBLIC_TOKEN,other-key"  # never mask
    mask.argocd-extension.io/always: "LICENSE"                 # always mask
```

## Limits

- Detection is a guess. A password under an ordinary name (`DB_X=cat123`) is missed.
- Only ConfigMaps: not environment variables written in a Deployment, Helm values and parameters in the Application, pod logs, or what other extensions show from their own backend.
- It masks API responses in the browser, which is not an official extension point. Check it after every Argo CD upgrade. If the bundle does not load, nothing is masked. If it loads late (slow network, page opened directly on a ConfigMap), values can be visible for a moment until the page reloads itself.

## Install

Merge [`deploy/argocd-values.yaml`](deploy/argocd-values.yaml) into the values of the `argo/argo-cd` Helm chart. When `argocd-server` starts, it downloads the UI bundle from this repository's [releases](https://github.com/kazmkorkmaz/argocd-extension-mask/releases) and verifies its checksum. Without access to GitHub, host `extension-mask.tar` and `checksums.txt` yourself and change the two URLs.

There is no backend and nothing to configure. Tested with Argo CD v3.6. To uninstall, remove the values.

## Development

```bash
cd ui && npm ci && npm test && npm run typecheck
bash hack/up.sh            # minikube profile "mask-ext" + Argo CD + demo application
bash hack/port-forward.sh  # http://localhost:8082
bash hack/ui.sh            # rebuild and reload the UI
bash hack/down.sh
```

The demo has made-up passwords for Oracle, SQL Server and PostgreSQL. The detection rules are in `ui/src/detect.ts`; add an example to `ui/test/databases.test.ts` or `ui/test/mask.test.ts` with every new rule.

## Release

```bash
bash hack/release.sh   # typecheck, tests, ui/dist/extension-mask.tar and checksums.txt
gh release create v0.1.0 ui/dist/extension-mask.tar ui/dist/checksums.txt --title v0.1.0 --generate-notes
```

For a new version, also change `version` in `ui/package.json` and the URLs in `deploy/argocd-values.yaml`.

## License

Apache 2.0

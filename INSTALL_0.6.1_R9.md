# Installing EdgeWatch 0.6.1 R9

## Verify the package

```bash
cd "$HOME/Downloads/edgewatch-0.6.1-upgrade-r9"
sha256sum -c edgewatch-0.6.1-upgrade-r9-production-v3.tar.gz.sha256
./verify.sh
```

## Preflight

```bash
sudo ./install.sh --preflight-only
```

Preflight verifies the R9 package, the active R7 installed manifest, release identity, and current conntrack capability without changing the host.

## Staged source validation

```bash
sudo ./install.sh --staged-validation-only
```

This clones the active R7 tree into a temporary location, applies the R9 delta, patches inherited configuration and topology source, compiles and tests the staged tree, and removes it without switching the active release.

## Upgrade

```bash
sudo ./install.sh
```

The installer:

1. Verifies the active exact R7 baseline or accepted narrow live-hotfix variant.
2. Detects and, unless disabled, attempts to install the optional conntrack capability.
3. Creates protected backups of configuration, secrets, site overlay, connection database, and managed unit files.
4. Clones R7 into a new R9 release directory.
5. Applies the complete R9 delta and inherited-source migrations.
6. Migrates additive site-overlay service settings atomically.
7. Initializes the additive connection database schema.
8. Activates R9, restarts services, and runs health and protected-endpoint checks.
9. Rolls back to R7 automatically if activation or validation fails.

To skip optional dependency installation while retaining diagnostics:

```bash
sudo ./install.sh --no-install-optional-dependencies
```

## Idempotent reinstall

Running `sudo ./install.sh` again while R9 is active performs verification and returns `already_installed` without creating another release.

## Post-install checks

```bash
systemctl is-active caddy oauth2-proxy edgewatch-agent edgewatch-web edgewatch-admin.socket
sudo systemctl --failed --no-pager
curl -fsS http://127.0.0.1:8765/healthz | python3 -m json.tool
```

On deployments without oauth2-proxy, omit that optional unit from the command.

# EdgeWatch 0.6.1 R9 Production UAT Checklist

## Before upgrade

- [ ] R7 archive and R9 archive checksums verify.
- [ ] `sudo ./install.sh --preflight-only` passes.
- [ ] Current configuration, site overlay, secrets, and databases are backed up.

## Upgrade

- [ ] `sudo ./install.sh` returns `status: installed`.
- [ ] Conntrack capability diagnostics are accurate.
- [ ] A second `sudo ./install.sh` returns `already_installed`.

## Services and health

- [ ] Caddy is active.
- [ ] oauth2-proxy is active when installed.
- [ ] edgewatch-agent is active.
- [ ] edgewatch-web is active.
- [ ] edgewatch-admin.socket is active.
- [ ] `systemctl --failed` reports zero failed units.
- [ ] `/healthz` reports version 0.6.1, revision R9, build 0.6.1 R9, cache key 0.6.1-r9, and a fresh snapshot.

## Connection Intelligence

- [ ] Default query returns no more than 25 rows.
- [ ] Explicit limit 50 succeeds.
- [ ] Additional records produce `has_more` and `next_cursor`.
- [ ] Following cursors produces no duplicates.
- [ ] Invalid cursors fail cleanly.
- [ ] No failed `edgewatch-admin@...` unit appears.

## Architecture page

- [ ] Caddy status matches systemd evidence.
- [ ] oauth2-proxy appears only when present.
- [ ] EdgeWatch says `Collector active; web active.` for a fresh snapshot.
- [ ] WireGuard status remains accurate.
- [ ] Healthy node and link colors agree.
- [ ] Browser console has no errors.

## Preservation

- [ ] Custom site comments and unrelated sections remain.
- [ ] Monitored services include the ordered base and site union.
- [ ] Hostname lists preserve base and site values without duplicates.
- [ ] Connection, reputation, protection, alias, and policy history remains available.

# Rolling Back EdgeWatch 0.6.1 R9

The installer automatically rolls back when an R9 activation or readiness check fails.

To manually restore the exact pre-upgrade R7 release and protected state recorded by the last successful transaction:

```bash
sudo ./rollback.sh
```

Rollback restores:

- the prior `current` symlink
- protected configuration and secrets
- the pre-upgrade connection database state
- managed systemd unit files
- R7 agent and web service operation

The rollback command does not claim success until R7 health has been validated. Review the JSON result and then run:

```bash
sudo systemctl --failed --no-pager
curl -fsS http://127.0.0.1:8765/healthz | python3 -m json.tool
```

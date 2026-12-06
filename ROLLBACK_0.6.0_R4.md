# EdgeWatch 0.6.0 R4 Rollback

The installer records the exact active baseline before activation. On failure it restores the previous release symlink, configuration, databases, oauth2-proxy configuration, privileged administration units, and services. Forced rollback simulations cover both R14 and R2 baselines.

# EdgeWatch 0.6.0 R5 Rollback

The installer records the exact active baseline before activation. On failure it restores the previous release symlink, configuration, databases, oauth2-proxy configuration, privileged administration units, and services. Historical helper failure cleanup occurs only after successful activation validation.

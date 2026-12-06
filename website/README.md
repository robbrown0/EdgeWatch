# EdgeWatch product website

Static, six-page website for https://www.edgewatch.cc:

- `/` — introduction and a real application capture
- `/product/` — real application screenshots, monitoring coverage, and integrations
- `/security/` — access, privilege boundaries, and limitations
- `/install/` — full-server setup and existing-installation guidance
- `/releases/` — current and earlier public releases
- `/contact/` — the existing contact service

Edit the page copy and shared layout in `build.py`, then run `python3 website/build.py`. Styles, interaction code, brand mark, fonts, and social artwork live in `assets/`. The site uses the live app’s charcoal, peach, and violet palette with system typography. Capture provenance and redaction guidance are in `assets/app-captures/README.md`. Legacy font assets and their OFL licenses remain available for cached pages. No framework, dependency installation, or runtime build is required.

Serve `website/` with a static server for local review. Test contact behavior by intercepting `/api/v1/contact`; automated UI checks must not send real mail.

Production uses Caddy at `/var/www/edgewatch-site`. Back up the live site, copy the new assets and page directories first, and replace the root `index.html` atomically last. Retain existing `.well-known` data, service endpoints, and legacy assets needed by cached pages. The HTTPS/authentication configuration belongs to the host and is not changed by this website.

The copy describes the published 0.6.1 R9 full distribution. Changes to this website do not create a new application release.

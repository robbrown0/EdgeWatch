# EdgeWatch product website

Buildless static website for https://www.edgewatch.cc. The product copy and installation steps describe the reconciled 0.6.1 R9 full distribution.

Serve this directory with a static server for local review. Production retains the existing `/api/v1/contact` backend, security headers, social-card assets, canonical redirect, and hosting configuration. Contact tests should mock that endpoint; do not send real mail as part of automated UI checks.

Deployment copies `style.css`, `app.js`, and `icon.svg` first, then atomically replaces `index.html`. Preserve a protected backup of the prior site. Existing `/assets`, `.well-known`, `404.html`, sitemap and other hosting files are retained. The page links to GitHub rather than a direct package-download endpoint.

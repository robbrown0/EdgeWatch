# EdgeWatch 0.6.1 R1 known limitations

- Connection identity remains conservative. A name appears only when an existing integration supplies client context.
- Cached reputation evidence is informational and time-bounded. A clean result does not guarantee safety.
- Viewer requests do not refresh providers. Provider calls and controls remain in Administration.
- Dense global client sets can still require zooming or card selection despite clustering and route dimming.
- Recently ended visibility depends on bounded collector history.
- Automated browser acceptance used Chromium at desktop, mobile, iPad portrait, and iPad landscape dimensions. A Playwright WebKit binary and physical Safari device were unavailable in the build environment, so physical Safari execution remains a deployment acceptance step. Static URL-contract tests and a same-session cached R6-to-R1 browser upgrade test cover cache invalidation independently.

# EdgeWatch 0.6.0 R4 Installation

R4 supports these active baselines:

- EdgeWatch 0.5.9 R14
- EdgeWatch 0.6.0 R2
- EdgeWatch 0.6.0 R3

Verify the package checksum, extract the archive, and run `sudo ./install.sh`. The installer creates a protected baseline-specific backup, validates both databases, activates atomically, verifies matching 0.6.0 R4 health and snapshot identities, and restores the exact prior release on failure.

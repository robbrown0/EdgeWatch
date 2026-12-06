# EdgeWatch 0.6.0 R5 Installation

R5 supports an active EdgeWatch 0.5.9 R14, 0.6.0 R2, 0.6.0 R3, or 0.6.0 R4 baseline. Verify the checksum, extract the archive, and run `sudo ./install.sh`. The installer backs up the exact active baseline, validates both databases, activates atomically, verifies matching health and snapshot identity, validates the administration socket, clears only historical transient helper failures, and restores the exact prior release on failure.

# EdgeWatch 0.6.0 R3 Installation

R3 upgrades only an active EdgeWatch 0.5.9 R14 installation. Do not install R1 or R2.

```bash
cd ~/edgewatch-0.6.0-upgrade-r3
sudo ./install.sh
```

The installer verifies both manifests, backs up configuration and EdgeWatch databases, migrates protection data, validates Shadow mode, activates atomically, verifies matching 0.6.0 R3 health and snapshot identities, and restores R14 completely on failure.

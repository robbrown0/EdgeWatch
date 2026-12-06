# EdgeWatch 0.6.1 R9 Requirements Traceability

| Requirement | Implementation | Verification |
|---|---|---|
| Optional conntrack installation and diagnostics | `r9_installer_support.py`, `patch_release.py` | support tests, preflight output |
| Shared admin client | `edgewatch/admin_client.py`, `edgewatch/web.py` | package contract and protocol tests |
| 2 MiB defensive response ceiling | admin client and helper | oversized protocol tests |
| 25 default, 50 maximum | web route, helper, storage | pagination tests |
| Opaque stable cursor | `FlowStorage.query_page` | duplicate, omission, malformed and filter mismatch tests |
| No post-action after delivery failure | admin helper response boundary | source contract and helper tests |
| Freshness-based collector status | inherited `operations.py` source migration | topology tests |
| Missing service means unknown | inherited topology patch | topology tests |
| Additive service and hostname overlay | inherited `config.py` patch | overlay tests |
| Preserve site comments and unrelated sections | atomic text migration | migration tests |
| Optional oauth2-proxy topology | monitored-unit detection and topology logic | topology tests and host UAT |
| R7 data preservation and rollback | protected backup and rollback transaction | synthetic activation and rollback |
| R9 identity | payload metadata and installer | package contract, health UAT |

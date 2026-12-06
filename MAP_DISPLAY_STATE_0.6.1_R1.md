# EdgeWatch 0.6.1 R1 map and display-state design

## Priority

1. actively blocked
2. confirmed malicious
3. suspicious
4. review required
5. administrative activity
6. known normal activity
7. unknown normal activity
8. recently ended

The backend computes the priority once. The frontend consumes the normalized state and centralized token metadata.

## Status colors

| State | Color | Meaning |
| --- | --- | --- |
| Known | `#34d399` | Known normal activity |
| Administration | `#38bdf8` | Administrative activity |
| Unknown | `#94a3b8` | Unknown context without suspicious evidence |
| Review | `#f59e0b` | Review recommended |
| Suspicious | `#f97316` | Suspicious evidence |
| Malicious | `#ef4444` | Malicious reputation or confirmed high risk |
| Blocked | `#dc2626` | Active enforcement block |
| Recently ended | `#64748b` | No longer active |

Review is amber. Red is reserved for malicious or blocked states. The same token controls card accent, badge, marker ring, route, detail, activity, and legend.

## Direction patterns

| Direction | Pattern |
| --- | --- |
| Inbound | dashed `[6, 4]` |
| Outbound | dotted `[1, 4]` |
| Mixed | dash-dot `[7, 3, 1, 3]` |
| Recently ended | faded dashed `[4, 5]` |

Color communicates state. Line pattern communicates direction.

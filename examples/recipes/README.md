# Arodonata v2 Recipes

Compact, distraction-free recipes accompanying articles, tutorials, and documentation.

Unlike the full integration scripts in `examples/`, every recipe here:

- Uses zero-setup **SQLite** by default (no PostgreSQL required).
- Works across both standalone **SmartCenter** and **Multi-Domain Management (MDSM)** servers.
- Omits logging configuration boilerplate so the Check Point logic stays front and center.
- Supports offline **`--mock`** execution via `arodonata.testing` so you can verify output in seconds with zero lab hardware.

## Recipe Catalog

| Recipe | Topic | Offline Mock Command | Live Command |
| --- | --- | --- | --- |
| [`01_change_request_evidence.py`](01_change_request_evidence.py) | HTML, PDF, Markdown & JSON Change Request evidence (unpublished `OwnedSession` + published / read-only `RangeScope`) | `uv run examples/recipes/01_change_request_evidence.py --mock` | `uv run examples/recipes/01_change_request_evidence.py --hours 24` |

## Running Live Read-Only Recipes

Configure `.env` (or export `MGMT_SERVERS` and `ARODONATA_API_KEY` / `ARODONATA_PASSWORD`), then run any recipe directly:

```bash
# Single standalone SmartCenter (last 24 hours of published sessions)
uv run examples/recipes/01_change_request_evidence.py --hours 24

# Specific MDSM domain and session UID
uv run examples/recipes/01_change_request_evidence.py --domain Branch --session-uid <SESSION_UID>
```

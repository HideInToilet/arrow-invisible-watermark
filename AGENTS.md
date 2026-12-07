# ARROW v5 Invisible Watermark — Agent Entry Point

Single sources of truth:
- Production contract & constants: `arrow_service.py`, `arrow_v5.py`, `services/decode_api/v5.py`
- Bundled master & golden sample: `samples/v5/ARROW_master.svg`, `samples/v5/ARROW_13800138000.json`
- Human docs: `README.md`, `docs/DEPLOY.md`, `docs/DEPLOYMENT.md`, `docs/RECONSTRUCTION.md`, `docs/VERIFICATION_COUNTS.md`

Verify before finishing:
```bash
python -m tools.repo_policy.check --strict-docs
python -m unittest discover -s tests -v
```
In CI, `ruff check --select F821,F822,F823 .` and `docker build -t arrow-decode:v5 .` also run automatically.

Non-negotiable guards:
- Never commit `DECODE_TOKEN`, `.env`, private keys, user photos, or live `verifications.sqlite3` databases.
- Git push does not redeploy servers or publish the Mini Program; server updates must preserve `/opt/arrow/v5-data` and existing tokens.
- Keep `arrow-vector-v5` master geometry and thresholds consistent across code, tests, and docs.

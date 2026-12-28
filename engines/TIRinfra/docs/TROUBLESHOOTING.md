# TIRinfra — Troubleshooting & Exit Codes

## CLI Exit Codes

| Exit Code | Meaning |
|---|---|
| `0` | Success |
| `1` | Runtime / operational error (e.g., missing asset/finding ID, format error) |
| `2` | Scope or engagement ID validation error |
| `3` | Safety gate rejection (invalid signature, audit chain failure, unauthorized active mode) |
| `4` | CI policy threshold exceeded (`--fail-on-critical`) |

## Common Diagnostics

1. **Run `tirinfra doctor` first:** Checks runtime home, SQLite integrity, audit hash chain, loaded plugin count, and active offline intelligence pack.
2. **`Scope Error: authorization.approved must be true`:** Non-passive execution profiles intentionally fail closed unless `authorization.approved: true`, `ticket_id`, and valid UTC dates are present in `scope.yaml`.
3. **Asset skipped with `ot_protected`:** Device matched an OT/ICS/BMS/medical port (`102, 104, 502, 2404, 2575, 4840, 20000, 44818, 47808`) or `ot_ics` category. TIRinfra strictly forbids active probing on life-safety/OT equipment.
4. **Assessment aborted immediately:** Check for a `STOP` kill-switch file in `.tirinfra/` or `.tirinfra/engagements/<ENG-ID>/`. Remove it only after verifying it is safe to continue, then re-run with `--resume`.
5. **Update install rejected:** Verify the Ed25519 public key hex, ensure the zip was not modified, ensure there are no `..` path entries, and confirm the version is newer than the active pack.
6. **Database restore refused:** Backup `.sha256` sidecar did not match the `.db` file contents. Do not restore corrupted backups.
7. **API returns HTTP 401/403 on `POST`/`PATCH`:** Mutation endpoints require a valid `X-API-Key` header with `analyst`, `lead`, or `admin` role. Create one using `tirinfra api-key create --role analyst --owner "you"`.

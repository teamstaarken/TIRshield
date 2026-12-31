# Future Engine Adapter Template

Adding a 4th (or Nth) AI security engine to TIRai requires **zero changes** to:
- `tirai.domain`
- `tirai.contracts`
- `tirai.application`
- Database models or Alembic migrations

## Steps

1. Copy `adapter_template.py` into a new package (or external pip-installable plugin).
2. Implement all 7 methods of `tirai.ports.adapter.EngineAdapter`.
3. Declare supported protocols, offline modes, and `remote_only_categories` honestly in `manifest()`.
4. Register the plugin under `[project.entry-points."tirai.adapters"]`:
   ```toml
   [project.entry-points."tirai.adapters"]
   my_engine = "my_pkg.adapter:MyEngineAdapter"
   ```
5. Pass `tests/contract/test_adapter_conformance.py` and add frozen output fixtures.

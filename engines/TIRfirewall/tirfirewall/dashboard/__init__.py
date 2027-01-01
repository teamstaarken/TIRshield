"""Optional read-only FastAPI local dashboard (Module M20).

Security defaults:
- Strictly bound to 127.0.0.1 unless explicitly overridden by operator.
- Read-only endpoints only; no mutation APIs exposed.
- Strict Content-Security-Policy and Jinja2 autoescaping enabled.
"""

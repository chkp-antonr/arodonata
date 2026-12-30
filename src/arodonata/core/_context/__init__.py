"""Internal implementation submodules behind the `arodonata.core.context` facade (DA-032).

`arodonata.core.context` re-exports the full public and internal compatibility surface of
these submodules (`auth`, `overlay`, `write_session`, `lifecycle`); production and test code
MUST keep importing from `arodonata.core.context`, never from this package directly.

The shared module `logger`, the domain constants, and `normalize_domain_key()` live here so
every submodule (and any `monkeypatch.setattr(ctx_mod.logger, ...)` site) observes one and
the same logger object through the facade.
"""

from __future__ import annotations

import arlogi

SMC_USER_DOMAIN = "SMC User"
SYSTEM_DOMAIN_KEY = "System Data"
logger = arlogi.get_logger("arodonata.core.context")


def normalize_domain_key(domain: str | None) -> str:
    """Normalize `domain=None` or whitespace-only domain strings to `'System Data'`."""
    if not domain or not domain.strip():
        return SYSTEM_DOMAIN_KEY
    return domain.strip()

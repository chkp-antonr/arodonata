"""Domain and application-site expression parsing helpers for CPCRUD templates (split from `expressions.py`)."""

from __future__ import annotations

import re
from typing import Any

from arodonata.core.errors import ValidationError
from arodonata.cpcrud._expressions_common import _PARENS_EXPR_RE
from arodonata.cpcrud.models import NamingPrefixes

_DOMAIN_LABEL_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")


def _validate_domain_name(domain: str, *, raw_expr: str) -> str:
    clean = domain.strip()
    if not clean or "*" in clean or any(ch.isspace() for ch in clean) or "/" in clean or "\\" in clean:
        raise ValidationError(f"Invalid domain expression {raw_expr!r}.")
    if clean.startswith(".") or clean.endswith(".") or ".." in clean:
        raise ValidationError(f"Invalid domain expression {raw_expr!r}.")
    labels = clean.split(".")
    if len(labels) < 2 or not all(_DOMAIN_LABEL_RE.fullmatch(lbl) for lbl in labels):
        raise ValidationError(f"Invalid domain name {raw_expr!r}.")
    return clean


def normalize_wildcard_domain(token: str) -> str:
    """Normalize `*domain` or `*.domain` into a validated bare DNS domain string."""
    if not isinstance(token, str):
        raise ValidationError(f"Wildcard domain must be a string, got {type(token).__name__}.")
    clean = token.strip()
    if not clean:
        raise ValidationError("Wildcard domain expression cannot be empty.")
    if clean.startswith("*."):
        candidate = clean[2:]
    elif clean.startswith("*") or clean.startswith("."):
        candidate = clean[1:]
    else:
        candidate = clean
    return _validate_domain_name(candidate, raw_expr=token)


def wildcard_domain_to_cp_regex_urls(token: str) -> list[str]:
    """Convert `*domain` or `*.domain` into Check Point `url-list` regex patterns `[r'\\/domain', r'\\.domain']`."""
    domain = normalize_wildcard_domain(token)
    escaped = domain.replace(".", r"\.")
    return [f"\\/{escaped}", f"\\.{escaped}"]


def parse_app_site_expression(expr: str, *, prefixes: NamingPrefixes | None = None) -> dict[str, Any]:
    """Parse `*domain`, `*.domain`, or `SiteName(*d1, *.d2)` into a CPCRUD `application-site` spec."""
    if not isinstance(expr, str):
        raise ValidationError(f"Application-site expression must be a string, got {type(expr).__name__}.")
    eff = prefixes or NamingPrefixes()
    clean = expr.strip()
    if not clean:
        raise ValidationError("Application-site expression cannot be empty.")

    if clean.startswith("*"):
        domain = normalize_wildcard_domain(clean)
        return {
            "type": "application-site",
            "name": eff.format_app_site(domain, is_wildcard=True),
            "primary-category": "Custom_Application_Site",
            "urls-defined-as-regular-expression": True,
            "url-list": wildcard_domain_to_cp_regex_urls(domain),
        }

    match = _PARENS_EXPR_RE.fullmatch(clean)
    if match is None:
        raise ValidationError(f"Invalid application-site expression {expr!r}.")

    site_name = match.group(1).strip()
    raw_args = match.group(2).strip()
    if not site_name or "*" in site_name or any(ch.isspace() for ch in site_name):
        raise ValidationError(f"Invalid application-site name {site_name!r} in {expr!r}.")
    if not raw_args:
        raise ValidationError(f"Application-site expression {expr!r} requires at least one URL/domain entry.")

    items = [part.strip() for part in raw_args.split(",")]
    if any(not item for item in items):
        raise ValidationError(f"Empty URL entry in application-site expression {expr!r}.")

    has_wildcard = [item.startswith("*") for item in items]
    if any(has_wildcard) and not all(has_wildcard):
        raise ValidationError(
            f"Cannot mix wildcard ('*domain') and plain URL entries in application-site expression {expr!r}."
        )

    if all(has_wildcard):
        urls: list[str] = []
        for item in items:
            urls.extend(wildcard_domain_to_cp_regex_urls(item))
        dedup_urls = list(dict.fromkeys(urls))
        is_regex = True
    else:
        for item in items:
            if "*" in item or any(ch.isspace() for ch in item):
                raise ValidationError(f"Invalid URL entry {item!r} in application-site expression {expr!r}.")
        dedup_urls = list(dict.fromkeys(items))
        is_regex = False

    return {
        "type": "application-site",
        "name": site_name,
        "primary-category": "Custom_Application_Site",
        "urls-defined-as-regular-expression": is_regex,
        "url-list": dedup_urls,
    }

"""CPCRUD template expression parsing: objects, groups, ranges, services, domains, application sites.

The parser families live in `_expressions_*` sibling modules; every public symbol is re-exported here unchanged.
"""

from __future__ import annotations

from arodonata.cpcrud._expressions_common import _looks_like_app_site_url_or_domain
from arodonata.cpcrud._expressions_domains import (
    normalize_wildcard_domain as normalize_wildcard_domain,
)
from arodonata.cpcrud._expressions_domains import (
    parse_app_site_expression as parse_app_site_expression,
)
from arodonata.cpcrud._expressions_domains import (
    wildcard_domain_to_cp_regex_urls as wildcard_domain_to_cp_regex_urls,
)
from arodonata.cpcrud._expressions_objects import (
    expand_group_expression as expand_group_expression,
)
from arodonata.cpcrud._expressions_objects import (
    parse_group_expression as parse_group_expression,
)
from arodonata.cpcrud._expressions_objects import (
    parse_object_expression as parse_object_expression,
)
from arodonata.cpcrud._expressions_ranges import parse_range_token as parse_range_token
from arodonata.cpcrud._expressions_services import parse_service_expression as parse_service_expression

# Back-compat re-export anchor for a private helper consumed by tests.
_HELPER_REEXPORTS = (_looks_like_app_site_url_or_domain,)

__all__ = [
    "expand_group_expression",
    "normalize_wildcard_domain",
    "parse_app_site_expression",
    "parse_group_expression",
    "parse_object_expression",
    "parse_range_token",
    "parse_service_expression",
    "wildcard_domain_to_cp_regex_urls",
]

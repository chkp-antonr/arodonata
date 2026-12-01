"""Unit tests for application-site, category, and site-group sync, mapping, and search."""

from __future__ import annotations

import pytest

from arodonata.adapters.storage.cache.mappers import _cp_object_to_row, _record_to_cp_object
from arodonata.adapters.storage.tables import CPObjectRecord
from arodonata.core.models.common import (
    DEFAULT_OBJECT_TYPES,
    normalize_object_type,
    partition_entity_types,
)
from arodonata.core.models.objects import CPObject
from arodonata.core.services.object_service import resolve_object_query_command
from arodonata.core.services.search.terms import (
    classify_search_term,
    matches_classified_term,
    resolve_group_memberships,
    unescape_cp_regex_url,
)


@pytest.mark.spec("SCN-CACHE-013-4")
def test_default_object_types_aliases_and_show_commands() -> None:
    assert "application-site" in DEFAULT_OBJECT_TYPES
    assert "application-site-category" in DEFAULT_OBJECT_TYPES
    assert "application-site-group" in DEFAULT_OBJECT_TYPES

    assert normalize_object_type("app-site") == "application-site"
    assert normalize_object_type("site-category") == "application-site-category"
    assert normalize_object_type("app-site-group") == "application-site-group"

    assert resolve_object_query_command("application-site") == ("show-application-sites", {})
    assert resolve_object_query_command("application-site-category") == (
        "show-application-site-categories",
        {},
    )
    assert resolve_object_query_command("application-site-group") == (
        "show-application-site-groups",
        {},
    )

    part = partition_entity_types(["app-site", "site-category", "site-group", "host"])
    assert part.object_types == [
        "application-site",
        "application-site-category",
        "application-site-group",
        "host",
    ]


@pytest.mark.spec("SCN-CACHE-013-4")
def test_cp_object_round_trip_hydrates_categories_urls_and_groups() -> None:
    raw = {
        "uid": "site-win-1",
        "name": "MS_Windows_Update",
        "type": "application-site",
        "primary-category": "Windows_Updates_Cat",
        "additional-categories": ["OS_Updates", {"name": "Trusted_Vendors"}],
        "url-list": [r"\.windowsupdate\.com", r"\/update\.microsoft\.com"],
        "urls-defined-as-regular-expression": True,
        "description": "Windows Update endpoints",
        "groups": [{"name": "AppSiteGrp_OS", "uid": "asg-1"}],
        "domain": {"name": "DomA"},
    }
    obj = CPObject.from_cp_dict("mds1", "DomA", raw)
    assert obj.primary_category == "Windows_Updates_Cat"
    assert obj.additional_categories == ["OS_Updates", "Trusted_Vendors"]
    assert obj.url_list == [r"\.windowsupdate\.com", r"\/update\.microsoft\.com"]
    assert obj.urls_defined_as_regular_expression is True
    assert obj.description == "Windows Update endpoints"
    assert obj.groups == ["AppSiteGrp_OS"]

    row = _cp_object_to_row(obj)
    rec = CPObjectRecord(**row)
    restored = _record_to_cp_object(rec)
    assert restored.primary_category == "Windows_Updates_Cat"
    assert restored.additional_categories == ["OS_Updates", "Trusted_Vendors"]
    assert restored.url_list == [r"\.windowsupdate\.com", r"\/update\.microsoft\.com"]
    assert restored.urls_defined_as_regular_expression is True
    assert restored.description == "Windows Update endpoints"
    assert restored.groups == ["AppSiteGrp_OS"]


@pytest.mark.spec("SCN-CACHE-013-4")
def test_matches_classified_term_handles_raw_and_unescaped_urls_and_categories() -> None:
    assert unescape_cp_regex_url(r"\.windowsupdate\.com") == ".windowsupdate.com"
    assert unescape_cp_regex_url(r"\/windows\.com") == "/windows.com"

    site = CPObject.from_cp_dict(
        "mds1",
        "DomA",
        {
            "uid": "site-1",
            "name": "Custom_Win_Site",
            "type": "application-site",
            "primary-category": "Windows_Updates_Cat",
            "additional-categories": ["Patch_Management"],
            "url-list": [r"\.windowsupdate\.com", r"\/download\.windows\.com"],
            "urls-defined-as-regular-expression": True,
            "description": "Microsoft patch hosts",
        },
    )

    # Substring matches unescaped regex dot and raw regex string
    assert matches_classified_term(site, classify_search_term(".windowsupdate.com")) is True
    assert matches_classified_term(site, classify_search_term(".windows")) is True
    assert matches_classified_term(site, classify_search_term(r"\.windowsupdate\.com")) is True
    # Wildcard matches unescaped pattern
    assert matches_classified_term(site, classify_search_term("*.windowsupdate.*")) is True
    # Exact match hits unescaped URL and categories
    assert matches_classified_term(site, classify_search_term(".windowsupdate.com"), exact_match=True) is True
    assert matches_classified_term(site, classify_search_term("Windows_Updates_Cat"), exact_match=True) is True
    assert matches_classified_term(site, classify_search_term("Patch_Management"), exact_match=True) is True
    # Description substring matches when not exact
    assert matches_classified_term(site, classify_search_term("patch hosts"), exact_match=False) is True
    assert matches_classified_term(site, classify_search_term("patch hosts"), exact_match=True) is False


@pytest.mark.spec("SCN-CACHE-013-4")
def test_resolve_group_memberships_traverses_site_groups_and_categories() -> None:
    site = CPObject.from_cp_dict(
        "mds1",
        "DomA",
        {
            "uid": "site-1",
            "name": "MS_Windows_Update",
            "type": "application-site",
            "primary-category": "Windows_Updates_Cat",
            "url-list": [r"\.windowsupdate\.com"],
        },
    )
    category = CPObject.from_cp_dict(
        "mds1",
        "DomA",
        {
            "uid": "cat-1",
            "name": "Windows_Updates_Cat",
            "type": "application-site-category",
        },
    )
    site_grp = CPObject.from_cp_dict(
        "mds1",
        "DomA",
        {
            "uid": "asg-1",
            "name": "Allowed_OS_Updates_Grp",
            "type": "application-site-group",
            "members": ["cat-1"],
        },
    )

    memberships = resolve_group_memberships([site], [site, category, site_grp], max_depth=3)
    assert "site-1" in memberships
    nodes = memberships["site-1"]
    assert [(n.uid, n.depth) for n in nodes] == [("cat-1", 1), ("asg-1", 2)]

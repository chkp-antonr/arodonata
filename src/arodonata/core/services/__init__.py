"""Core domain services for Arodonata v2 (`DomainService`, `DomainSyncCoordinator`,
`ObjectService`, `ServiceCacheService`, `AssetRefreshService`, `SearchService`).

Strictly depends on `ApiPort`, `CachePort`, and `LockPort` protocols without transport or ORM imports.
"""

from arodonata.core.services.asset_service import (
    AssetRefreshService,
    ClusterRelationshipManager,
    VSXRelationshipManager,
)
from arodonata.core.services.domain_service import (
    SYSTEM_DOMAIN_KEY,
    DomainListRefreshTracker,
    DomainService,
    parse_domain_dict,
)
from arodonata.core.services.gateway_exec import (
    CliPortGatewayTransport,
    CpridGatewayTransport,
    GatewayExecutionService,
    build_mgmt_cli_bootstrap_script,
    build_mgmt_cli_cleanup_script,
    check_command_bundle_script,
    compile_adhoc_vs_wrapped_script,
    compile_gateway_command_bundle,
    dedupe_sgm_results,
    delete_command_bundle_script,
    ensure_command_bundle_script,
    is_non_sic_target,
    parse_bundle_stdout,
    resolve_execution_targets,
    slice_sgms_for_vs,
)
from arodonata.core.services.object_service import (
    OBJECT_TYPE_TO_SHOW_COMMAND,
    ObjectService,
    extract_changes_from_show_changes,
    resolve_object_query_command,
)
from arodonata.core.services.route_collector import (
    DEFAULT_ROUTE_COLLECT_REPOSITORY_SCRIPT_NAME,
    ParsedCliRoute,
    RepositoryScriptArgsCallable,
    build_route_collection_repository_script,
    build_route_collection_script,
    decode_cprid_task_output,
    execute_gateway_cli,
    format_route_collection_repository_args,
    parse_clish_show_route,
    parse_combined_cli_routes,
    parse_ip_route_show,
    resolve_gateway_cli_targets,
    routes_to_topology_entries,
)
from arodonata.core.services.script_service import ScriptRepositoryService
from arodonata.core.services.search_service import (
    ClassifiedSearchTerm,
    SearchService,
    SearchTermKind,
    classify_search_term,
    matches_classified_term,
)
from arodonata.core.services.service_cache import (
    SERVICE_TYPE_TO_SHOW_COMMAND,
    ServiceCacheService,
    resolve_service_query_command,
)
from arodonata.core.services.sync_coordinator import (
    DomainProbeResult,
    DomainSyncCoordinator,
    DomainSyncHandler,
    parse_cp_publish_timestamp,
)
from arodonata.core.services.topology_service import (
    EXCLUDED_GATEWAY_TYPES,
    POLICY_GATEWAY_TYPES,
    TopologyService,
    is_policy_enforcing_gateway,
)

__all__ = [
    "AssetRefreshService",
    "ClassifiedSearchTerm",
    "CliPortGatewayTransport",
    "ClusterRelationshipManager",
    "CpridGatewayTransport",
    "DEFAULT_ROUTE_COLLECT_REPOSITORY_SCRIPT_NAME",
    "DomainListRefreshTracker",
    "DomainProbeResult",
    "DomainService",
    "DomainSyncCoordinator",
    "DomainSyncHandler",
    "EXCLUDED_GATEWAY_TYPES",
    "GatewayExecutionService",
    "OBJECT_TYPE_TO_SHOW_COMMAND",
    "ObjectService",
    "POLICY_GATEWAY_TYPES",
    "ParsedCliRoute",
    "RepositoryScriptArgsCallable",
    "SERVICE_TYPE_TO_SHOW_COMMAND",
    "SYSTEM_DOMAIN_KEY",
    "ScriptRepositoryService",
    "SearchService",
    "SearchTermKind",
    "ServiceCacheService",
    "TopologyService",
    "VSXRelationshipManager",
    "build_mgmt_cli_bootstrap_script",
    "build_mgmt_cli_cleanup_script",
    "build_route_collection_repository_script",
    "build_route_collection_script",
    "check_command_bundle_script",
    "classify_search_term",
    "compile_adhoc_vs_wrapped_script",
    "compile_gateway_command_bundle",
    "decode_cprid_task_output",
    "dedupe_sgm_results",
    "delete_command_bundle_script",
    "ensure_command_bundle_script",
    "execute_gateway_cli",
    "extract_changes_from_show_changes",
    "format_route_collection_repository_args",
    "is_non_sic_target",
    "is_policy_enforcing_gateway",
    "matches_classified_term",
    "parse_bundle_stdout",
    "parse_clish_show_route",
    "parse_combined_cli_routes",
    "parse_cp_publish_timestamp",
    "parse_domain_dict",
    "parse_ip_route_show",
    "resolve_execution_targets",
    "resolve_gateway_cli_targets",
    "resolve_object_query_command",
    "resolve_service_query_command",
    "routes_to_topology_entries",
    "slice_sgms_for_vs",
]

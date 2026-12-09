# 14 — IPv6 & Dual-Stack Automation (`14_ipv6_and_dual_stack.py`)

Demonstrates offline (`--mock`) and live guarded Check Point IPv6 / dual-stack workflows: IPv6 and ICMPv6 shorthand parsing (`parse_object_expression`, `parse_service_expression`), CPCRUD creation of IPv6 `host`/`network`/`address-range`/`group`/`service-icmp6`/access-rule entities, RFC-5952 compressed vs. expanded IPv6 conflict detection, complementary IPv4->dual-stack host upgrade, AF-isolated `search_objects`, `query_objects(ip_subnet=...)`, local `filter_rulebase` (`src:...` and `svc:icmp6/128`), and compensating `inverse()` rollback.

## Source Code (`examples/14_ipv6_and_dual_stack.py`)

```python title="examples/14_ipv6_and_dual_stack.py"
--8<-- "examples/14_ipv6_and_dual_stack.py"
```

# Changelog

## Unreleased - 2026-12-31

### Added

- Added detections and positive and negative fixtures for pullfrog Codex configuration changes (CVE-2026-162880), ARTEX agent traffic access (CVE-2026-162817), and ARTEX browser access to internal destinations (CVE-2026-162831).

- Added six ARTEX detections: the low-severity self-declared assessment User-Agent, run markers in browser User-Agents, Docker-related User-Agents, Docker API port requests, and low-severity file and process task-directory hunting. Included positive and negative tests. Total rules: 119 → 125; AOF defense rules: 8 → 14.

- Added detections for RemMap MCP001, MCP032, MCP033, and A2A025–A2A029, and for risky MCP tool calls described in CVE-2026-162819 and CVE-2026-162835. Total rules: 112 → 119.
- Added high-severity `rules/aof-defense/aof_artex_http_user_agent.yml` for ARTEX, AntiFox, and ScopeWeaver User-Agents, with positive and negative tests. Total rules: 111 → 112; AOF defense rules: 7 → 8. Added an ARTEX burst hint to the Zeek AOF notice rule.

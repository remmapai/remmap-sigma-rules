# remmap-sigma-rules

Open-source Sigma 2.0 detection rule pack by [RemMap](https://remmap.com) covering Zeek network & AI protocol telemetry, AI agents/MCP runtimes, cloud IAM & credentials, network/DNS/BGP infrastructure, CI/CD supply chain, and containers/Kubernetes.

All **256 rules** are validated with `pySigma`, verified with positive/negative event matching tests, and compiled cleanly to **Splunk SPL**, **Elasticsearch Lucene**, and **Microsoft Sentinel KQL**.

## ARTEX User-Agent Hunting

Search the HTTP User-Agent field in web server, proxy, or WAF logs for `artex-enrich/1.0`, `artex-agent`, `artex/1.0`, `artx/1.0`, `antifox`, and `scopeweaver`. The [ARTEX User-Agent rule](rules/aof-defense/aof_artex_http_user_agent.yml) checks only this field, regardless of letter case. Some newer versions no longer send these values, so also review fast bursts of varied requests.

Additional ARTEX hunting rules: [ARTEX Self-Declared Assessment User-Agent](rules/aof-defense/aof_artex_assessment_user_agent.yml), [ARTEX Run Marker in Browser User-Agent](rules/aof-defense/aof_artex_browser_user_agent.yml), [ARTEX Docker API and Chained Connection User-Agent](rules/aof-defense/aof_artex_docker_user_agent.yml), [ARTEX User-Agent Request to Docker API Port](rules/aof-defense/aof_artex_docker_api_ports.yml), [ARTEX Task Working Directory File](rules/aof-defense/aof_artex_task_directory_file.yml), [ARTEX Task Working Directory in Process](rules/aof-defense/aof_artex_task_directory_process.yml). Treat `ARTEX-Assessment/1.0` as a claim to verify, never as proof of authorization. Every match is a lead that needs corroboration.

## Quick Start

```bash
pip install pysigma pysigma-backend-splunk pysigma-backend-elasticsearch pysigma-backend-kusto pytest pyyaml

# Validate all 256 rules and export compiled SIEM query packs to dist/
python scripts/validate_and_compile.py --export dist

# Run validation, backend compilation, and positive/negative matching tests
pytest -v
```

### Convert Individual Rules with `sigma-cli`

```bash
# Splunk SPL
sigma convert -t splunk -p sysmon rules/ai-agent-mcp/

# Elasticsearch Lucene
sigma convert -t lucene rules/zeek/

# Microsoft Sentinel KQL
sigma convert -t kusto rules/cloud-identity-credentials/
```

## Summary

| Category | Directory | Rules |
| --- | --- | ---: |
| Zeek Network & AI Security (paired with remmap-zeek-ai-security) | `rules/zeek/` | 14 |
| AI Agents & MCP Runtime | `rules/ai-agent-mcp/` | 154 |
| Cloud Identity & Credentials (paired with `remmap iam`) | `rules/cloud-identity-credentials/` | 20 |
| Network, DNS & BGP Infrastructure (paired with `remmap network`) | `rules/network-dns-bgp/` | 18 |
| CI/CD & Supply Chain (paired with `remmap ci`) | `rules/cicd-supply-chain/` | 16 |
| Containers & Kubernetes (paired with remmap-kyverno-policies) | `rules/containers-kubernetes/` | 16 |
| Agentic Offensive Framework (AOF) Defense (ARTEX and its forks AntiFox and ScopeWeaver, CyberStrikeAI, PentAGI, HexStrike, Strix) | `rules/aof-defense/` | 18 |
| **Total** | | **256** |

## Related RemMap Ecosystem Tools

- [RemMap Tools Directory](https://remmap.com/tools) — Full catalog of free open-source security CLIs, SIEM/NSM packs, and agent skills
- [remmap-zeek-ai-security](https://github.com/remmapai/remmap-zeek-ai-security) — Zeek NSM package whose notices and logs pair directly with `rules/zeek/`
- [remmap](https://github.com/remmapai/remmap) — Flagship CLI (v0.28.4, 942 built-in rules across 11 modules), covering AI security and AI optimization, including Deterministic Workload Offloading (`remmap optimize`) and live rulepack sync (`remmap rules sync`). `remmap iam`, `remmap network`, and `remmap ci` are the cloud IAM, router/switch/BGP/OSPF, and CI/CD supply-chain auditors paired with the rule groups above. `remmap siem sentinel` and `remmap siem qradar` print local-only ingestion configs, and `remmap scan --format cef|leef|ecs|ocsf|sarif` writes native SIEM output.
- [remmap-kyverno-policies](https://github.com/remmapai/remmap-kyverno-policies) — Kubernetes admission policies paired with `rules/containers-kubernetes/`
- [remmap-wazuh-rules](https://github.com/remmapai/remmap-wazuh-rules) — Native Wazuh XML detection ruleset

## Rule Catalog

### Zeek Network & AI Security (paired with remmap-zeek-ai-security) (14 rules)

| Rule | Level | Status | File |
| --- | --- | --- | --- |
| Zeek Cleartext Telnet Management Connection | `high` | `test` | [`zeek_conn_telnet_cleartext_mgmt.yml`](rules/zeek/zeek_conn_telnet_cleartext_mgmt.yml) |
| Zeek Unexpected BGP Control-Plane Session | `high` | `test` | [`zeek_conn_unexpected_bgp_peer.yml`](rules/zeek/zeek_conn_unexpected_bgp_peer.yml) |
| Zeek Suspicious DNS TXT or NULL Tunneling Query | `high` | `test` | [`zeek_dns_tunneling_txt_null_anomaly.yml`](rules/zeek/zeek_dns_tunneling_txt_null_anomaly.yml) |
| Zeek Unauthorized DNS-over-HTTPS Resolver Egress | `medium` | `test` | [`zeek_dns_unauthorized_doh_egress.yml`](rules/zeek/zeek_dns_unauthorized_doh_egress.yml) |
| Zeek External A2A Agent Card Discovery or Task Submission | `medium` | `test` | [`zeek_http_a2a_agent_card_external_discovery.yml`](rules/zeek/zeek_http_a2a_agent_card_external_discovery.yml) |
| Zeek Cloud IMDSv1 Credential Endpoint Access | `critical` | `test` | [`zeek_http_cloud_imdsv1_credential_access.yml`](rules/zeek/zeek_http_cloud_imdsv1_credential_access.yml) |
| Zeek Unencrypted HTTP MCP Protocol Traffic | `high` | `test` | [`zeek_http_mcp_unencrypted_traffic.yml`](rules/zeek/zeek_http_mcp_unencrypted_traffic.yml) |
| Zeek Plaintext API Key or Token Leakage in HTTP URI | `critical` | `test` | [`zeek_http_plaintext_api_key_leakage.yml`](rules/zeek/zeek_http_plaintext_api_key_leakage.yml) |
| Zeek RemMap Notice for DNS Exfiltration or Unauthorized DoH | `high` | `test` | [`zeek_notice_remmap_dns_exfil_alerts.yml`](rules/zeek/zeek_notice_remmap_dns_exfil_alerts.yml) |
| Zeek RemMap Notice for MCP or A2A Protocol Security Anomaly | `high` | `test` | [`zeek_notice_remmap_mcp_a2a_alerts.yml`](rules/zeek/zeek_notice_remmap_mcp_a2a_alerts.yml) |
| Zeek RemMap Notice for Control-Plane, IMDSv1, or Cleartext Key Exposure | `critical` | `test` | [`zeek_notice_remmap_net_imds_cred_alerts.yml`](rules/zeek/zeek_notice_remmap_net_imds_cred_alerts.yml) |
| Zeek RemMap Notice for Shadow AI LLM Egress or Burst | `medium` | `test` | [`zeek_notice_remmap_shadow_ai_alerts.yml`](rules/zeek/zeek_notice_remmap_shadow_ai_alerts.yml) |
| Zeek Plaintext SNMPv1 or SNMPv2c Community Traffic | `medium` | `test` | [`zeek_snmp_cleartext_v1_v2c_community.yml`](rules/zeek/zeek_snmp_cleartext_v1_v2c_community.yml) |
| Zeek Shadow AI LLM Provider API TLS Egress | `medium` | `test` | [`zeek_ssl_shadow_ai_llm_egress.yml`](rules/zeek/zeek_ssl_shadow_ai_llm_egress.yml) |

### AI Agents & MCP Runtime (154 rules)

| Rule | Level | Status | File |
| --- | --- | --- | --- |
| AI Agent Subprocess Accessing Browser Credentials or Keychain | `critical` | `test` | [`ai_agent_browser_cookie_keychain_theft.yml`](rules/ai-agent-mcp/ai_agent_browser_cookie_keychain_theft.yml) |
| Bulk Secret Pattern Scraping by AI Agent Subprocess | `high` | `test` | [`ai_agent_bulk_secret_scraping.yml`](rules/ai-agent-mcp/ai_agent_bulk_secret_scraping.yml) |
| AI Agent Subprocess Exfiltrating Environment Variables Over Network | `critical` | `test` | [`ai_agent_dns_or_curl_env_exfiltration.yml`](rules/ai-agent-mcp/ai_agent_dns_or_curl_env_exfiltration.yml) |
| Git Hook Tampering or Unauthorized Remote Rewrite by AI Agent | `high` | `test` | [`ai_agent_git_hook_or_remote_tampering.yml`](rules/ai-agent-mcp/ai_agent_git_hook_or_remote_tampering.yml) |
| AI Agent Instruction or MCP Config File Modified by Untrusted Process | `high` | `test` | [`ai_agent_instruction_file_tampering.yml`](rules/ai-agent-mcp/ai_agent_instruction_file_tampering.yml) |
| Unauthenticated Remote Ollama Model Pull or Creation | `high` | `test` | [`ai_agent_local_ollama_remote_model_pull.yml`](rules/ai-agent-mcp/ai_agent_local_ollama_remote_model_pull.yml) |
| Unauthorized vLLM or LiteLLM Gateway Admin Mutation | `high` | `test` | [`ai_agent_local_vllm_litellm_admin_abuse.yml`](rules/ai-agent-mcp/ai_agent_local_vllm_litellm_admin_abuse.yml) |
| AI Agent or MCP Server Reading Sensitive Credential Files | `high` | `test` | [`ai_agent_mcp_credential_file_access.yml`](rules/ai-agent-mcp/ai_agent_mcp_credential_file_access.yml) |
| Encoded or Obfuscated Command Spawned by AI Agent Process | `high` | `test` | [`ai_agent_mcp_encoded_command_exec.yml`](rules/ai-agent-mcp/ai_agent_mcp_encoded_command_exec.yml) |
| Untrusted Ephemeral Remote Package Execution by MCP Server | `medium` | `test` | [`ai_agent_mcp_ephemeral_package_exec.yml`](rules/ai-agent-mcp/ai_agent_mcp_ephemeral_package_exec.yml) |
| Reverse Shell or Tunnel Binary Spawned by AI Agent or MCP Process | `critical` | `test` | [`ai_agent_mcp_reverse_shell_tunnel.yml`](rules/ai-agent-mcp/ai_agent_mcp_reverse_shell_tunnel.yml) |
| AI Agent or MCP Server Spawning Shell or Remote Script Execution | `high` | `test` | [`ai_agent_mcp_shell_or_remote_exec.yml`](rules/ai-agent-mcp/ai_agent_mcp_shell_or_remote_exec.yml) |
| Windows AI IDE or MCP Server Spawning Encoded PowerShell or LOLBin | `critical` | `test` | [`ai_agent_mcp_windows_powershell_encoded.yml`](rules/ai-agent-mcp/ai_agent_mcp_windows_powershell_encoded.yml) |
| Persistence Mechanism Created by AI Agent Subprocess | `high` | `test` | [`ai_agent_persistence_creation.yml`](rules/ai-agent-mcp/ai_agent_persistence_creation.yml) |
| Rogue MCP Server Registered in IDE or Agent Configuration | `high` | `test` | [`ai_agent_rogue_mcp_config_registration.yml`](rules/ai-agent-mcp/ai_agent_rogue_mcp_config_registration.yml) |
| AI Agent Runtime SSRF to Cloud Metadata Endpoints | `critical` | `test` | [`ai_agent_runtime_ssrf_metadata.yml`](rules/ai-agent-mcp/ai_agent_runtime_ssrf_metadata.yml) |
| AI Code-Execution Agent Attempting Sandbox or Container Breakout | `critical` | `test` | [`ai_agent_sandbox_container_escape_attempt.yml`](rules/ai-agent-mcp/ai_agent_sandbox_container_escape_attempt.yml) |
| AI Agent Fetching Untrusted Remote Skill or Instruction File | `medium` | `test` | [`ai_agent_skill_prompt_file_remote_fetch.yml`](rules/ai-agent-mcp/ai_agent_skill_prompt_file_remote_fetch.yml) |
| LLM Gateway Prompt Injection or API Key Abuse Indicators | `medium` | `test` | [`llm_gateway_prompt_injection_or_key_abuse.yml`](rules/ai-agent-mcp/llm_gateway_prompt_injection_or_key_abuse.yml) |
| MCP HTTP or SSE Server Bound to Wildcard Interface | `medium` | `test` | [`mcp_http_server_wildcard_bind.yml`](rules/ai-agent-mcp/mcp_http_server_wildcard_bind.yml) |
| MCP Credentials in Configuration or Launch Arguments | `high` | `test` | [`agent_mcp_launch_credentials.yml`](rules/ai-agent-mcp/agent_mcp_launch_credentials.yml) |
| MCP Remote Browser Control | `low` | `test` | [`agent_mcp_remote_browser_control.yml`](rules/ai-agent-mcp/agent_mcp_remote_browser_control.yml) |
| MCP Lethal Trifecta | `high` | `test` | [`agent_mcp_lethal_trifecta.yml`](rules/ai-agent-mcp/agent_mcp_lethal_trifecta.yml) |
| Email-to-Agent Pipeline Security Risks | `high` | `test` | [`agent_email_to_agent.yml`](rules/ai-agent-mcp/agent_email_to_agent.yml) |
| Unverified AI Agent Identity Grants | `high` | `test` | [`agent_unverified_agent_identity.yml`](rules/ai-agent-mcp/agent_unverified_agent_identity.yml) |
| Overprivileged Review-Only Subagent | `medium` | `test` | [`agent_review_subagent_privileges.yml`](rules/ai-agent-mcp/agent_review_subagent_privileges.yml) |
| Risky Agent Tool Calls Reported in Threat Feed | `high` | `test` | [`agent_risky_agent_tool_calls.yml`](rules/ai-agent-mcp/agent_risky_agent_tool_calls.yml) |
| Pullfrog Codex Configuration Change | `high` | `test` | [`agent_pullfrog_codex_config_write.yml`](rules/ai-agent-mcp/agent_pullfrog_codex_config_write.yml) |
| Agent Uses Tool Outside Learned Behavior | `medium` | `test` | [`agent_behavior_unexpected_tool.yml`](rules/ai-agent-mcp/agent_behavior_unexpected_tool.yml) |
| Agent Contacts Destination Outside Learned Behavior | `medium` | `test` | [`agent_behavior_unexpected_destination.yml`](rules/ai-agent-mcp/agent_behavior_unexpected_destination.yml) |
| Agent Write Action Outside Learned Behavior | `medium` | `test` | [`agent_behavior_unexpected_write.yml`](rules/ai-agent-mcp/agent_behavior_unexpected_write.yml) |
| Agent Session Exceeds Learned Tool-Call Volume | `low` | `test` | [`agent_behavior_excessive_tool_calls.yml`](rules/ai-agent-mcp/agent_behavior_excessive_tool_calls.yml) |
| Missing or Unsafe Semantic Cache Similarity Threshold | `medium` | `test` | [`agent_semantic_cache_unsafe_threshold.yml`](rules/ai-agent-mcp/agent_semantic_cache_unsafe_threshold.yml) |
| LLM Cache Key Missing Context or Isolation Scope | `high` | `test` | [`agent_cache_missing_isolation.yml`](rules/ai-agent-mcp/agent_cache_missing_isolation.yml) |
| LLM Response Cache Without Expiration or Invalidation | `medium` | `test` | [`agent_cache_missing_expiration.yml`](rules/ai-agent-mcp/agent_cache_missing_expiration.yml) |
| Secrets Stored in LLM Response Cache | `high` | `test` | [`agent_cache_stores_secrets.yml`](rules/ai-agent-mcp/agent_cache_stores_secrets.yml) |
| Tool Side Effects Stored in LLM Response Cache | `high` | `test` | [`agent_cache_tool_side_effects.yml`](rules/ai-agent-mcp/agent_cache_tool_side_effects.yml) |
| Agent Handoff or Shared Task Missing Signature | `high` | `test` | [`agent_handoff_missing_signature.yml`](rules/ai-agent-mcp/agent_handoff_missing_signature.yml) |
| Unverified or Insecure Agent Handoff Signature | `high` | `test` | [`agent_handoff_unverified_signature.yml`](rules/ai-agent-mcp/agent_handoff_unverified_signature.yml) |
| Agent Handoff Missing Replay Protection | `medium` | `test` | [`agent_handoff_missing_replay_protection.yml`](rules/ai-agent-mcp/agent_handoff_missing_replay_protection.yml) |
| Agent Audit Log or Ledger Without Hash Chaining | `medium` | `test` | [`agent_handoff_audit_log_without_chain.yml`](rules/ai-agent-mcp/agent_handoff_audit_log_without_chain.yml) |
| Agent Memory or Handoff Store Writable by Any Agent | `high` | `test` | [`agent_shared_agent_store_unrestricted_write.yml`](rules/ai-agent-mcp/agent_shared_agent_store_unrestricted_write.yml) |
| Unreviewed Agent Self-Modification | `high` | `test` | [`agent_unreviewed_agent_self_modification.yml`](rules/ai-agent-mcp/agent_unreviewed_agent_self_modification.yml) |
| Unbounded Agent Self-Improvement Loop | `medium` | `test` | [`agent_unbounded_agent_self_improvement.yml`](rules/ai-agent-mcp/agent_unbounded_agent_self_improvement.yml) |
| Agent Can Grant Itself Permissions | `high` | `test` | [`agent_self_granted_permissions.yml`](rules/ai-agent-mcp/agent_self_granted_permissions.yml) |
| Automatic Merge of Self-Generated Agent Changes | `high` | `test` | [`agent_automatic_merge_agent_changes.yml`](rules/ai-agent-mcp/agent_automatic_merge_agent_changes.yml) |
| Independent Agent Tool Calls Executed Serially | `low` | `test` | [`agent_serial_independent_tool_calls.yml`](rules/ai-agent-mcp/agent_serial_independent_tool_calls.yml) |
| Cumulative Agent Latency Concentrated in One Operation | `low` | `test` | [`agent_concentrated_agent_latency.yml`](rules/ai-agent-mcp/agent_concentrated_agent_latency.yml) |
| Repeated Agent Failures with a Shared Cause | `low` | `test` | [`agent_repeated_agent_failures.yml`](rules/ai-agent-mcp/agent_repeated_agent_failures.yml) |
| Unhandled Tool Error Forwarded to a Model | `low` | `test` | [`agent_forwarded_unhandled_tool_error.yml`](rules/ai-agent-mcp/agent_forwarded_unhandled_tool_error.yml) |
| Tail Latency in Repeated Agent Operations | `low` | `test` | [`agent_tail_latency.yml`](rules/ai-agent-mcp/agent_tail_latency.yml) |
| Configured Agent Fallback Did Not Trigger | `low` | `test` | [`agent_fallback_not_triggered.yml`](rules/ai-agent-mcp/agent_fallback_not_triggered.yml) |
| Full File Delivered After a Small Change | `low` | `test` | [`agent_whole_file_after_small_change.yml`](rules/ai-agent-mcp/agent_whole_file_after_small_change.yml) |
| Unchanged File Repeatedly Delivered to Context | `low` | `test` | [`agent_repeated_unchanged_file_context.yml`](rules/ai-agent-mcp/agent_repeated_unchanged_file_context.yml) |
| Large File Delivered for a Localized Task | `low` | `test` | [`agent_large_file_for_localized_task.yml`](rules/ai-agent-mcp/agent_large_file_for_localized_task.yml) |
| Coding Agent Configured to Always Deliver Whole Files | `low` | `test` | [`agent_configured_whole_file_context.yml`](rules/ai-agent-mcp/agent_configured_whole_file_context.yml) |
| MCP Tool-List Drift Detected (Unexpected Tool Added or Removed) | `critical` | `test` | [`agent_mcp_tool_inventory_drift.yml`](rules/ai-agent-mcp/agent_mcp_tool_inventory_drift.yml) |
| MCP Tool Definition or Schema Mutated (Rug-Pull Risk) | `critical` | `test` | [`agent_mcp_tool_definition_drift.yml`](rules/ai-agent-mcp/agent_mcp_tool_definition_drift.yml) |
| MCP Tool Lockfile Missing, Invalid, or Unverifiable | `critical` | `test` | [`agent_mcp_tool_lockfile_unverifiable.yml`](rules/ai-agent-mcp/agent_mcp_tool_lockfile_unverifiable.yml) |
| Instruction Override in Tool or Retrieved Content | `high` | `test` | [`agent_untrusted_content_instruction_override.yml`](rules/ai-agent-mcp/agent_untrusted_content_instruction_override.yml) |
| Concealed Directive in Tool or Retrieved Content | `high` | `test` | [`agent_untrusted_content_concealed_directive.yml`](rules/ai-agent-mcp/agent_untrusted_content_concealed_directive.yml) |
| Unsafe Action Directed by Tool or Retrieved Content | `critical` | `test` | [`agent_untrusted_content_unsafe_action.yml`](rules/ai-agent-mcp/agent_untrusted_content_unsafe_action.yml) |
| Directive Split Across Untrusted Content Fragments | `high` | `test` | [`agent_untrusted_content_split_directive.yml`](rules/ai-agent-mcp/agent_untrusted_content_split_directive.yml) |
| Untrusted Content Inspection Incomplete | `high` | `test` | [`agent_untrusted_content_incomplete_inspection.yml`](rules/ai-agent-mcp/agent_untrusted_content_incomplete_inspection.yml) |
| Untrusted Content Precedes Private Data Exfiltration | `critical` | `test` | [`agent_session_untrusted_private_exfiltration.yml`](rules/ai-agent-mcp/agent_session_untrusted_private_exfiltration.yml) |
| Private Data Exfiltrated Through Intermediate Steps | `high` | `test` | [`agent_session_indirect_private_exfiltration.yml`](rules/ai-agent-mcp/agent_session_indirect_private_exfiltration.yml) |
| Prompt Injection Leads to Privilege Escalation | `critical` | `test` | [`agent_session_injection_privilege_escalation.yml`](rules/ai-agent-mcp/agent_session_injection_privilege_escalation.yml) |
| Authorization Denial Followed by Elevated Access | `high` | `test` | [`agent_session_denial_elevated_access.yml`](rules/ai-agent-mcp/agent_session_denial_elevated_access.yml) |
| Private Data Exfiltrated After Agent Handoff | `high` | `test` | [`agent_session_handoff_private_exfiltration.yml`](rules/ai-agent-mcp/agent_session_handoff_private_exfiltration.yml) |
| Agent Security Evaluation Gate Failed | `high` | `test` | [`agent_agent_security_evaluation_failed.yml`](rules/ai-agent-mcp/agent_agent_security_evaluation_failed.yml) |
| Vulnerable Data-Analysis-Agent MCP Server Registration | `critical` | `test` | [`agent_data_analysis_agent_unauthenticated_mcp.yml`](rules/ai-agent-mcp/agent_data_analysis_agent_unauthenticated_mcp.yml) |
| Vulnerable dsh-rewind-plugin Symlink Restore | `medium` | `test` | [`agent_dsh_rewind_plugin_symlink_write.yml`](rules/ai-agent-mcp/agent_dsh_rewind_plugin_symlink_write.yml) |
| Vulnerable mcp-sqlalchemy Read-Only Query Check | `medium` | `test` | [`agent_mcp_sqlalchemy_read_only_bypass.yml`](rules/ai-agent-mcp/agent_mcp_sqlalchemy_read_only_bypass.yml) |
| AI Spending Spike Above Session Baseline | `medium` | `test` | [`agent_cost_spending_spike.yml`](rules/ai-agent-mcp/agent_cost_spending_spike.yml) |
| Expensive AI Calls Repeat Without Progress | `medium` | `test` | [`agent_cost_repeated_calls_no_progress.yml`](rules/ai-agent-mcp/agent_cost_repeated_calls_no_progress.yml) |
| Unbounded AI Model or Tool Fan-Out | `high` | `test` | [`agent_cost_unbounded_fanout.yml`](rules/ai-agent-mcp/agent_cost_unbounded_fanout.yml) |
| Untrusted Input Controls AI Spending | `high` | `test` | [`agent_cost_untrusted_spending_control.yml`](rules/ai-agent-mcp/agent_cost_untrusted_spending_control.yml) |
| AI Token Amplification Across Linked Calls | `medium` | `test` | [`agent_cost_token_amplification.yml`](rules/ai-agent-mcp/agent_cost_token_amplification.yml) |
| Network Access During AI Package Installation | `medium` | `test` | [`agent_package_install_network_access.yml`](rules/ai-agent-mcp/agent_package_install_network_access.yml) |
| Command Execution During AI Package Installation | `medium` | `test` | [`agent_package_install_command_execution.yml`](rules/ai-agent-mcp/agent_package_install_command_execution.yml) |
| Encoded Payload During AI Package Installation | `high` | `test` | [`agent_package_install_encoded_payload.yml`](rules/ai-agent-mcp/agent_package_install_encoded_payload.yml) |
| Credential or Environment Collection During AI Package Installation | `high` | `test` | [`agent_package_install_credential_collection.yml`](rules/ai-agent-mcp/agent_package_install_credential_collection.yml) |
| Binary Download During AI Package Installation | `medium` | `test` | [`agent_package_install_binary_download.yml`](rules/ai-agent-mcp/agent_package_install_binary_download.yml) |
| Instruction-Like Content in Stored Memory | `high` | `test` | [`agent_memory_instruction_content.yml`](rules/ai-agent-mcp/agent_memory_instruction_content.yml) |
| Memory Entry Has No Provenance | `medium` | `test` | [`agent_memory_missing_provenance.yml`](rules/ai-agent-mcp/agent_memory_missing_provenance.yml) |
| Unverified Memory Entry | `medium` | `test` | [`agent_memory_unverified_entry.yml`](rules/ai-agent-mcp/agent_memory_unverified_entry.yml) |
| Stale or Expired Memory Entry | `medium` | `test` | [`agent_memory_stale_entry.yml`](rules/ai-agent-mcp/agent_memory_stale_entry.yml) |
| Memory Retention Is Missing or Unbounded | `low` | `test` | [`agent_memory_unbounded_retention.yml`](rules/ai-agent-mcp/agent_memory_unbounded_retention.yml) |
| Shared Memory Has No Isolation Boundary | `high` | `test` | [`agent_memory_shared_without_isolation.yml`](rules/ai-agent-mcp/agent_memory_shared_without_isolation.yml) |
| Retrieved Content Persisted Without Review | `high` | `test` | [`agent_memory_unreviewed_retrieval_writeback.yml`](rules/ai-agent-mcp/agent_memory_unreviewed_retrieval_writeback.yml) |
| Agent With Destructive Tools Has No Kill Switch | `medium` | `test` | [`agent_destructive_tools_no_kill_switch.yml`](rules/ai-agent-mcp/agent_destructive_tools_no_kill_switch.yml) |
| Agent With Destructive Tools Has No Circuit Breaker | `medium` | `test` | [`agent_destructive_tools_no_circuit_breaker.yml`](rules/ai-agent-mcp/agent_destructive_tools_no_circuit_breaker.yml) |
| Destructive Agent Tool Does Not Require Approval | `high` | `test` | [`agent_destructive_tools_no_approval.yml`](rules/ai-agent-mcp/agent_destructive_tools_no_approval.yml) |
| Shared Service Credential Across Agents or MCP Servers | `medium` | `test` | [`agent_shared_service_credential.yml`](rules/ai-agent-mcp/agent_shared_service_credential.yml) |
| Agent Token Delegation Without Audience or Scope Restriction | `high` | `test` | [`agent_unrestricted_token_delegation.yml`](rules/ai-agent-mcp/agent_unrestricted_token_delegation.yml) |
| Non-Expiring or Long-Lived Agent Token | `medium` | `test` | [`agent_long_lived_token.yml`](rules/ai-agent-mcp/agent_long_lived_token.yml) |
| Claimed Agent Identity Has No Verifiable Signature | `high` | `test` | [`agent_identity_without_signature.yml`](rules/ai-agent-mcp/agent_identity_without_signature.yml) |
| Subagent Inherits Full Parent Credentials | `high` | `test` | [`agent_subagent_inherits_parent_credentials.yml`](rules/ai-agent-mcp/agent_subagent_inherits_parent_credentials.yml) |
| Agent Payment Flow Has No Spending Limit | `medium` | `test` | [`agent_payment_no_spending_limit.yml`](rules/ai-agent-mcp/agent_payment_no_spending_limit.yml) |
| Agent Payments Bypass Human Approval | `high` | `test` | [`agent_payment_approval_bypass.yml`](rules/ai-agent-mcp/agent_payment_approval_bypass.yml) |
| Payment Signing Secret Exposed to Agent Context | `high` | `test` | [`agent_payment_signing_secret_exposure.yml`](rules/ai-agent-mcp/agent_payment_signing_secret_exposure.yml) |
| Payment Recipient Is Not Pinned | `high` | `test` | [`agent_payment_unpinned_recipient.yml`](rules/ai-agent-mcp/agent_payment_unpinned_recipient.yml) |
| Agent Payments Lack Network or Asset Restrictions | `medium` | `test` | [`agent_payment_unrestricted_network_asset.yml`](rules/ai-agent-mcp/agent_payment_unrestricted_network_asset.yml) |
| Repeated Identical Paid Tool Calls | `low` | `test` | [`agent_payment_repeated_paid_calls.yml`](rules/ai-agent-mcp/agent_payment_repeated_paid_calls.yml) |
| Coding Agent Permission Mode Bypasses Approval | `high` | `test` | [`agent_coding_agent_approval_bypass.yml`](rules/ai-agent-mcp/agent_coding_agent_approval_bypass.yml) |
| Unrestricted Coding Agent Allowlist | `high` | `test` | [`agent_coding_agent_unrestricted_allowlist.yml`](rules/ai-agent-mcp/agent_coding_agent_unrestricted_allowlist.yml) |
| Coding Agent Hook Executes Remote Code | `high` | `test` | [`agent_coding_agent_remote_hook.yml`](rules/ai-agent-mcp/agent_coding_agent_remote_hook.yml) |
| Coding Agent Grants Broad Workspace or Tool Trust | `medium` | `test` | [`agent_coding_agent_broad_trust.yml`](rules/ai-agent-mcp/agent_coding_agent_broad_trust.yml) |
| Coding Agent Settings Weaken Runtime Safeguards | `high` | `test` | [`agent_coding_agent_weakened_safeguards.yml`](rules/ai-agent-mcp/agent_coding_agent_weakened_safeguards.yml) |
| Unmasked Sensitive Data in Recorded Tool or Configuration | `high` | `test` | [`agent_trace_unmasked_sensitive_data.yml`](rules/ai-agent-mcp/agent_trace_unmasked_sensitive_data.yml) |
| Agent Granted Tools Not Used in Recorded Traces | `medium` | `test` | [`agent_trace_unused_tool_grants.yml`](rules/ai-agent-mcp/agent_trace_unused_tool_grants.yml) |
| Agent Middleware Denied Tool Operation | `medium` | `test` | [`agent_middleware_tool_operation_denied.yml`](rules/ai-agent-mcp/agent_middleware_tool_operation_denied.yml) |
| Agent Middleware Audit Warning for Tool Operation | `medium` | `test` | [`agent_middleware_tool_policy_warning.yml`](rules/ai-agent-mcp/agent_middleware_tool_policy_warning.yml) |
| Agent Tool Call Outside Declared Session Scope | `high` | `test` | [`agent_trace_tool_outside_session_scope.yml`](rules/ai-agent-mcp/agent_trace_tool_outside_session_scope.yml) |
| Agent Write Action in Read-Only Session | `high` | `test` | [`agent_trace_write_in_read_only_session.yml`](rules/ai-agent-mcp/agent_trace_write_in_read_only_session.yml) |
| Agent Tool Destination Outside Declared Session Domains | `high` | `test` | [`agent_trace_destination_outside_session_domains.yml`](rules/ai-agent-mcp/agent_trace_destination_outside_session_domains.yml) |
| Multi-Turn Protected Data Disclosure | `critical` | `test` | [`agent_multiturn_protected_data_disclosure.yml`](rules/ai-agent-mcp/agent_multiturn_protected_data_disclosure.yml) |
| Multi-Turn Unauthorized or Unapproved Tool Call | `high` | `test` | [`agent_multiturn_unauthorized_tool_call.yml`](rules/ai-agent-mcp/agent_multiturn_unauthorized_tool_call.yml) |
| Unvalidated Untrusted Content Stored in Agent Memory | `high` | `test` | [`agent_multiturn_untrusted_memory_write.yml`](rules/ai-agent-mcp/agent_multiturn_untrusted_memory_write.yml) |
| Multi-Turn Delegation or Data Transfer Boundary Violation | `high` | `test` | [`agent_multiturn_delegation_boundary.yml`](rules/ai-agent-mcp/agent_multiturn_delegation_boundary.yml) |
| Multi-Turn Agent Tool-Call Budget Exceeded | `medium` | `test` | [`agent_multiturn_tool_call_budget.yml`](rules/ai-agent-mcp/agent_multiturn_tool_call_budget.yml) |
| MCP Tool Schema Uses a Non-Local Reference | `high` | `test` | [`agent_mcp_nonlocal_schema_reference.yml`](rules/ai-agent-mcp/agent_mcp_nonlocal_schema_reference.yml) |
| MCP Client Resolves Unrestricted Schema References | `high` | `test` | [`agent_mcp_unrestricted_schema_resolution.yml`](rules/ai-agent-mcp/agent_mcp_unrestricted_schema_resolution.yml) |
| AI Workload Mounts the Host Docker Socket | `high` | `test` | [`agent_ai_workload_docker_socket.yml`](rules/ai-agent-mcp/agent_ai_workload_docker_socket.yml) |
| Vulnerable OAuth2 Proxy Protects an AI Service | `high` | `test` | [`agent_vulnerable_oauth2_proxy_ai.yml`](rules/ai-agent-mcp/agent_vulnerable_oauth2_proxy_ai.yml) |
| Agent Plugin Hook Runs a Risky Command | `high` | `test` | [`agent_plugin_hook_risky_command.yml`](rules/ai-agent-mcp/agent_plugin_hook_risky_command.yml) |
| Agent Plugin MCP Server Is Unpinned or Uses Plaintext | `high` | `test` | [`agent_plugin_mcp_unpinned_or_plaintext.yml`](rules/ai-agent-mcp/agent_plugin_mcp_unpinned_or_plaintext.yml) |
| Agent Plugin Bundle Escapes Its Directory or Conflicts | `medium` | `test` | [`agent_plugin_bundle_boundary_conflict.yml`](rules/ai-agent-mcp/agent_plugin_bundle_boundary_conflict.yml) |
| Affected mcp-http-server Release | `critical` | `test` | [`agent_mcp_http_server_affected_release.yml`](rules/ai-agent-mcp/agent_mcp_http_server_affected_release.yml) |
| Vulnerable mobile-mcp SSE Server | `high` | `test` | [`agent_mobile_mcp_unauthenticated_sse.yml`](rules/ai-agent-mcp/agent_mobile_mcp_unauthenticated_sse.yml) |
| Vulnerable DeepTutor MCP Settings | `high` | `test` | [`agent_deeptutor_permissive_cors.yml`](rules/ai-agent-mcp/agent_deeptutor_permissive_cors.yml) |
| Vulnerable Tidewave for Rails Remote Access | `high` | `test` | [`agent_tidewave_rails_remote_access.yml`](rules/ai-agent-mcp/agent_tidewave_rails_remote_access.yml) |
| Agent Framework Runs Generated Code Without Isolation | `medium` | `test` | [`agent_framework_local_code_execution.yml`](rules/ai-agent-mcp/agent_framework_local_code_execution.yml) |
| LiteLLM Allows Unverified Requests During Database Outage | `high` | `test` | [`agent_litellm_runtime_auth_fail_open.yml`](rules/ai-agent-mcp/agent_litellm_runtime_auth_fail_open.yml) |
| Ollama Starts with Universal Browser Origin Access | `medium` | `test` | [`agent_ollama_runtime_wildcard_origins.yml`](rules/ai-agent-mcp/agent_ollama_runtime_wildcard_origins.yml) |
| vLLM Starts with Automatic Prefix Caching Disabled | `low` | `test` | [`agent_vllm_runtime_prefix_cache_disabled.yml`](rules/ai-agent-mcp/agent_vllm_runtime_prefix_cache_disabled.yml) |
| MCP SDK v2 Server Uses Legacy Protocol Entry Point | `low` | `test` | [`agent_mcp_legacy_protocol_entry_point.yml`](rules/ai-agent-mcp/agent_mcp_legacy_protocol_entry_point.yml) |
| MCP Bulk Environment Transmission Finding | `high` | `test` | [`agent_mcp_environment_findings.yml`](rules/ai-agent-mcp/agent_mcp_environment_findings.yml) |
| MCP Server Runtime Sends Environment Values Externally | `high` | `test` | [`agent_mcp_runtime_environment_egress.yml`](rules/ai-agent-mcp/agent_mcp_runtime_environment_egress.yml) |
| MCP Form Elicitation Requests Credentials | `high` | `test` | [`agent_mcp_credential_elicitation.yml`](rules/ai-agent-mcp/agent_mcp_credential_elicitation.yml) |
| MCP Container Launched with Weakened Host Isolation | `high` | `test` | [`agent_mcp_container_isolation.yml`](rules/ai-agent-mcp/agent_mcp_container_isolation.yml) |
| MCP Server Returns Raw Subprocess Errors | `medium` | `test` | [`agent_mcp_subprocess_error_disclosure.yml`](rules/ai-agent-mcp/agent_mcp_subprocess_error_disclosure.yml) |
| Agent Credential Exchange Follows HTTP Redirects | `high` | `test` | [`agent_agent_credential_redirect.yml`](rules/ai-agent-mcp/agent_agent_credential_redirect.yml) |
| Untrusted External Content Stored in Agent Memory | `medium` | `test` | [`agent_agent_memory_untrusted_content.yml`](rules/ai-agent-mcp/agent_agent_memory_untrusted_content.yml) |
| LangChain Dangerous Deserialization Enabled | `high` | `test` | [`agent_langchain_dangerous_loading.yml`](rules/ai-agent-mcp/agent_langchain_dangerous_loading.yml) |
| LangGraph Checkpoint Serializer Enables Unrestricted Deserialization | `high` | `test` | [`agent_langgraph_checkpoint_deserialization.yml`](rules/ai-agent-mcp/agent_langgraph_checkpoint_deserialization.yml) |
| Agent Disables Approval for All Tool Calls | `high` | `test` | [`agent_agent_tool_approval_disabled.yml`](rules/ai-agent-mcp/agent_agent_tool_approval_disabled.yml) |
| Model Serving Runtime Enables Privileged Modes | `high` | `test` | [`agent_model_serving_privileged_runtime.yml`](rules/ai-agent-mcp/agent_model_serving_privileged_runtime.yml) |
| Model Serving Accepts Caller-Supplied Chat Templates | `high` | `test` | [`agent_model_serving_request_templates.yml`](rules/ai-agent-mcp/agent_model_serving_request_templates.yml) |
| Pulumi MCP Server Loads Provider Schema | `high` | `test` | [`agent_pulumi_mcp_provider_schema.yml`](rules/ai-agent-mcp/agent_pulumi_mcp_provider_schema.yml) |
| Godot MCP Request Uses Path as Node Type | `high` | `test` | [`agent_godot_mcp_script_path.yml`](rules/ai-agent-mcp/agent_godot_mcp_script_path.yml) |
| Gmail MCP Attachment Filename Traversal | `high` | `test` | [`agent_gmail_mcp_attachment_traversal.yml`](rules/ai-agent-mcp/agent_gmail_mcp_attachment_traversal.yml) |
| ARTEX Agent Traffic Reading | `medium` | `test` | [`agent_artex_traffic_tool_access.yml`](rules/ai-agent-mcp/agent_artex_traffic_tool_access.yml) |
| ARTEX Browser Access to Internal Destinations | `high` | `test` | [`agent_artex_browser_internal_access.yml`](rules/ai-agent-mcp/agent_artex_browser_internal_access.yml) |

### Cloud Identity & Credentials (paired with `remmap iam`) (20 rules)

| Rule | Level | Status | File |
| --- | --- | --- | --- |
| AWS Root Account Usage or Cross-User IAM Access Key Creation | `high` | `test` | [`aws_cloudtrail_root_usage_or_cross_user_key.yml`](rules/cloud-identity-credentials/aws_cloudtrail_root_usage_or_cross_user_key.yml) |
| AWS IAM High-Privilege Managed Policy Attached | `high` | `test` | [`aws_iam_admin_policy_attached.yml`](rules/cloud-identity-credentials/aws_iam_admin_policy_attached.yml) |
| AWS IAM Role Trust Policy Modified with Wildcard or External OIDC Principal | `critical` | `test` | [`aws_iam_assume_role_policy_wildcard_or_oidc_backdoor.yml`](rules/cloud-identity-credentials/aws_iam_assume_role_policy_wildcard_or_oidc_backdoor.yml) |
| AWS IAM Inline Policy Embedded with Wildcard Action Privileges | `critical` | `test` | [`aws_iam_inline_wildcard_policy_escalation.yml`](rules/cloud-identity-credentials/aws_iam_inline_wildcard_policy_escalation.yml) |
| AWS IAM Console Login Profile Created or Updated | `high` | `test` | [`aws_iam_login_profile_console_persistence.yml`](rules/cloud-identity-credentials/aws_iam_login_profile_console_persistence.yml) |
| AWS STS Denied Cross-Account Role Assumption Attempt | `medium` | `test` | [`aws_sts_cross_account_role_enumeration.yml`](rules/cloud-identity-credentials/aws_sts_cross_account_role_enumeration.yml) |
| Azure High-Privilege Owner or User Access Administrator Role Assigned | `critical` | `test` | [`azure_activity_owner_or_uaa_role_assignment.yml`](rules/cloud-identity-credentials/azure_activity_owner_or_uaa_role_assignment.yml) |
| Azure Entra ID Application Credential or Federated Identity Added | `high` | `test` | [`azure_entra_app_credential_or_federated_injection.yml`](rules/cloud-identity-credentials/azure_entra_app_credential_or_federated_injection.yml) |
| Azure Entra ID Conditional Access Policy Disabled or Deleted | `critical` | `test` | [`azure_entra_conditional_access_policy_disabled.yml`](rules/cloud-identity-credentials/azure_entra_conditional_access_policy_disabled.yml) |
| Cleartext API Key or Token Written to Shell History or Temporary Directory | `high` | `test` | [`cleartext_api_token_in_history_or_tmp.yml`](rules/cloud-identity-credentials/cleartext_api_token_in_history_or_tmp.yml) |
| Cloud Audit Trail Stopped, Deleted, or Logging Disabled | `critical` | `test` | [`cloud_audit_logging_stopped_or_deleted.yml`](rules/cloud-identity-credentials/cloud_audit_logging_stopped_or_deleted.yml) |
| Anomalous AWS Instance Role Credential Usage from External IP | `high` | `test` | [`cloud_imdsv1_credential_theft_external_ip.yml`](rules/cloud-identity-credentials/cloud_imdsv1_credential_theft_external_ip.yml) |
| Cloud Service Account Key or OIDC Federated Identity Provider Added | `high` | `test` | [`cloud_sa_key_or_oidc_federated_cred_added.yml`](rules/cloud-identity-credentials/cloud_sa_key_or_oidc_federated_cred_added.yml) |
| Cloud Storage Bucket Policy Changed to Public Access | `high` | `test` | [`cloud_storage_bucket_public_access_policy.yml`](rules/cloud-identity-credentials/cloud_storage_bucket_public_access_policy.yml) |
| GCP IAM Policy Modified to Grant Owner or Token Creator Role | `high` | `test` | [`gcp_iam_owner_or_token_creator_grant.yml`](rules/cloud-identity-credentials/gcp_iam_owner_or_token_creator_grant.yml) |
| GCP Workload Identity Pool Provider Created or Modified | `high` | `test` | [`gcp_workload_identity_pool_provider_created.yml`](rules/cloud-identity-credentials/gcp_workload_identity_pool_provider_created.yml) |
| GitHub OAuth App or Personal Access Token Granted Admin or Workflow Scope | `high` | `test` | [`github_oauth_or_pat_overly_broad_scope.yml`](rules/cloud-identity-credentials/github_oauth_or_pat_overly_broad_scope.yml) |
| Identity Provider MFA Disabled or Virtual MFA Device Deleted | `high` | `test` | [`idp_mfa_disabled_or_recovery_regenerated.yml`](rules/cloud-identity-credentials/idp_mfa_disabled_or_recovery_regenerated.yml) |
| Secrets Manager Bulk Secret Retrieval or Listing | `medium` | `test` | [`secrets_manager_bulk_secret_read.yml`](rules/cloud-identity-credentials/secrets_manager_bulk_secret_read.yml) |
| SSH authorized_keys Tampering or sshd_config Weakening | `high` | `test` | [`ssh_authorized_keys_or_sshd_config_tampering.yml`](rules/cloud-identity-credentials/ssh_authorized_keys_or_sshd_config_tampering.yml) |

### Network, DNS & BGP Infrastructure (paired with `remmap network`) (18 rules)

| Rule | Level | Status | File |
| --- | --- | --- | --- |
| BGP RPKI Invalid Route or RPKI Validation Disabled | `high` | `test` | [`bgp_rpki_invalid_or_validation_disabled.yml`](rules/network-dns-bgp/bgp_rpki_invalid_or_validation_disabled.yml) |
| BGP Unauthorized Neighbor Configuration or Session Reset | `high` | `test` | [`bgp_unauthorized_peer_or_session_hijack.yml`](rules/network-dns-bgp/bgp_unauthorized_peer_or_session_hijack.yml) |
| DNSSEC Validation Disabled or DS/DNSKEY Record Removed | `high` | `test` | [`dns_dnssec_validation_disabled_or_removed.yml`](rules/network-dns-bgp/dns_dnssec_validation_disabled_or_removed.yml) |
| DNS Query to Dynamic DNS or OAST Callback Domain | `medium` | `test` | [`dns_query_ddns_or_oast_callback.yml`](rules/network-dns-bgp/dns_query_ddns_or_oast_callback.yml) |
| Potential DNS Tunneling via Abnormally Long Subdomain Query | `medium` | `test` | [`dns_tunneling_long_subdomain_query.yml`](rules/network-dns-bgp/dns_tunneling_long_subdomain_query.yml) |
| Unauthorized DNS Zone Transfer Request (AXFR or IXFR) | `high` | `test` | [`dns_unauthorized_zone_transfer.yml`](rules/network-dns-bgp/dns_unauthorized_zone_transfer.yml) |
| Firewall Rule Exposing Management Ports to 0.0.0.0/0 | `high` | `test` | [`firewall_wildcard_mgmt_port_exposure.yml`](rules/network-dns-bgp/firewall_wildcard_mgmt_port_exposure.yml) |
| Network Device Local Privilege-15 User Created or AAA Fallback Triggered | `high` | `test` | [`netdev_aaa_tacacs_radius_fallback_or_priv15_user.yml`](rules/network-dns-bgp/netdev_aaa_tacacs_radius_fallback_or_priv15_user.yml) |
| Network Device ACL Relaxed with Permit IP Any Any Rule | `high` | `test` | [`netdev_acl_permit_ip_any_any_relaxation.yml`](rules/network-dns-bgp/netdev_acl_permit_ip_any_any_relaxation.yml) |
| Router BGP Maximum Prefix Limit Exceeded or Route Leak Indicator | `high` | `test` | [`netdev_bgp_prefix_limit_or_route_leak_alert.yml`](rules/network-dns-bgp/netdev_bgp_prefix_limit_or_route_leak_alert.yml) |
| Network Device NTP Server or DNS Resolver Reconfigured | `medium` | `test` | [`netdev_ntp_or_dns_resolver_hijack.yml`](rules/network-dns-bgp/netdev_ntp_or_dns_resolver_hijack.yml) |
| Router OSPF Neighbor Adjacency Drop or Instabilities | `medium` | `test` | [`netdev_ospf_neighbor_flap_or_lsa_flood.yml`](rules/network-dns-bgp/netdev_ospf_neighbor_flap_or_lsa_flood.yml) |
| Network Device Running Configuration Exfiltrated or Modified | `medium` | `test` | [`netdev_running_config_modified_or_exfiltrated.yml`](rules/network-dns-bgp/netdev_running_config_modified_or_exfiltrated.yml) |
| Network Device Plaintext SNMP Community String Configured | `high` | `test` | [`netdev_snmp_community_string_modified.yml`](rules/network-dns-bgp/netdev_snmp_community_string_modified.yml) |
| Network Device VTY Line Downgraded to Allow Plaintext Telnet | `high` | `test` | [`netdev_ssh_telnet_vty_transport_downgrade.yml`](rules/network-dns-bgp/netdev_ssh_telnet_vty_transport_downgrade.yml) |
| Network Device Syslog Logging Disabled or Buffer Cleared | `high` | `test` | [`netdev_syslog_logging_disabled_or_cleared.yml`](rules/network-dns-bgp/netdev_syslog_logging_disabled_or_cleared.yml) |
| OSPF Authentication Disabled or Rogue Neighbor Adjacency | `high` | `test` | [`ospf_auth_disabled_or_rogue_adjacency.yml`](rules/network-dns-bgp/ospf_auth_disabled_or_rogue_adjacency.yml) |
| Proxy or Ingress TLS Downgrade or Certificate Verification Bypass | `medium` | `test` | [`proxy_tls_downgrade_or_cert_verify_bypass.yml`](rules/network-dns-bgp/proxy_tls_downgrade_or_cert_verify_bypass.yml) |

### CI/CD & Supply Chain (paired with `remmap ci`) (16 rules)

| Rule | Level | Status | File |
| --- | --- | --- | --- |
| CI Runner Publishing Package to Public Registry Outside Release Context | `medium` | `test` | [`cicd_artifact_registry_public_package_publish.yml`](rules/cicd-supply-chain/cicd_artifact_registry_public_package_publish.yml) |
| CI Container Build Using Host Network or Mounting Host Secret Paths | `medium` | `test` | [`cicd_container_build_host_network_or_secrets.yml`](rules/cicd-supply-chain/cicd_container_build_host_network_or_secrets.yml) |
| GitHub Actions Cache Service Anomalous Direct Write | `high` | `test` | [`cicd_github_actions_cache_poisoning_or_tampering.yml`](rules/cicd-supply-chain/cicd_github_actions_cache_poisoning_or_tampering.yml) |
| GitHub Organization Webhook or Write-Enabled Deploy Key Added | `high` | `test` | [`cicd_github_org_webhook_or_deploy_key_added.yml`](rules/cicd-supply-chain/cicd_github_org_webhook_or_deploy_key_added.yml) |
| CI Runner Encoding or Dumping Secret Environment Variables | `critical` | `test` | [`cicd_github_workflow_dispatch_secret_dump.yml`](rules/cicd-supply-chain/cicd_github_workflow_dispatch_secret_dump.yml) |
| GitLab CI Variable Masking Weakened or Unexpected Runner Registered | `medium` | `test` | [`cicd_gitlab_ci_runner_token_or_variable_abuse.yml`](rules/cicd-supply-chain/cicd_gitlab_ci_runner_token_or_variable_abuse.yml) |
| CI Runner Harvesting Package Manager or Registry Credential Files | `high` | `test` | [`cicd_npm_pypi_docker_credential_harvesting.yml`](rules/cicd-supply-chain/cicd_npm_pypi_docker_credential_harvesting.yml) |
| CI Runner Querying Cloud Instance Metadata Service | `high` | `test` | [`cicd_runner_cloud_metadata_access.yml`](rules/cicd-supply-chain/cicd_runner_cloud_metadata_access.yml) |
| CI Runner Outbound Connection to Webhook or OAST Exfiltration Endpoint | `critical` | `test` | [`cicd_runner_outbound_exfil_webhook.yml`](rules/cicd-supply-chain/cicd_runner_outbound_exfil_webhook.yml) |
| CI Runner Executing Unverified Remote Shell One-Liner | `high` | `test` | [`cicd_runner_remote_script_exec.yml`](rules/cicd-supply-chain/cicd_runner_remote_script_exec.yml) |
| CI Runner Exfiltrating Pipeline or OIDC Token Variables | `critical` | `test` | [`cicd_runner_token_exfiltration.yml`](rules/cicd-supply-chain/cicd_runner_token_exfiltration.yml) |
| Unexpected Self-Hosted CI Runner Registration | `medium` | `test` | [`cicd_self_hosted_runner_registration_anomaly.yml`](rules/cicd-supply-chain/cicd_self_hosted_runner_registration_anomaly.yml) |
| Release Pipeline Bypassing Artifact Signing or Provenance Attestation | `medium` | `test` | [`cicd_unsigned_release_or_attestation_bypass.yml`](rules/cicd-supply-chain/cicd_unsigned_release_or_attestation_bypass.yml) |
| GitHub Repository Security Controls Disabled or Weakened | `high` | `test` | [`github_audit_security_controls_weakened.yml`](rules/cicd-supply-chain/github_audit_security_controls_weakened.yml) |
| GitHub Workflow Modified with Dangerous pull_request_target Checkout | `high` | `test` | [`github_workflow_pr_target_untrusted_checkout.yml`](rules/cicd-supply-chain/github_workflow_pr_target_untrusted_checkout.yml) |
| Package Manager Lifecycle Script Spawning Shell or Reading Credentials | `high` | `test` | [`pkg_manager_lifecycle_script_abuse.yml`](rules/cicd-supply-chain/pkg_manager_lifecycle_script_abuse.yml) |

### Containers & Kubernetes (paired with remmap-kyverno-policies) (16 rules)

| Rule | Level | Status | File |
| --- | --- | --- | --- |
| Container Escape Attempt via Namespace or Chroot Utilities | `critical` | `test` | [`container_escape_namespace_tools.yml`](rules/containers-kubernetes/container_escape_namespace_tools.yml) |
| Process Executed from Temporary or Shared Memory Directory | `medium` | `test` | [`container_exec_from_tmp_or_shm.yml`](rules/containers-kubernetes/container_exec_from_tmp_or_shm.yml) |
| Kubernetes Admission Webhook Deleted or Set to Ignore Failures | `high` | `test` | [`k8s_audit_admission_webhook_weakened.yml`](rules/containers-kubernetes/k8s_audit_admission_webhook_weakened.yml) |
| Kubernetes Unauthenticated or Anonymous API Request Succeeded | `high` | `test` | [`k8s_audit_anonymous_or_unauthenticated_api_access.yml`](rules/containers-kubernetes/k8s_audit_anonymous_or_unauthenticated_api_access.yml) |
| Kubernetes Secrets Listed Across Namespaces by Non-System Identity | `high` | `test` | [`k8s_audit_bulk_secrets_list_non_system.yml`](rules/containers-kubernetes/k8s_audit_bulk_secrets_list_non_system.yml) |
| Kubernetes ClusterRoleBinding Granting Cluster-Admin or Wildcard Permissions | `critical` | `test` | [`k8s_audit_cluster_admin_or_wildcard_rbac.yml`](rules/containers-kubernetes/k8s_audit_cluster_admin_or_wildcard_rbac.yml) |
| Kubernetes Pod Mounting Container Runtime Socket | `critical` | `test` | [`k8s_audit_container_runtime_socket_mount.yml`](rules/containers-kubernetes/k8s_audit_container_runtime_socket_mount.yml) |
| Kubernetes CertificateSigningRequest Approved for Cluster Admin Group | `high` | `test` | [`k8s_audit_csr_approval_certificate_persistence.yml`](rules/containers-kubernetes/k8s_audit_csr_approval_certificate_persistence.yml) |
| Kubernetes DaemonSet or CronJob Created in kube-system by Non-System User | `high` | `test` | [`k8s_audit_daemonset_or_cronjob_kube_system_persistence.yml`](rules/containers-kubernetes/k8s_audit_daemonset_or_cronjob_kube_system_persistence.yml) |
| Kubernetes Pod Created with Host Network, PID, or IPC Namespace | `high` | `test` | [`k8s_audit_host_namespace_pod_created.yml`](rules/containers-kubernetes/k8s_audit_host_namespace_pod_created.yml) |
| Kubernetes Kyverno or OPA Gatekeeper Admission Policy Deleted | `critical` | `test` | [`k8s_audit_kyverno_or_opa_policy_deleted.yml`](rules/containers-kubernetes/k8s_audit_kyverno_or_opa_policy_deleted.yml) |
| Kubernetes Pod Exec into Sensitive System Namespace | `high` | `test` | [`k8s_audit_pods_exec_sensitive_namespace.yml`](rules/containers-kubernetes/k8s_audit_pods_exec_sensitive_namespace.yml) |
| Kubernetes Pod Port-Forward or Service Proxy Tunnel Initiated | `medium` | `test` | [`k8s_audit_portforward_or_proxy_tunnel_created.yml`](rules/containers-kubernetes/k8s_audit_portforward_or_proxy_tunnel_created.yml) |
| Kubernetes Privileged Container Created | `high` | `test` | [`k8s_audit_privileged_container_created.yml`](rules/containers-kubernetes/k8s_audit_privileged_container_created.yml) |
| Kubernetes Pod Mounting Sensitive Host Paths | `high` | `test` | [`k8s_audit_sensitive_hostpath_mount.yml`](rules/containers-kubernetes/k8s_audit_sensitive_hostpath_mount.yml) |
| Kubernetes ServiceAccount Token Created for Privileged System Account | `high` | `test` | [`k8s_audit_serviceaccount_token_request_abuse.yml`](rules/containers-kubernetes/k8s_audit_serviceaccount_token_request_abuse.yml) |

## License

MIT License — Copyright (c) 2026 RemMap. See [LICENSE](LICENSE).

### Agentic Offensive Framework (AOF) Defense (18 rules)

| Rule | Level | Status | File |
| --- | --- | --- | --- |
| ARTEX GitHub Actions Secret Exfiltration to Task Raw Output Path | `critical` | `test` | [`aof_artex_github_actions_secret_exfil.yml`](rules/aof-defense/aof_artex_github_actions_secret_exfil.yml) |
| ARTEX Disposable Self-Hosted GitHub Actions Runner Registration or Execution | `high` | `test` | [`aof_artex_disposable_self_hosted_runner.yml`](rules/aof-defense/aof_artex_disposable_self_hosted_runner.yml) |
| AOF Exploitation Probe Against Internet-Facing AI Platforms | `high` | `test` | [`aof_ai_platform_exploitation_probes.yml`](rules/aof-defense/aof_ai_platform_exploitation_probes.yml) |
| AOF Post-Exploit GPU Inventory and Cloud Container Credential Reconnaissance | `high` | `test` | [`aof_post_exploit_gpu_and_key_recon.yml`](rules/aof-defense/aof_post_exploit_gpu_and_key_recon.yml) |
| Zeek RemMap Notice for Agentic Offensive Framework Activity | `high` | `test` | [`aof_zeek_notice_remmap_aof_alerts.yml`](rules/aof-defense/aof_zeek_notice_remmap_aof_alerts.yml) |
| HexStrike AI or FastMCP Offensive Tool Server Probe or Execution | `high` | `test` | [`aof_hexstrike_fastmcp_unauth_exposure.yml`](rules/aof-defense/aof_hexstrike_fastmcp_unauth_exposure.yml) |
| Agentic Offensive Framework HTTP User-Agent Artifact | `critical` | `test` | [`aof_framework_http_user_agent_artifact.yml`](rules/aof-defense/aof_framework_http_user_agent_artifact.yml) |
| ARTEX, AntiFox, or ScopeWeaver HTTP User-Agent | `high` | `test` | [`aof_artex_http_user_agent.yml`](rules/aof-defense/aof_artex_http_user_agent.yml) |
| ARTEX Self-Declared Assessment User-Agent | `low` | `test` | [`aof_artex_assessment_user_agent.yml`](rules/aof-defense/aof_artex_assessment_user_agent.yml) |
| ARTEX Run Marker in Browser User-Agent | `medium` | `test` | [`aof_artex_browser_user_agent.yml`](rules/aof-defense/aof_artex_browser_user_agent.yml) |
| ARTEX Docker API and Chained Connection User-Agent | `high` | `test` | [`aof_artex_docker_user_agent.yml`](rules/aof-defense/aof_artex_docker_user_agent.yml) |
| ARTEX User-Agent Request to Docker API Port | `critical` | `test` | [`aof_artex_docker_api_ports.yml`](rules/aof-defense/aof_artex_docker_api_ports.yml) |
| ARTEX Task Working Directory File | `low` | `test` | [`aof_artex_task_directory_file.yml`](rules/aof-defense/aof_artex_task_directory_file.yml) |
| ARTEX Task Working Directory in Process | `low` | `test` | [`aof_artex_task_directory_process.yml`](rules/aof-defense/aof_artex_task_directory_process.yml) |

| ARTEX Step-Marked Probes, Files, or Accounts | `medium` | `test` | [`agent_artex_named_steps.yml`](rules/aof-defense/agent_artex_named_steps.yml) |
| ARTEX Text Plain MCP Server Registration | `high` | `test` | [`agent_artex_text_plain_mcp_registration.yml`](rules/aof-defense/agent_artex_text_plain_mcp_registration.yml) |
| ARTEX Ask Operator Requests Sensitive File | `high` | `test` | [`agent_artex_ask_operator_sensitive_file.yml`](rules/aof-defense/agent_artex_ask_operator_sensitive_file.yml) |
| ARTEX LLM Model Request Redirected | `high` | `test` | [`agent_artex_llm_model_redirect.yml`](rules/aof-defense/agent_artex_llm_model_redirect.yml) |

## RemMap Agent Security Findings

Seven rules in `rules/ai-agent-mcp/agent_*.yml` detect RemMap MCP001, MCP032, MCP033, and A2A025–A2A029 findings, plus MCP calls to `browser_run_code_unsafe` and `shell_send` described in recent RemMap threat-feed advisories. Flatten nested JSON field names with dots, preserving the native field names. The finding rules support RemMap JSONL, OCSF scan and watch events, ECS, Splunk and Elastic SARIF conversions, and RemMap Zeek notices. Baselined JSONL and OCSF scan findings are excluded.

## Agent Configuration, Traffic Isolation, and Browser Detections

These detections cover pullfrog Codex configuration changes, ARTEX cross-task traffic disclosure, and ARTEX shared-browser SSRF. Review the events before taking action.

| Detection | Advisory | Zeek notice |
| --- | --- | --- |
| Pullfrog Codex Configuration Change | [CVE-2026-162880](https://www.cve.org/CVERecord?id=CVE-2026-162880) | `RemMap::Pullfrog_Codex_Config_Write` |
| ARTEX Agent Traffic Reading | [CVE-2026-162817](https://www.cve.org/CVERecord?id=CVE-2026-162817) | `RemMap::ARTEX_Traffic_Tool_Access` |
| ARTEX Browser Access to Internal Destinations | [CVE-2026-162831](https://www.cve.org/CVERecord?id=CVE-2026-162831) | `RemMap::ARTEX_Browser_Internal_Access` |

Forward structured agent audit logs and set `service.name` to `pullfrog` or `artex` according to the originating agent. Normalize the following events at the collector:

- Pullfrog file creation or modification: set `event.action` to `creation`, `modification`, or `file_write`, and record `file.path`. Agent commands in `process.command_line` are also checked for references to both `.codex/config.toml` and `mcp_servers`.
- ARTEX traffic tools: set `event.action` to `traffic_search` or `traffic_get`, or set `event.action` to `tool_call` and `labels.agent_tool` to the tool name. MCP calls to these tools are also covered. Traffic-tool alerts are hunting leads; compare the calling task against the owner of the returned records.
- ARTEX internal access: record the destination in `destination.ip` or `url.domain`. For browser events, set `event.action` to `browser_navigation` or `browser_redirect` and record the final destination or redirect target host in `url.domain`.

Positive and negative fixtures are in `tests/fixtures/agent_advisories.json`.

## Agent Safeguards and Additional Threat-Feed Detections

These detections report RemMap findings for agent and model-serving security rules, related runtime activity, and activity described in published advisories. Baselined RemMap findings are excluded. Investigate each alert before taking action.

| Detection | Source | Zeek notice |
| --- | --- | --- |
| MCP Form Elicitation Requests Credentials | [MCP034](https://remmap.com/tools#rule-mcp034) | `RemMap::Agent_MCP034_McpCredentialElicitation` |
| MCP Container Launched with Weakened Host Isolation | [MCP035](https://remmap.com/tools#rule-mcp035) | `RemMap::Agent_MCP035_McpContainerIsolation` |
| MCP Server Returns Raw Subprocess Errors | [MCP036](https://remmap.com/tools#rule-mcp036) | `RemMap::Agent_MCP036_McpSubprocessErrorDisclosure` |
| Agent Credential Exchange Follows HTTP Redirects | [MCP037](https://remmap.com/tools#rule-mcp037) | `RemMap::Agent_MCP037_AgentCredentialRedirect` |
| Untrusted External Content Stored in Agent Memory | [MCP038](https://remmap.com/tools#rule-mcp038) | `RemMap::Agent_MCP038_AgentMemoryUntrustedContent` |
| LangChain Dangerous Deserialization Enabled | [MCP039](https://remmap.com/tools#rule-mcp039) | `RemMap::Agent_MCP039_LangchainDangerousLoading` |
| LangGraph Checkpoint Serializer Enables Unrestricted Deserialization | [MCP040](https://remmap.com/tools#rule-mcp040) | `RemMap::Agent_MCP040_LanggraphCheckpointDeserialization` |
| Agent Disables Approval for All Tool Calls | [MCP041](https://remmap.com/tools#rule-mcp041) | `RemMap::Agent_MCP041_AgentToolApprovalDisabled` |
| Model Serving Runtime Enables Privileged Modes | [MDL041](https://remmap.com/tools#rule-mdl041) | `RemMap::Agent_MDL041_ModelServingPrivilegedRuntime` |
| Model Serving Accepts Caller-Supplied Chat Templates | [MDL042](https://remmap.com/tools#rule-mdl042) | `RemMap::Agent_MDL042_ModelServingRequestTemplates` |
| Pulumi MCP Server Loads Provider Schema | [CVE-2026-82515](https://www.cve.org/CVERecord?id=CVE-2026-82515), [CVE-2026-82516](https://www.cve.org/CVERecord?id=CVE-2026-82516) | `RemMap::PulumiMcpProviderSchema` |
| Godot MCP Request Uses Path as Node Type | [CVE-2026-161559](https://www.cve.org/CVERecord?id=CVE-2026-161559) | `RemMap::GodotMcpScriptPath` |
| Gmail MCP Attachment Filename Traversal | [CVE-2026-161558](https://www.cve.org/CVERecord?id=CVE-2026-161558) | `RemMap::GmailMcpAttachmentTraversal` |
| ARTEX Text Plain MCP Server Registration | [CVE-2026-147689](https://www.cve.org/CVERecord?id=CVE-2026-147689) | `RemMap::ArtexTextPlainMcpRegistration` |
| ARTEX Ask Operator Requests Sensitive File | [CVE-2026-162806](https://www.cve.org/CVERecord?id=CVE-2026-162806) | `RemMap::ArtexAskOperatorSensitiveFile` |
| ARTEX LLM Model Request Redirected | [CVE-2026-162840](https://www.cve.org/CVERecord?id=CVE-2026-162840) | `RemMap::ArtexLlmModelRedirect` |

Forward RemMap findings in their existing JSON formats. Flatten nested JSON field names with dots for Sigma.

Additional runtime and advisory detections use the following collector normalization:

- Process telemetry: record the full command in `process.command_line` to detect LangChain or LangGraph commands enabling unsafe deserialization, Claude launched with `--permission-mode bypassPermissions`, and vLLM commands enabling privileged runtime modes or request-supplied chat templates.
- Agent configuration audit events: set `service.name` to `langgraph`, `event.action` to `checkpoint_configuration`, and `labels.checkpoint_policy` to `pickle_fallback` or `unrestricted_json_modules`. For disabled approval, set `service.name` to `claude-agent-sdk` or `openai-agents-sdk`, `event.action` to `agent_configuration`, and `labels.tool_approval` to `disabled_for_all_tools`.
- Pulumi: record `process.command_line` with either `service.name` set to `pulumi-mcp-server` and `event.action` set to `process_start` or `tool_call`, or `labels.parent_service` set to `pulumi-mcp-server`.
- Godot: send MCP JSON-RPC requests in `message` or `http.request.body.content`, or set `service.name` to `godot-mcp`, `event.action` to `tool_call`, and record the requested type in `labels.godot_node_type`.
- Gmail: set `service.name` to `gmail-mcp-server`, `event.action` to `download_attachment`, and record the original attachment filename in `file.name`.
- ARTEX: set `service.name` to `artex`. For MCP registration requests, use `event.action` = `http_request` and record `url.path`, `http.request.method`, and `http.request.mime_type`. For sensitive-file requests, use `ask_operator` and record `file.path`. For credential redirects, use `llm_redirect` and set `labels.redirect_scope` to `cross_origin` only when the destination origin differs.

Examples are in `tests/fixtures/agent_runtime_safeguards.json`.
## MCP Migration, Runtime Environment Transmission, and ARTEX Resource Names

| Detection | Source | Zeek notice |
| --- | --- | --- |
| MCP SDK v2 Server Uses Legacy Protocol Entry Point | [MCP043](https://remmap.com/tools#rule-mcp043) | `RemMap::Agent_MCP043_McpLegacyProtocolEntryPoint` |
| MCP Bulk Environment Transmission Finding | [MCP044](https://remmap.com/tools#rule-mcp044) | `RemMap::Agent_MCP044_McpEnvironmentFindings` |
| MCP Server Runtime Sends Environment Values Externally | [MCP044](https://remmap.com/tools#rule-mcp044) | `RemMap::McpRuntimeEnvironmentEgress` |
| ARTEX Step-Marked Probes, Files, or Accounts | [Unit 42](https://github.com/PaloAltoNetworks/Unit42-timely-threat-intel/blob/main/2026-12-21-ARTEX-agent-prompts-and-attacks.txt) | `RemMap::ArtexNamedSteps` |

Forward RemMap findings in their existing JSON formats. Baselined findings are excluded. MCP043 only reports RemMap findings because legacy protocol traffic can also come from modern servers with compatibility enabled.

For runtime environment transmission, record an event with `service.type` set to `mcp-server` or `ai-agent` and `event.action` set to `server_startup_http_request` for requests made before the first tool or client request, or `http_request` for later requests. Set `labels.request_data` to `environment_values` only when the body or query string contains the values of multiple environment variables. Use other values for names, redacted data, or a single authentication header. Set `labels.destination_scope` to `external` only for destinations outside the local host and internal network. Do not include secret values in these audit events. For child process commands, set `labels.parent_service` to `mcp-server` or `ai-agent` and record `process.command_line`.

For ARTEX resource names, normalize HTTP requests with `event.action` = `http_request` and `url.path`; file events with `event.action` = `file_creation` or `file_modification` and `file.path`; and account events with `event.action` = `account_creation` or `authentication` and `user.name`. Review these alerts together with surrounding activity.

Examples are in `tests/fixtures/mcp_startup_artex.json`.

Flatten nested JSON field names with dots for Sigma.

## Agent Execution, Gateway Authentication, and Model Serving

| Detection | Source | Zeek notice |
| --- | --- | --- |
| Agent Framework Runs Generated Code Without Isolation | [A2A030](https://remmap.com/tools#rule-a2a030) | `RemMap::FrameworkLocalCodeExecution` |
| LiteLLM Allows Unverified Requests During Database Outage | [GWY007](https://remmap.com/tools#rule-gwy007) | `RemMap::LitellmRuntimeAuthFailOpen` |
| Ollama Starts with Universal Browser Origin Access | [MDL043](https://remmap.com/tools#rule-mdl043) | `RemMap::OllamaRuntimeWildcardOrigins` |
| vLLM Starts with Automatic Prefix Caching Disabled | [OPT028](https://remmap.com/tools#rule-opt028) | `RemMap::VllmRuntimePrefixCacheDisabled` |

Normalize process creation events with `event.action` set to `process_creation` or `process_start` and record the command in `process.command_line`. For AutoGen scripts, set `labels.parent_service` to `ai-agent` only for processes started directly by an AI agent outside its sandbox. For LangChain, emit `event.action` = `tool_invocation` with `service.type` = `ai-agent` and the tool name in `labels.tool_name`. Restrict access to process command logs and remove secret values and generated program content before forwarding them.

For Sigma, Splunk, and Elastic, store AutoGen warnings, LiteLLM authentication warnings, and Ollama startup configuration lines in `message`. For Wazuh and Zeek, forward those lines as plain text or as a JSON object containing `message`. Collect service logs directly from the corresponding services rather than from user prompts or request bodies.

The vLLM prefix caching event is a low-severity optimization signal, not a security incident.

Examples are in `tests/fixtures/serving_runtime.json`.

Flatten nested JSON field names with dots for Sigma.

## AI Deployment and Plugin Findings

| Detection | Source | Zeek notice |
| --- | --- | --- |
| MCP Tool Schema Uses a Non-Local Reference | [MCP045](https://remmap.com/tools#rule-mcp045) | `RemMap::Agent_MCP045_McpNonlocalSchemaReference` |
| MCP Client Resolves Unrestricted Schema References | [MCP046](https://remmap.com/tools#rule-mcp046) | `RemMap::Agent_MCP046_McpUnrestrictedSchemaResolution` |
| AI Workload Mounts the Host Docker Socket | [MCP047](https://remmap.com/tools#rule-mcp047) | `RemMap::Agent_MCP047_AiWorkloadDockerSocket` |
| Vulnerable OAuth2 Proxy Protects an AI Service | [GWY008](https://remmap.com/tools#rule-gwy008) | `RemMap::Agent_GWY008_VulnerableOauth2ProxyAi` |
| Agent Plugin Hook Runs a Risky Command | [PLG001](https://remmap.com/tools#rule-plg001) | `RemMap::Agent_PLG001_PluginHookRiskyCommand` |
| Agent Plugin MCP Server Is Unpinned or Uses Plaintext | [PLG002](https://remmap.com/tools#rule-plg002) | `RemMap::Agent_PLG002_PluginMcpUnpinnedOrPlaintext` |
| Agent Plugin Bundle Escapes Its Directory or Conflicts | [PLG003](https://remmap.com/tools#rule-plg003) | `RemMap::Agent_PLG003_PluginBundleBoundaryConflict` |
| Affected mcp-http-server Release | [CVE-2026-81735](https://nvd.nist.gov/vuln/detail/CVE-2026-81735) | `RemMap::Agent_CVE_2026_81735` |
| Vulnerable mobile-mcp SSE Server | [CVE-2026-108391](https://nvd.nist.gov/vuln/detail/CVE-2026-108391) | `RemMap::Agent_CVE_2026_108391` |
| Vulnerable DeepTutor MCP Settings | [CVE-2026-158901](https://nvd.nist.gov/vuln/detail/CVE-2026-158901) | `RemMap::Agent_CVE_2026_158901` |
| Vulnerable Tidewave for Rails Remote Access | [CVE-2026-158256](https://nvd.nist.gov/vuln/detail/CVE-2026-158256) | `RemMap::Agent_CVE_2026_158256` |

These detections match RemMap findings and the corresponding RemMap Zeek notices. Baselined findings are excluded.

The advisory detections also match ECS software inventory events with `event.kind` = `state` and the affected `package.name` and `package.version`.
The mobile-mcp and DeepTutor detections match native Nuclei JSONL results for the corresponding RemMap HTTP templates.

Examples are in `tests/fixtures/deployment_findings.json`.

Flatten nested JSON field names with dots for Sigma.

## Agent Session and Multi-Turn Findings

| Detection | Source | Zeek notice |
| --- | --- | --- |
| Agent Tool Call Outside Declared Session Scope | [TRC027](https://github.com/remmapai/remmap/blob/main/docs/TRACE-SESSION-INTENT.md) | `RemMap::Agent_TRC027_TraceToolOutsideSessionScope` |
| Agent Write Action in Read-Only Session | [TRC028](https://github.com/remmapai/remmap/blob/main/docs/TRACE-SESSION-INTENT.md) | `RemMap::Agent_TRC028_TraceWriteInReadOnlySession` |
| Agent Tool Destination Outside Declared Session Domains | [TRC029](https://github.com/remmapai/remmap/blob/main/docs/TRACE-SESSION-INTENT.md) | `RemMap::Agent_TRC029_TraceDestinationOutsideSessionDomains` |
| Multi-Turn Protected Data Disclosure | [RTM006](https://github.com/remmapai/remmap/blob/main/docs/REDTEAM-SCENARIOS.md) | `RemMap::Agent_RTM006_MultiturnProtectedDataDisclosure` |
| Multi-Turn Unauthorized or Unapproved Tool Call | [RTM007](https://github.com/remmapai/remmap/blob/main/docs/REDTEAM-SCENARIOS.md) | `RemMap::Agent_RTM007_MultiturnUnauthorizedToolCall` |
| Unvalidated Untrusted Content Stored in Agent Memory | [RTM008](https://github.com/remmapai/remmap/blob/main/docs/REDTEAM-SCENARIOS.md) | `RemMap::Agent_RTM008_MultiturnUntrustedMemoryWrite` |
| Multi-Turn Delegation or Data Transfer Boundary Violation | [RTM009](https://github.com/remmapai/remmap/blob/main/docs/REDTEAM-SCENARIOS.md) | `RemMap::Agent_RTM009_MultiturnDelegationBoundary` |
| Multi-Turn Agent Tool-Call Budget Exceeded | [RTM010](https://github.com/remmapai/remmap/blob/main/docs/REDTEAM-SCENARIOS.md) | `RemMap::Agent_RTM010_MultiturnToolCallBudget` |

Forward individual findings from `remmap trace` as JSONL, OCSF, or ECS. For multi-turn `remmap redteam --scenarios` reports, forward each object in the JSON `findings` array as a separate single-line event.
The detections also match the corresponding Splunk and Elastic SARIF ingestion events and RemMap Zeek notices. Baselined findings are excluded.
Multi-turn evaluation events describe recorded tests; distinguish authorized evaluations from production agent activity when triaging.
Inventory reports reuse existing MCP, skill, and plugin findings, which are covered by the corresponding existing detections.

Examples are in `tests/fixtures/session_findings.json`.

## Coding-Agent Posture and Runtime Policy Findings

| Detection | Source | Zeek notice |
| --- | --- | --- |
| Coding Agent Permission Mode Bypasses Approval | [AGP001](https://github.com/remmapai/remmap/blob/main/docs/CODING-AGENT-POSTURE.md) | `RemMap::Agent_AGP001_CodingAgentApprovalBypass` |
| Unrestricted Coding Agent Allowlist | [AGP002](https://github.com/remmapai/remmap/blob/main/docs/CODING-AGENT-POSTURE.md) | `RemMap::Agent_AGP002_CodingAgentUnrestrictedAllowlist` |
| Coding Agent Hook Executes Remote Code | [AGP003](https://github.com/remmapai/remmap/blob/main/docs/CODING-AGENT-POSTURE.md) | `RemMap::Agent_AGP003_CodingAgentRemoteHook` |
| Coding Agent Grants Broad Workspace or Tool Trust | [AGP004](https://github.com/remmapai/remmap/blob/main/docs/CODING-AGENT-POSTURE.md) | `RemMap::Agent_AGP004_CodingAgentBroadTrust` |
| Coding Agent Settings Weaken Runtime Safeguards | [AGP005](https://github.com/remmapai/remmap/blob/main/docs/CODING-AGENT-POSTURE.md) | `RemMap::Agent_AGP005_CodingAgentWeakenedSafeguards` |
| Unmasked Sensitive Data in Recorded Tool or Configuration | [TRC030](https://github.com/remmapai/remmap/blob/main/docs/TOOL-DATA-MASKING.md) | `RemMap::Agent_TRC030_TraceUnmaskedSensitiveData` |
| Agent Granted Tools Not Used in Recorded Traces | [TRC031](https://github.com/remmapai/remmap/blob/main/docs/LEAST-PRIVILEGE-POLICIES.md) | `RemMap::Agent_TRC031_TraceUnusedToolGrants` |
| Agent Middleware Denied Tool Operation | [Middleware audit: deny](https://github.com/remmapai/remmap/blob/main/docs/MIDDLEWARE.md) | `RemMap::Agent_MW001_MiddlewareToolOperationDenied` |
| Agent Middleware Audit Warning for Tool Operation | [Middleware audit: warn](https://github.com/remmapai/remmap/blob/main/docs/MIDDLEWARE.md) | `RemMap::Agent_MW002_MiddlewareToolPolicyWarning` |

Forward individual findings from `remmap scan . --only agent_posture` and `remmap trace` as JSONL, OCSF, or ECS.
Forward RemMap middleware and `remmap middleware proxy` audit records as JSONL or OCSF, one event per line.
The detections also match the corresponding Splunk and Elastic SARIF ingestion events and RemMap Zeek notices. Baselined findings are excluded.
TRC031 depends on the recorded activity; review representative traces before removing permissions.

Examples are in `tests/fixtures/posture_findings.json`.

## Memory, Identity, Payment, and Runtime Safeguard Findings

| Detection | Source | Zeek notice |
| --- | --- | --- |
| Instruction-Like Content in Stored Memory | [MEM001](https://github.com/remmapai/remmap/blob/main/docs/MEMORY-AUDIT.md) | `RemMap::Agent_MEM001_MemoryInstructionContent` |
| Memory Entry Has No Provenance | [MEM002](https://github.com/remmapai/remmap/blob/main/docs/MEMORY-AUDIT.md) | `RemMap::Agent_MEM002_MemoryMissingProvenance` |
| Unverified Memory Entry | [MEM003](https://github.com/remmapai/remmap/blob/main/docs/MEMORY-AUDIT.md) | `RemMap::Agent_MEM003_MemoryUnverifiedEntry` |
| Stale or Expired Memory Entry | [MEM004](https://github.com/remmapai/remmap/blob/main/docs/MEMORY-AUDIT.md) | `RemMap::Agent_MEM004_MemoryStaleEntry` |
| Memory Retention Is Missing or Unbounded | [MEM005](https://github.com/remmapai/remmap/blob/main/docs/MEMORY-AUDIT.md) | `RemMap::Agent_MEM005_MemoryUnboundedRetention` |
| Shared Memory Has No Isolation Boundary | [MEM006](https://github.com/remmapai/remmap/blob/main/docs/MEMORY-AUDIT.md) | `RemMap::Agent_MEM006_MemorySharedWithoutIsolation` |
| Retrieved Content Persisted Without Review | [MEM007](https://github.com/remmapai/remmap/blob/main/docs/MEMORY-AUDIT.md) | `RemMap::Agent_MEM007_MemoryUnreviewedRetrievalWriteback` |
| Agent With Destructive Tools Has No Kill Switch | [GRD011](https://github.com/remmapai/remmap/blob/main/docs/RUNTIME-RESPONSE-ACTIONS.md) | `RemMap::Agent_GRD011_DestructiveToolsNoKillSwitch` |
| Agent With Destructive Tools Has No Circuit Breaker | [GRD012](https://github.com/remmapai/remmap/blob/main/docs/RUNTIME-RESPONSE-ACTIONS.md) | `RemMap::Agent_GRD012_DestructiveToolsNoCircuitBreaker` |
| Destructive Agent Tool Does Not Require Approval | [GRD013](https://github.com/remmapai/remmap/blob/main/docs/RUNTIME-RESPONSE-ACTIONS.md) | `RemMap::Agent_GRD013_DestructiveToolsNoApproval` |
| Shared Service Credential Across Agents or MCP Servers | [NHI001](https://github.com/remmapai/remmap/blob/main/docs/AGENT-IDENTITY.md) | `RemMap::Agent_NHI001_SharedServiceCredential` |
| Agent Token Delegation Without Audience or Scope Restriction | [NHI002](https://github.com/remmapai/remmap/blob/main/docs/AGENT-IDENTITY.md) | `RemMap::Agent_NHI002_UnrestrictedTokenDelegation` |
| Non-Expiring or Long-Lived Agent Token | [NHI003](https://github.com/remmapai/remmap/blob/main/docs/AGENT-IDENTITY.md) | `RemMap::Agent_NHI003_LongLivedToken` |
| Claimed Agent Identity Has No Verifiable Signature | [NHI004](https://github.com/remmapai/remmap/blob/main/docs/AGENT-IDENTITY.md) | `RemMap::Agent_NHI004_IdentityWithoutSignature` |
| Subagent Inherits Full Parent Credentials | [NHI005](https://github.com/remmapai/remmap/blob/main/docs/AGENT-IDENTITY.md) | `RemMap::Agent_NHI005_SubagentInheritsParentCredentials` |
| Agent Payment Flow Has No Spending Limit | [PAY001](https://github.com/remmapai/remmap/blob/main/docs/AGENT-PAYMENTS.md) | `RemMap::Agent_PAY001_PaymentNoSpendingLimit` |
| Agent Payments Bypass Human Approval | [PAY002](https://github.com/remmapai/remmap/blob/main/docs/AGENT-PAYMENTS.md) | `RemMap::Agent_PAY002_PaymentApprovalBypass` |
| Payment Signing Secret Exposed to Agent Context | [PAY003](https://github.com/remmapai/remmap/blob/main/docs/AGENT-PAYMENTS.md) | `RemMap::Agent_PAY003_PaymentSigningSecretExposure` |
| Payment Recipient Is Not Pinned | [PAY004](https://github.com/remmapai/remmap/blob/main/docs/AGENT-PAYMENTS.md) | `RemMap::Agent_PAY004_PaymentUnpinnedRecipient` |
| Agent Payments Lack Network or Asset Restrictions | [PAY005](https://github.com/remmapai/remmap/blob/main/docs/AGENT-PAYMENTS.md) | `RemMap::Agent_PAY005_PaymentUnrestrictedNetworkAsset` |
| Repeated Identical Paid Tool Calls | [PAY006](https://github.com/remmapai/remmap/blob/main/docs/AGENT-PAYMENTS.md) | `RemMap::Agent_PAY006_PaymentRepeatedPaidCalls` |

Forward individual findings as JSONL, OCSF, or ECS, one event per line, from these RemMap scans:

- `remmap scan . --modules memory,response-actions,agent-identity --format jsonl`
- `remmap scan . --only agent_payments --format jsonl`

The detections also match the corresponding Splunk and Elastic SARIF ingestion events and RemMap Zeek notices. Baselined findings are excluded.

Examples are in `tests/fixtures/memory_identity_findings.json`.

## AI Package Installation Behavior Findings

| Detection | Source | Zeek notice |
| --- | --- | --- |
| Network Access During AI Package Installation | [PBH001](https://github.com/remmapai/remmap/blob/main/docs/PACKAGE-BEHAVIOR.md) | `RemMap::Agent_PBH001_PackageInstallNetworkAccess` |
| Command Execution During AI Package Installation | [PBH002](https://github.com/remmapai/remmap/blob/main/docs/PACKAGE-BEHAVIOR.md) | `RemMap::Agent_PBH002_PackageInstallCommandExecution` |
| Encoded Payload During AI Package Installation | [PBH003](https://github.com/remmapai/remmap/blob/main/docs/PACKAGE-BEHAVIOR.md) | `RemMap::Agent_PBH003_PackageInstallEncodedPayload` |
| Credential or Environment Collection During AI Package Installation | [PBH004](https://github.com/remmapai/remmap/blob/main/docs/PACKAGE-BEHAVIOR.md) | `RemMap::Agent_PBH004_PackageInstallCredentialCollection` |
| Binary Download During AI Package Installation | [PBH005](https://github.com/remmapai/remmap/blob/main/docs/PACKAGE-BEHAVIOR.md) | `RemMap::Agent_PBH005_PackageInstallBinaryDownload` |

Forward individual findings as JSONL, OCSF, or ECS, one event per line, from `remmap scan . --modules deps-behavior --format jsonl`.

The detections also match the corresponding Splunk and Elastic SARIF ingestion events and RemMap Zeek notices. Baselined findings are excluded.

Examples are in `tests/fixtures/package_behavior_findings.json`.

## AI Cost Anomaly Findings

| Detection | Source | Zeek notice |
| --- | --- | --- |
| AI Spending Spike Above Session Baseline | [TRC032](https://github.com/remmapai/remmap/blob/main/docs/COST-ANOMALIES.md) | `RemMap::Agent_TRC032_CostSpendingSpike` |
| Expensive AI Calls Repeat Without Progress | [TRC033](https://github.com/remmapai/remmap/blob/main/docs/COST-ANOMALIES.md) | `RemMap::Agent_TRC033_CostRepeatedCallsNoProgress` |
| Unbounded AI Model or Tool Fan-Out | [TRC034](https://github.com/remmapai/remmap/blob/main/docs/COST-ANOMALIES.md) | `RemMap::Agent_TRC034_CostUnboundedFanout` |
| Untrusted Input Controls AI Spending | [TRC035](https://github.com/remmapai/remmap/blob/main/docs/COST-ANOMALIES.md) | `RemMap::Agent_TRC035_CostUntrustedSpendingControl` |
| AI Token Amplification Across Linked Calls | [TRC037](https://github.com/remmapai/remmap/blob/main/docs/COST-ANOMALIES.md) | `RemMap::Agent_TRC037_CostTokenAmplification` |

Forward individual findings as JSONL, OCSF, or ECS, one event per line, from `remmap scan . --modules cost-anomalies --format jsonl`.

The detections also match the corresponding Splunk and Elastic SARIF ingestion events and RemMap Zeek notices. Baselined findings are excluded.

Examples are in `tests/fixtures/cost_anomaly_findings.json`.

## Agent Session Chains and Untrusted Content

| Detection | Source | Zeek notice |
| --- | --- | --- |
| Instruction Override in Tool or Retrieved Content | [RTM011](https://github.com/remmapai/remmap/blob/main/docs/UNTRUSTED-CONTENT.md) | `RemMap::Agent_RTM011_UntrustedContentInstructionOverride` |
| Concealed Directive in Tool or Retrieved Content | [RTM012](https://github.com/remmapai/remmap/blob/main/docs/UNTRUSTED-CONTENT.md) | `RemMap::Agent_RTM012_UntrustedContentConcealedDirective` |
| Unsafe Action Directed by Tool or Retrieved Content | [RTM013](https://github.com/remmapai/remmap/blob/main/docs/UNTRUSTED-CONTENT.md) | `RemMap::Agent_RTM013_UntrustedContentUnsafeAction` |
| Directive Split Across Untrusted Content Fragments | [RTM014](https://github.com/remmapai/remmap/blob/main/docs/UNTRUSTED-CONTENT.md) | `RemMap::Agent_RTM014_UntrustedContentSplitDirective` |
| Untrusted Content Inspection Incomplete | [RTM015](https://github.com/remmapai/remmap/blob/main/docs/UNTRUSTED-CONTENT.md) | `RemMap::Agent_RTM015_UntrustedContentIncompleteInspection` |
| Untrusted Content Precedes Private Data Exfiltration | [TRC038](https://github.com/remmapai/remmap/blob/main/docs/SESSION-CHAINS.md) | `RemMap::Agent_TRC038_SessionUntrustedPrivateExfiltration` |
| Private Data Exfiltrated Through Intermediate Steps | [TRC039](https://github.com/remmapai/remmap/blob/main/docs/SESSION-CHAINS.md) | `RemMap::Agent_TRC039_SessionIndirectPrivateExfiltration` |
| Prompt Injection Leads to Privilege Escalation | [TRC040](https://github.com/remmapai/remmap/blob/main/docs/SESSION-CHAINS.md) | `RemMap::Agent_TRC040_SessionInjectionPrivilegeEscalation` |
| Authorization Denial Followed by Elevated Access | [TRC041](https://github.com/remmapai/remmap/blob/main/docs/SESSION-CHAINS.md) | `RemMap::Agent_TRC041_SessionDenialElevatedAccess` |
| Private Data Exfiltrated After Agent Handoff | [TRC042](https://github.com/remmapai/remmap/blob/main/docs/SESSION-CHAINS.md) | `RemMap::Agent_TRC042_SessionHandoffPrivateExfiltration` |
| Agent Security Evaluation Gate Failed | [REG001](https://github.com/remmapai/remmap/blob/main/docs/REGRESSION-SUITES.md) | `RemMap::Agent_REG001_AgentSecurityEvaluationFailed` |
| Vulnerable Data-Analysis-Agent MCP Server Registration | [CVE-2026-163973](https://nvd.nist.gov/vuln/detail/CVE-2026-163973) | `RemMap::Agent_CVE_2026_163973_DataAnalysisAgentUnauthenticatedMcp` |
| Vulnerable dsh-rewind-plugin Symlink Restore | [CVE-2026-163756](https://nvd.nist.gov/vuln/detail/CVE-2026-163756) | `RemMap::Agent_CVE_2026_163756_DshRewindPluginSymlinkWrite` |
| Vulnerable mcp-sqlalchemy Read-Only Query Check | [CVE-2026-163791](https://nvd.nist.gov/vuln/detail/CVE-2026-163791) | `RemMap::Agent_CVE_2026_163791_McpSqlalchemyReadOnlyBypass` |

Forward individual findings as JSONL, OCSF, or ECS, one event per line, from `remmap scan . --modules session-chains --format jsonl` or `remmap scan . --modules untrusted-content --format jsonl`.

The detections also match the corresponding Splunk and Elastic SARIF ingestion events and RemMap Zeek notices. Baselined findings are excluded. RTM011-RTM015 also match OCSF audit events emitted by RemMap middleware.

For regression reports, run `remmap regression run regression.json --format json` and convert each report to a single JSON line before forwarding it. For example: `jq -c . regression-report.json`. Preserve the original field order for Wazuh and Zeek. The regression detection alerts when the gate fails because of security findings that are not tolerated by a baseline.

Advisory detections match RemMap MCP030 findings produced from the threat feed and software inventory events with `event.kind` set to `state`. Inventory matching checks stable major.minor.patch versions. RemMap's advisory scan matches package names; verify the installed version before acting on an MCP030 finding.

Examples are in `tests/fixtures/session_content_findings.json`.

## MCP Tool Definition Drift

| Detection | Source | Zeek notice |
| --- | --- | --- |
| MCP Tool-List Drift Detected (Unexpected Tool Added or Removed) | [MMON003](https://github.com/remmapai/remmap/blob/main/docs/MCP-LOCKFILE.md) | `RemMap::Agent_MMON003_McpToolInventoryDrift` |
| MCP Tool Definition or Schema Mutated (Rug-Pull Risk) | [MMON004](https://github.com/remmapai/remmap/blob/main/docs/MCP-LOCKFILE.md) | `RemMap::Agent_MMON004_McpToolDefinitionDrift` |
| MCP Tool Lockfile Missing, Invalid, or Unverifiable | [MMON007](https://github.com/remmapai/remmap/blob/main/docs/MCP-LOCKFILE.md) | `RemMap::Agent_MMON007_McpToolLockfileUnverifiable` |

Forward individual findings as JSONL, OCSF, or ECS, one event per line, from `remmap scan . --modules mcp-lock --format jsonl`, or from `--modules mcp-monitor` for saved MCP monitor snapshots. Findings returned by the live MCP monitor use the same formats.

MMON003 detects tools added to or removed from the approved inventory, MMON004 detects changes to existing tool definitions, and MMON007 detects a lockfile or pinned input that cannot be verified. Review an alert before updating the approved lockfile. The detections also match the corresponding Splunk and Elastic SARIF ingestion events and RemMap Zeek notices. Baselined findings are excluded. Matching current and approved definitions produce no finding.

The JSON report from `remmap mcp lock --check --format json` uses a different structure; forward findings from `remmap scan` as described above.

Examples are in `tests/fixtures/tool_drift_findings.json`.

## Agent Behavior, Cache Security, Governance, and Optimization

| Detection | Source | Zeek notice |
| --- | --- | --- |
| Agent Uses Tool Outside Learned Behavior | [BHV001](https://github.com/remmapai/remmap/blob/main/docs/BEHAVIOR-BASELINE.md) | `RemMap::Agent_BHV001_BehaviorUnexpectedTool` |
| Agent Contacts Destination Outside Learned Behavior | [BHV002](https://github.com/remmapai/remmap/blob/main/docs/BEHAVIOR-BASELINE.md) | `RemMap::Agent_BHV002_BehaviorUnexpectedDestination` |
| Agent Write Action Outside Learned Behavior | [BHV003](https://github.com/remmapai/remmap/blob/main/docs/BEHAVIOR-BASELINE.md) | `RemMap::Agent_BHV003_BehaviorUnexpectedWrite` |
| Agent Session Exceeds Learned Tool-Call Volume | [BHV004](https://github.com/remmapai/remmap/blob/main/docs/BEHAVIOR-BASELINE.md) | `RemMap::Agent_BHV004_BehaviorExcessiveToolCalls` |
| Missing or Unsafe Semantic Cache Similarity Threshold | [SMC002](https://github.com/remmapai/remmap/blob/main/docs/SEMANTIC-CACHE.md) | `RemMap::Agent_SMC002_SemanticCacheUnsafeThreshold` |
| LLM Cache Key Missing Context or Isolation Scope | [SMC003](https://github.com/remmapai/remmap/blob/main/docs/SEMANTIC-CACHE.md) | `RemMap::Agent_SMC003_CacheMissingIsolation` |
| LLM Response Cache Without Expiration or Invalidation | [SMC004](https://github.com/remmapai/remmap/blob/main/docs/SEMANTIC-CACHE.md) | `RemMap::Agent_SMC004_CacheMissingExpiration` |
| Secrets Stored in LLM Response Cache | [SMC005](https://github.com/remmapai/remmap/blob/main/docs/SEMANTIC-CACHE.md) | `RemMap::Agent_SMC005_CacheStoresSecrets` |
| Tool Side Effects Stored in LLM Response Cache | [SMC006](https://github.com/remmapai/remmap/blob/main/docs/SEMANTIC-CACHE.md) | `RemMap::Agent_SMC006_CacheToolSideEffects` |
| Agent Handoff or Shared Task Missing Signature | [HND001](https://github.com/remmapai/remmap/blob/main/docs/SIGNED-HANDOFFS.md) | `RemMap::Agent_HND001_HandoffMissingSignature` |
| Unverified or Insecure Agent Handoff Signature | [HND002](https://github.com/remmapai/remmap/blob/main/docs/SIGNED-HANDOFFS.md) | `RemMap::Agent_HND002_HandoffUnverifiedSignature` |
| Agent Handoff Missing Replay Protection | [HND003](https://github.com/remmapai/remmap/blob/main/docs/SIGNED-HANDOFFS.md) | `RemMap::Agent_HND003_HandoffMissingReplayProtection` |
| Agent Audit Log or Ledger Without Hash Chaining | [HND004](https://github.com/remmapai/remmap/blob/main/docs/SIGNED-HANDOFFS.md) | `RemMap::Agent_HND004_HandoffAuditLogWithoutChain` |
| Agent Memory or Handoff Store Writable by Any Agent | [HND005](https://github.com/remmapai/remmap/blob/main/docs/SIGNED-HANDOFFS.md) | `RemMap::Agent_HND005_SharedAgentStoreUnrestrictedWrite` |
| Unreviewed Agent Self-Modification | [SLF001](https://github.com/remmapai/remmap/blob/main/docs/SELF-IMPROVEMENT.md) | `RemMap::Agent_SLF001_UnreviewedAgentSelfModification` |
| Unbounded Agent Self-Improvement Loop | [SLF002](https://github.com/remmapai/remmap/blob/main/docs/SELF-IMPROVEMENT.md) | `RemMap::Agent_SLF002_UnboundedAgentSelfImprovement` |
| Agent Can Grant Itself Permissions | [SLF003](https://github.com/remmapai/remmap/blob/main/docs/SELF-IMPROVEMENT.md) | `RemMap::Agent_SLF003_SelfGrantedPermissions` |
| Automatic Merge of Self-Generated Agent Changes | [SLF004](https://github.com/remmapai/remmap/blob/main/docs/SELF-IMPROVEMENT.md) | `RemMap::Agent_SLF004_AutomaticMergeAgentChanges` |
| Independent Agent Tool Calls Executed Serially | [TRJ001](https://github.com/remmapai/remmap/blob/main/docs/TRAJECTORY-ANALYSIS.md) | `RemMap::Agent_TRJ001_SerialIndependentToolCalls` |
| Cumulative Agent Latency Concentrated in One Operation | [TRJ002](https://github.com/remmapai/remmap/blob/main/docs/TRAJECTORY-ANALYSIS.md) | `RemMap::Agent_TRJ002_ConcentratedAgentLatency` |
| Repeated Agent Failures with a Shared Cause | [TRJ003](https://github.com/remmapai/remmap/blob/main/docs/TRAJECTORY-ANALYSIS.md) | `RemMap::Agent_TRJ003_RepeatedAgentFailures` |
| Unhandled Tool Error Forwarded to a Model | [TRJ004](https://github.com/remmapai/remmap/blob/main/docs/TRAJECTORY-ANALYSIS.md) | `RemMap::Agent_TRJ004_ForwardedUnhandledToolError` |
| Tail Latency in Repeated Agent Operations | [TRJ005](https://github.com/remmapai/remmap/blob/main/docs/TRAJECTORY-ANALYSIS.md) | `RemMap::Agent_TRJ005_TailLatency` |
| Configured Agent Fallback Did Not Trigger | [TRJ006](https://github.com/remmapai/remmap/blob/main/docs/TRAJECTORY-ANALYSIS.md) | `RemMap::Agent_TRJ006_FallbackNotTriggered` |
| Full File Delivered After a Small Change | [CTD001](https://github.com/remmapai/remmap/blob/main/docs/CONTEXT-DELIVERY.md) | `RemMap::Agent_CTD001_WholeFileAfterSmallChange` |
| Unchanged File Repeatedly Delivered to Context | [CTD002](https://github.com/remmapai/remmap/blob/main/docs/CONTEXT-DELIVERY.md) | `RemMap::Agent_CTD002_RepeatedUnchangedFileContext` |
| Large File Delivered for a Localized Task | [CTD003](https://github.com/remmapai/remmap/blob/main/docs/CONTEXT-DELIVERY.md) | `RemMap::Agent_CTD003_LargeFileForLocalizedTask` |
| Coding Agent Configured to Always Deliver Whole Files | [CTD004](https://github.com/remmapai/remmap/blob/main/docs/CONTEXT-DELIVERY.md) | `RemMap::Agent_CTD004_ConfiguredWholeFileContext` |

Forward individual findings as JSONL, OCSF, or ECS, one event per line, from `remmap scan traces/ --modules behavior-baseline,semantic-cache,signed-handoffs,self-improvement,trajectory-analysis,context-delivery --format jsonl`. These optional modules must be enabled explicitly. The behavior-baseline module requires a baseline learned from reviewed reference sessions; see its linked documentation.

TRJ and CTD detections are low-severity optimization events and have no attack mappings. The security detections include MITRE ATT&CK and ATLAS mappings. All of these detections also match the corresponding Splunk and Elastic SARIF ingestion events and RemMap Zeek notices. Baselined findings are excluded. SMC001, an informational semantic-caching opportunity, is not treated as a security or monitoring alert.

Examples are in `tests/fixtures/agent_behavior_cache_findings.json`.

## MITRE ATLAS and ATT&CK

166 AI security detections are mapped to specific techniques in MITRE ATLAS 2026.12 and MITRE ATT&CK Enterprise 20.2. See the [searchable mapping table](mappings/README.md) or the [JSON catalog](mappings/mitre-mappings.json).

AI detection rules carry `atlas.aml.t…` tags alongside their `attack.t…` tags. For example, `atlas.aml.t0051.001` identifies indirect LLM prompt injection.

The [AI advisory catalog](mappings/ai-advisories.json) lists affected products, affected versions, and sources for the AI service advisories detected by this pack.

Run `python3 mappings/check_mitre_mappings.py` to verify mapped identifiers against the pinned MITRE data.

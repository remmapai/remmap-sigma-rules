# remmap-sigma-rules

Open-source Sigma 2.0 detection rule pack by [RemMap](https://remmap.com) covering Zeek network & AI protocol telemetry, AI agents/MCP runtimes, cloud IAM & credentials, network/DNS/BGP infrastructure, CI/CD supply chain, and containers/Kubernetes.

All **128 rules** are validated with `pySigma`, verified with positive/negative event matching tests, and compiled cleanly to **Splunk SPL**, **Elasticsearch Lucene**, and **Microsoft Sentinel KQL**.

## ARTEX User-Agent Hunting

Search the HTTP User-Agent field in web server, proxy, or WAF logs for `artex-enrich/1.0`, `artex-agent`, `artex/1.0`, `artx/1.0`, `antifox`, and `scopeweaver`. The [ARTEX User-Agent rule](rules/aof-defense/aof_artex_http_user_agent.yml) checks only this field, regardless of letter case. Some newer versions no longer send these values, so also review fast bursts of varied requests.

Additional ARTEX hunting rules: [ARTEX Self-Declared Assessment User-Agent](rules/aof-defense/aof_artex_assessment_user_agent.yml), [ARTEX Run Marker in Browser User-Agent](rules/aof-defense/aof_artex_browser_user_agent.yml), [ARTEX Docker API and Chained Connection User-Agent](rules/aof-defense/aof_artex_docker_user_agent.yml), [ARTEX User-Agent Request to Docker API Port](rules/aof-defense/aof_artex_docker_api_ports.yml), [ARTEX Task Working Directory File](rules/aof-defense/aof_artex_task_directory_file.yml), [ARTEX Task Working Directory in Process](rules/aof-defense/aof_artex_task_directory_process.yml). Treat `ARTEX-Assessment/1.0` as a claim to verify, never as proof of authorization. Every match is a lead that needs corroboration.

## Quick Start

```bash
pip install pysigma pysigma-backend-splunk pysigma-backend-elasticsearch pysigma-backend-kusto pytest pyyaml

# Validate all 128 rules and export compiled SIEM query packs to dist/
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
| AI Agents & MCP Runtime | `rules/ai-agent-mcp/` | 30 |
| Cloud Identity & Credentials (paired with `remmap iam`) | `rules/cloud-identity-credentials/` | 20 |
| Network, DNS & BGP Infrastructure (paired with `remmap network`) | `rules/network-dns-bgp/` | 18 |
| CI/CD & Supply Chain (paired with `remmap ci`) | `rules/cicd-supply-chain/` | 16 |
| Containers & Kubernetes (paired with remmap-kyverno-policies) | `rules/containers-kubernetes/` | 16 |
| Agentic Offensive Framework (AOF) Defense (ARTEX and its forks AntiFox and ScopeWeaver, CyberStrikeAI, PentAGI, HexStrike, Strix) | `rules/aof-defense/` | 14 |
| **Total** | | **128** |

## Related RemMap Ecosystem Tools

- [RemMap Tools Directory](https://remmap.com/tools) — Full catalog of free open-source security CLIs, SIEM/NSM packs, and agent skills
- [remmap-zeek-ai-security](https://github.com/remmapai/remmap-zeek-ai-security) — Zeek NSM package whose notices and logs pair directly with `rules/zeek/`
- [remmap](https://github.com/remmapai/remmap) — Flagship CLI (v0.25.0, 909 built-in rules across 11 modules), covering AI security and AI optimization, including Deterministic Workload Offloading (`remmap optimize`) and live rulepack sync (`remmap rules sync`). `remmap iam`, `remmap network`, and `remmap ci` are the cloud IAM, router/switch/BGP/OSPF, and CI/CD supply-chain auditors paired with the rule groups above. `remmap siem sentinel` and `remmap siem qradar` print local-only ingestion configs, and `remmap scan --format cef|leef|ecs|ocsf|sarif` writes native SIEM output.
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

### AI Agents & MCP Runtime (30 rules)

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

### Agentic Offensive Framework (AOF) Defense (14 rules)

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

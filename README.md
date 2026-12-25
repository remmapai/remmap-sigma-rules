# remmap-sigma-rules

Open-source Sigma 2.0 detection rule pack by [RemMap](https://remmap.com) covering AI agents/MCP runtimes, CI/CD supply chain, containers & Kubernetes, DNS/BGP/network infrastructure, and cloud IAM/credentials.

Every rule is validated with `pySigma` and tested to compile cleanly to **Splunk SPL**, **Elasticsearch Lucene**, and **Microsoft Sentinel KQL**.

## Quick Start

```bash
pip install pysigma pysigma-backend-splunk pysigma-backend-elasticsearch pysigma-backend-kusto pytest pyyaml

# Validate all 52 rules and compile SIEM query packs to dist/
python scripts/validate_and_compile.py --export dist

# Run the test suite
pytest -v
```

## Summary

| Category | Directory | Rules |
| --- | --- | ---: |
| AI Agents & MCP Runtime | `rules/ai-agent-mcp/` | 12 |
| CI/CD & Supply Chain | `rules/cicd-supply-chain/` | 10 |
| Containers & Kubernetes | `rules/containers-kubernetes/` | 10 |
| Network, DNS & BGP Infrastructure | `rules/network-dns-bgp/` | 10 |
| Cloud Identity & Credentials | `rules/cloud-identity-credentials/` | 10 |
| **Total** | | **52** |

## Rule Catalog

### AI Agents & MCP Runtime (12 rules)

| Rule | Level | Status | File |
| --- | --- | --- | --- |
| Bulk Secret Pattern Scraping by AI Agent Subprocess | `high` | `test` | [`ai_agent_bulk_secret_scraping.yml`](rules/ai-agent-mcp/ai_agent_bulk_secret_scraping.yml) |
| Git Hook Tampering or Unauthorized Remote Rewrite by AI Agent | `high` | `test` | [`ai_agent_git_hook_or_remote_tampering.yml`](rules/ai-agent-mcp/ai_agent_git_hook_or_remote_tampering.yml) |
| AI Agent Instruction or MCP Config File Modified by Untrusted Process | `high` | `test` | [`ai_agent_instruction_file_tampering.yml`](rules/ai-agent-mcp/ai_agent_instruction_file_tampering.yml) |
| AI Agent or MCP Server Reading Sensitive Credential Files | `high` | `test` | [`ai_agent_mcp_credential_file_access.yml`](rules/ai-agent-mcp/ai_agent_mcp_credential_file_access.yml) |
| Encoded or Obfuscated Command Spawned by AI Agent Process | `high` | `test` | [`ai_agent_mcp_encoded_command_exec.yml`](rules/ai-agent-mcp/ai_agent_mcp_encoded_command_exec.yml) |
| Untrusted Ephemeral Remote Package Execution by MCP Server | `medium` | `test` | [`ai_agent_mcp_ephemeral_package_exec.yml`](rules/ai-agent-mcp/ai_agent_mcp_ephemeral_package_exec.yml) |
| Reverse Shell or Tunnel Binary Spawned by AI Agent or MCP Process | `critical` | `test` | [`ai_agent_mcp_reverse_shell_tunnel.yml`](rules/ai-agent-mcp/ai_agent_mcp_reverse_shell_tunnel.yml) |
| AI Agent or MCP Server Spawning Shell or Remote Script Execution | `high` | `test` | [`ai_agent_mcp_shell_or_remote_exec.yml`](rules/ai-agent-mcp/ai_agent_mcp_shell_or_remote_exec.yml) |
| Persistence Mechanism Created by AI Agent Subprocess | `high` | `test` | [`ai_agent_persistence_creation.yml`](rules/ai-agent-mcp/ai_agent_persistence_creation.yml) |
| AI Agent Runtime SSRF to Cloud Metadata Endpoints | `critical` | `test` | [`ai_agent_runtime_ssrf_metadata.yml`](rules/ai-agent-mcp/ai_agent_runtime_ssrf_metadata.yml) |
| LLM Gateway Prompt Injection or API Key Abuse Indicators | `medium` | `test` | [`llm_gateway_prompt_injection_or_key_abuse.yml`](rules/ai-agent-mcp/llm_gateway_prompt_injection_or_key_abuse.yml) |
| MCP HTTP or SSE Server Bound to Wildcard Interface | `medium` | `test` | [`mcp_http_server_wildcard_bind.yml`](rules/ai-agent-mcp/mcp_http_server_wildcard_bind.yml) |

### CI/CD & Supply Chain (10 rules)

| Rule | Level | Status | File |
| --- | --- | --- | --- |
| CI Container Build Using Host Network or Mounting Host Secret Paths | `medium` | `test` | [`cicd_container_build_host_network_or_secrets.yml`](rules/cicd-supply-chain/cicd_container_build_host_network_or_secrets.yml) |
| CI Runner Querying Cloud Instance Metadata Service | `high` | `test` | [`cicd_runner_cloud_metadata_access.yml`](rules/cicd-supply-chain/cicd_runner_cloud_metadata_access.yml) |
| CI Runner Outbound Connection to Webhook or OAST Exfiltration Endpoint | `critical` | `test` | [`cicd_runner_outbound_exfil_webhook.yml`](rules/cicd-supply-chain/cicd_runner_outbound_exfil_webhook.yml) |
| CI Runner Executing Unverified Remote Shell One-Liner | `high` | `test` | [`cicd_runner_remote_script_exec.yml`](rules/cicd-supply-chain/cicd_runner_remote_script_exec.yml) |
| CI Runner Exfiltrating Pipeline or OIDC Token Variables | `critical` | `test` | [`cicd_runner_token_exfiltration.yml`](rules/cicd-supply-chain/cicd_runner_token_exfiltration.yml) |
| Unexpected Self-Hosted CI Runner Registration | `medium` | `test` | [`cicd_self_hosted_runner_registration_anomaly.yml`](rules/cicd-supply-chain/cicd_self_hosted_runner_registration_anomaly.yml) |
| Release Pipeline Bypassing Artifact Signing or Provenance Attestation | `medium` | `test` | [`cicd_unsigned_release_or_attestation_bypass.yml`](rules/cicd-supply-chain/cicd_unsigned_release_or_attestation_bypass.yml) |
| GitHub Repository Security Controls Disabled or Weakened | `high` | `test` | [`github_audit_security_controls_weakened.yml`](rules/cicd-supply-chain/github_audit_security_controls_weakened.yml) |
| GitHub Workflow Modified with Dangerous pull_request_target Checkout | `high` | `test` | [`github_workflow_pr_target_untrusted_checkout.yml`](rules/cicd-supply-chain/github_workflow_pr_target_untrusted_checkout.yml) |
| Package Manager Lifecycle Script Spawning Shell or Reading Credentials | `high` | `test` | [`pkg_manager_lifecycle_script_abuse.yml`](rules/cicd-supply-chain/pkg_manager_lifecycle_script_abuse.yml) |

### Containers & Kubernetes (10 rules)

| Rule | Level | Status | File |
| --- | --- | --- | --- |
| Container Escape Attempt via Namespace or Chroot Utilities | `critical` | `test` | [`container_escape_namespace_tools.yml`](rules/containers-kubernetes/container_escape_namespace_tools.yml) |
| Process Executed from Temporary or Shared Memory Directory | `medium` | `test` | [`container_exec_from_tmp_or_shm.yml`](rules/containers-kubernetes/container_exec_from_tmp_or_shm.yml) |
| Kubernetes Admission Webhook Deleted or Set to Ignore Failures | `high` | `test` | [`k8s_audit_admission_webhook_weakened.yml`](rules/containers-kubernetes/k8s_audit_admission_webhook_weakened.yml) |
| Kubernetes Secrets Listed Across Namespaces by Non-System Identity | `high` | `test` | [`k8s_audit_bulk_secrets_list_non_system.yml`](rules/containers-kubernetes/k8s_audit_bulk_secrets_list_non_system.yml) |
| Kubernetes ClusterRoleBinding Granting Cluster-Admin or Wildcard Permissions | `critical` | `test` | [`k8s_audit_cluster_admin_or_wildcard_rbac.yml`](rules/containers-kubernetes/k8s_audit_cluster_admin_or_wildcard_rbac.yml) |
| Kubernetes Pod Mounting Container Runtime Socket | `critical` | `test` | [`k8s_audit_container_runtime_socket_mount.yml`](rules/containers-kubernetes/k8s_audit_container_runtime_socket_mount.yml) |
| Kubernetes Pod Created with Host Network, PID, or IPC Namespace | `high` | `test` | [`k8s_audit_host_namespace_pod_created.yml`](rules/containers-kubernetes/k8s_audit_host_namespace_pod_created.yml) |
| Kubernetes Pod Exec into Sensitive System Namespace | `high` | `test` | [`k8s_audit_pods_exec_sensitive_namespace.yml`](rules/containers-kubernetes/k8s_audit_pods_exec_sensitive_namespace.yml) |
| Kubernetes Privileged Container Created | `high` | `test` | [`k8s_audit_privileged_container_created.yml`](rules/containers-kubernetes/k8s_audit_privileged_container_created.yml) |
| Kubernetes Pod Mounting Sensitive Host Paths | `high` | `test` | [`k8s_audit_sensitive_hostpath_mount.yml`](rules/containers-kubernetes/k8s_audit_sensitive_hostpath_mount.yml) |

### Network, DNS & BGP Infrastructure (10 rules)

| Rule | Level | Status | File |
| --- | --- | --- | --- |
| BGP RPKI Invalid Route or RPKI Validation Disabled | `high` | `test` | [`bgp_rpki_invalid_or_validation_disabled.yml`](rules/network-dns-bgp/bgp_rpki_invalid_or_validation_disabled.yml) |
| BGP Unauthorized Neighbor Configuration or Session Reset | `high` | `test` | [`bgp_unauthorized_peer_or_session_hijack.yml`](rules/network-dns-bgp/bgp_unauthorized_peer_or_session_hijack.yml) |
| DNSSEC Validation Disabled or DS/DNSKEY Record Removed | `high` | `test` | [`dns_dnssec_validation_disabled_or_removed.yml`](rules/network-dns-bgp/dns_dnssec_validation_disabled_or_removed.yml) |
| DNS Query to Dynamic DNS or OAST Callback Domain | `medium` | `test` | [`dns_query_ddns_or_oast_callback.yml`](rules/network-dns-bgp/dns_query_ddns_or_oast_callback.yml) |
| Potential DNS Tunneling via Abnormally Long Subdomain Query | `medium` | `test` | [`dns_tunneling_long_subdomain_query.yml`](rules/network-dns-bgp/dns_tunneling_long_subdomain_query.yml) |
| Unauthorized DNS Zone Transfer Request (AXFR or IXFR) | `high` | `test` | [`dns_unauthorized_zone_transfer.yml`](rules/network-dns-bgp/dns_unauthorized_zone_transfer.yml) |
| Firewall Rule Exposing Management Ports to 0.0.0.0/0 | `high` | `test` | [`firewall_wildcard_mgmt_port_exposure.yml`](rules/network-dns-bgp/firewall_wildcard_mgmt_port_exposure.yml) |
| Network Device Running Configuration Exfiltrated or Modified | `medium` | `test` | [`netdev_running_config_modified_or_exfiltrated.yml`](rules/network-dns-bgp/netdev_running_config_modified_or_exfiltrated.yml) |
| OSPF Authentication Disabled or Rogue Neighbor Adjacency | `high` | `test` | [`ospf_auth_disabled_or_rogue_adjacency.yml`](rules/network-dns-bgp/ospf_auth_disabled_or_rogue_adjacency.yml) |
| Proxy or Ingress TLS Downgrade or Certificate Verification Bypass | `medium` | `test` | [`proxy_tls_downgrade_or_cert_verify_bypass.yml`](rules/network-dns-bgp/proxy_tls_downgrade_or_cert_verify_bypass.yml) |

### Cloud Identity & Credentials (10 rules)

| Rule | Level | Status | File |
| --- | --- | --- | --- |
| AWS Root Account Usage or Cross-User IAM Access Key Creation | `high` | `test` | [`aws_cloudtrail_root_usage_or_cross_user_key.yml`](rules/cloud-identity-credentials/aws_cloudtrail_root_usage_or_cross_user_key.yml) |
| Cleartext API Key or Token Written to Shell History or Temporary Directory | `high` | `test` | [`cleartext_api_token_in_history_or_tmp.yml`](rules/cloud-identity-credentials/cleartext_api_token_in_history_or_tmp.yml) |
| Cloud Audit Trail Stopped, Deleted, or Logging Disabled | `critical` | `test` | [`cloud_audit_logging_stopped_or_deleted.yml`](rules/cloud-identity-credentials/cloud_audit_logging_stopped_or_deleted.yml) |
| Anomalous AWS Instance Role Credential Usage from External IP | `high` | `test` | [`cloud_imdsv1_credential_theft_external_ip.yml`](rules/cloud-identity-credentials/cloud_imdsv1_credential_theft_external_ip.yml) |
| Cloud Service Account Key or OIDC Federated Identity Provider Added | `high` | `test` | [`cloud_sa_key_or_oidc_federated_cred_added.yml`](rules/cloud-identity-credentials/cloud_sa_key_or_oidc_federated_cred_added.yml) |
| Cloud Storage Bucket Policy Changed to Public Access | `high` | `test` | [`cloud_storage_bucket_public_access_policy.yml`](rules/cloud-identity-credentials/cloud_storage_bucket_public_access_policy.yml) |
| GitHub OAuth App or Personal Access Token Granted Admin or Workflow Scope | `high` | `test` | [`github_oauth_or_pat_overly_broad_scope.yml`](rules/cloud-identity-credentials/github_oauth_or_pat_overly_broad_scope.yml) |
| Identity Provider MFA Disabled or Virtual MFA Device Deleted | `high` | `test` | [`idp_mfa_disabled_or_recovery_regenerated.yml`](rules/cloud-identity-credentials/idp_mfa_disabled_or_recovery_regenerated.yml) |
| Secrets Manager Bulk Secret Retrieval or Listing | `medium` | `test` | [`secrets_manager_bulk_secret_read.yml`](rules/cloud-identity-credentials/secrets_manager_bulk_secret_read.yml) |
| SSH authorized_keys Tampering or sshd_config Weakening | `high` | `test` | [`ssh_authorized_keys_or_sshd_config_tampering.yml`](rules/cloud-identity-credentials/ssh_authorized_keys_or_sshd_config_tampering.yml) |

## License

MIT License — Copyright (c) 2026 RemMap. See [LICENSE](LICENSE).

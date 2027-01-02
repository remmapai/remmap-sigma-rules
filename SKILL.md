---
name: remmap-sigma-rules
description: Validate and compile RemMap's 104 open-source Sigma 2.0 detection rules for Zeek network/AI telemetry, AI agents/MCP, cloud IAM, DNS/BGP/network, CI/CD, and containers/Kubernetes into Splunk SPL, Elastic Lucene, and Microsoft Sentinel KQL.
---

# RemMap Sigma Rules

Use this pack to deploy or compile vendor-neutral Sigma 2.0 detections across Splunk, Elasticsearch, and Microsoft Sentinel.

## Commands

```bash
pip install pysigma pysigma-backend-splunk pysigma-backend-elasticsearch pysigma-backend-kusto pytest pyyaml
python scripts/validate_and_compile.py --export dist
pytest -v
```

## Categories
- `rules/zeek/` (14 rules): Zeek HTTP/SSL/DNS/Conn/SNMP telemetry and RemMap Zeek notices
- `rules/ai-agent-mcp/` (154 rules): AI agent, MCP runtime, and local LLM gateway security
- `rules/cloud-identity-credentials/` (20 rules): AWS CloudTrail, GCP Audit, Azure Entra/Activity IAM, and secret stores
- `rules/network-dns-bgp/` (18 rules): Router/switch syslog, DNS/DNSSEC, BGP/RPKI, OSPF, AAA/SNMP, and firewall posture
- `rules/cicd-supply-chain/` (16 rules): CI/CD runners, GitHub/GitLab audit, workflows, and package hooks
- `rules/containers-kubernetes/` (16 rules): Kubernetes audit, Kyverno/OPA admission, and container escapes

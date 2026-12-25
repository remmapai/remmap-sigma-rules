"""Automated validation and pySigma compilation tests for remmap-sigma-rules."""

from pathlib import Path
import sys

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "scripts"))

from validate_and_compile import discover_rules, validate_and_compile


def test_expected_rule_counts() -> None:
    rules = discover_rules()
    assert len(rules) == 52, f"Expected 52 rules, found {len(rules)}"


def test_validate_and_compile_all_backends(tmp_path: Path) -> None:
    export_dir = tmp_path / "dist"
    result = validate_and_compile(export_dir=export_dir)
    assert result["errors"] == [], f"Validation/compilation errors: {result['errors']}"
    assert result["total_rules"] == 52
    assert result["categories"] == {
        "ai-agent-mcp": 12,
        "cicd-supply-chain": 10,
        "cloud-identity-credentials": 10,
        "containers-kubernetes": 10,
        "network-dns-bgp": 10,
    }
    assert result["compiled"] == {
        "splunk": 52,
        "elastic": 52,
        "sentinel": 52,
    }
    for backend in ("splunk", "elastic", "sentinel"):
        assert (export_dir / f"{backend}.json").is_file()

import json
from pathlib import Path

import pytest
import yaml

from test_rules import RULES_DIR, evaluate_rule

CASES = json.loads((Path(__file__).parent / "fixtures" / "agent_advisories.json").read_text(encoding="utf-8"))


@pytest.mark.parametrize("slug", sorted(CASES))
def test_agent_advisory_fixtures(slug):
    case = CASES[slug]
    path = f"ai-agent-mcp/{slug}.yml"
    rule = yaml.safe_load((RULES_DIR / path).read_text(encoding="utf-8"))
    assert any(case["cve"] in ref for ref in rule["references"])
    assert case["positive"] and case["negative"]
    for event in case["positive"]:
        assert evaluate_rule(path, event), (slug, event)
        for other in CASES:
            if other != slug:
                assert not evaluate_rule(f"ai-agent-mcp/{other}.yml", event), (other, event)
    for event in case["negative"]:
        assert not evaluate_rule(path, event), (slug, event)

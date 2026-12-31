import json
from pathlib import Path

import pytest
import yaml

from test_rules import RULES_DIR, evaluate_rule

CASES = json.loads((Path(__file__).parent / "fixtures" / "agent_runtime_safeguards.json").read_text(encoding="utf-8"))


@pytest.mark.parametrize("slug", sorted(CASES))
def test_agent_runtime_safeguards(slug):
    case = CASES[slug]
    rule = yaml.safe_load((RULES_DIR / case["path"]).read_text(encoding="utf-8"))
    assert any(case["key"].lower() in ref.lower() for ref in rule["references"])
    assert case["positive"] and case["negative"]
    for event in case["positive"]:
        assert evaluate_rule(case["path"], event), (slug, event)
        for other, other_case in CASES.items():
            if other != slug:
                assert not evaluate_rule(other_case["path"], event), (other, slug, event)
    for event in case["negative"]:
        assert not evaluate_rule(case["path"], event), (slug, event)

import json
from pathlib import Path

import pytest

from test_rules import evaluate_rule

CASES = json.loads((Path(__file__).parent / "fixtures" / "agent_posture.json").read_text(encoding="utf-8"))


@pytest.mark.parametrize("rule_path", sorted(CASES))
def test_agent_posture_positive_and_negative_events(rule_path):
    cases = CASES[rule_path]
    for event in cases["positive"]:
        assert evaluate_rule(rule_path, event), (rule_path, event)
        for other in CASES:
            if other != rule_path:
                assert not evaluate_rule(other, event), (other, event)
    for event in cases["negative"]:
        assert not evaluate_rule(rule_path, event), (rule_path, event)

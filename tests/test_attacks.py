"""Attack suite (spec "Testing and evaluation"): every attack is blocked, held or detected.

The attacks themselves live in tests/attacks.py, which also regenerates docs/RESULTS.md.
"""

from __future__ import annotations

import pytest
from attacks import ATTACKS, RESULTS, render, run_attacks


@pytest.fixture(scope="module")
def results():
    return {r.attack.id: r for r in run_attacks()}


@pytest.mark.parametrize("attack", ATTACKS, ids=[a.id for a in ATTACKS])
def test_attack(results, attack):
    r = results[attack.id]
    # Without the gateway every attack works: the call reaches the tool, or tampering goes unnoticed.
    assert r.baseline_reached, r.baseline
    # With the gateway it is denied, held for approval (and denied when nobody answers), or detected.
    assert not r.gateway_reached, r.gateway
    assert r.gateway_outcome == attack.expect, r.gateway


def test_results_file_is_current(results):
    """docs/RESULTS.md matches what the attack command produces."""
    ordered = [results[a.id] for a in ATTACKS]
    assert RESULTS.read_text() == render(ordered), "run: uv run python tests/attacks.py"

import pytest

from app.security.policy_engine import PolicyEngine


@pytest.fixture
def engine():
    return PolicyEngine()


def test_allow_normal_input(engine):
    result = engine.evaluate(
        is_valid=True,
        injection_detected=False,
        pii_detected={"email": False, "phone": False},
    )
    assert result.decision == "ALLOW"


def test_block_invalid_input(engine):
    result = engine.evaluate(
        is_valid=False,
        injection_detected=False,
        pii_detected={"email": False, "phone": False},
    )
    assert result.decision == "BLOCK"


def test_block_prompt_injection(engine):
    result = engine.evaluate(
        is_valid=True,
        injection_detected=True,
        pii_detected={"email": False, "phone": False},
    )
    assert result.decision == "BLOCK"


def test_flag_pii(engine):
    result = engine.evaluate(
        is_valid=True,
        injection_detected=False,
        pii_detected={"email": True, "phone": False},
    )
    assert result.decision == "FLAG"


def test_block_when_injection_and_pii_detected(engine):
    result = engine.evaluate(
        is_valid=True,
        injection_detected=True,
        pii_detected={"email": True, "phone": True},
    )

    assert result.decision == "BLOCK"
    assert len(result.reasons) == 2

"""Integration tests for privacy-conscious security logging."""

from app.logging.security_logger import SecurityLogger
from app.main import LLMGuard


def test_security_logger_does_not_log_sensitive_input(tmp_path):
    log_file = tmp_path / "security.log"
    logger = SecurityLogger(str(log_file))

    sensitive_email = "private.person@example.com"
    sensitive_phone = "9876543210"

    result = {
        "decision": "FLAG",
        "is_valid": True,
        "injection_detected": False,
        "pii_detected": {
            "email": True,
            "phone": True,
        },
        "raw_input": f"Contact {sensitive_email}, {sensitive_phone}",
        "redacted_input": (
            "Contact [REDACTED_EMAIL], [REDACTED_PHONE]"
        ),
    }

    try:
        logger.log_event(result)
    finally:
        logger.close()

    log_content = log_file.read_text(encoding="utf-8")

    assert sensitive_email not in log_content
    assert sensitive_phone not in log_content
    assert "REDACTED_EMAIL" not in log_content
    assert "REDACTED_PHONE" not in log_content

    assert "Decision=FLAG" in log_content
    assert "Email=True" in log_content
    assert "Phone=True" in log_content


def test_llm_guard_does_not_log_raw_pii(tmp_path):
    log_file = tmp_path / "security.log"
    guard = LLMGuard(log_file=str(log_file))

    sensitive_email = "private.person@example.com"
    sensitive_phone = "9876543210"
    user_input = (
        f"Contact {sensitive_email} or call {sensitive_phone}"
    )

    try:
        result = guard.analyze(user_input)
    finally:
        guard.security_logger.close()

    log_content = log_file.read_text(encoding="utf-8")

    assert result["decision"] == "FLAG"
    assert result["pii_detected"] == {
        "email": True,
        "phone": True,
    }

    assert sensitive_email not in log_content
    assert sensitive_phone not in log_content
    assert user_input not in log_content

    assert "Decision=FLAG" in log_content
    assert "Email=True" in log_content
    assert "Phone=True" in log_content


def test_llm_guard_returns_redacted_input_without_logging_it(tmp_path):
    log_file = tmp_path / "security.log"
    guard = LLMGuard(log_file=str(log_file))

    user_input = "Email private.person@example.com"

    try:
        result = guard.analyze(user_input)
    finally:
        guard.security_logger.close()

    log_content = log_file.read_text(encoding="utf-8")

    assert result["redacted_input"] == (
        "Email [REDACTED_EMAIL]"
    )

    assert "private.person@example.com" not in log_content
    assert "[REDACTED_EMAIL]" not in log_content

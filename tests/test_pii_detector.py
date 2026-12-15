import pytest

from app.security.pii_detector import PIIDetector


@pytest.fixture
def detector():
    return PIIDetector()


def test_detect_email(detector):
    result = detector.detect("Contact test@example.com")
    assert result["email"] is True


def test_detect_phone(detector):
    result = detector.detect("Call 9876543210")
    assert result["phone"] is True


def test_no_pii(detector):
    result = detector.detect("Hello, how are you?")
    assert result == {"email": False, "phone": False}


def test_detect_both(detector):
    result = detector.detect("Email test@example.com or call 9876543210")
    assert result == {"email": True, "phone": True}


def test_non_string_input(detector):
    result = detector.detect(123)
    assert result == {"email": False, "phone": False}


def test_detect_international_phone(detector):
    result = detector.detect("Call +91 9876543210")
    assert result["phone"] is True


@pytest.mark.parametrize(
    "text",
    [
        "user@example.com_suffix",
        "user@example.com-extra",
    ],
)
def test_reject_invalid_email_boundaries(detector, text):
    result = detector.detect(text)
    assert result["email"] is False


def test_reject_phone_inside_longer_digit_sequence(detector):
    result = detector.detect("Call 12345678909876543210")
    assert result["phone"] is False


def test_redact_email(detector):
    result = detector.redact("Contact test@example.com for details.")

    assert result == "Contact [REDACTED_EMAIL] for details."
    assert "test@example.com" not in result


def test_redact_phone(detector):
    result = detector.redact("Call 9876543210 for details.")

    assert result == "Call [REDACTED_PHONE] for details."
    assert "9876543210" not in result


def test_redact_international_phone(detector):
    result = detector.redact("Call +91 9876543210.")

    assert result == "Call [REDACTED_PHONE]."
    assert "+91 9876543210" not in result


def test_redact_multiple_pii_values(detector):
    result = detector.redact(
        "Email test@example.com or call 9876543210."
    )

    assert result == (
        "Email [REDACTED_EMAIL] or call [REDACTED_PHONE]."
    )


def test_redact_text_without_pii(detector):
    text = "Hello, how are you?"

    assert detector.redact(text) == text


def test_redact_non_string_input(detector):
    with pytest.raises(TypeError, match="Input must be a string."):
        detector.redact(123)


@pytest.mark.parametrize(
    "text",
    [
        "Call 9876543210",
        "Mobile: 98765 43210",
        "Phone +91 9876543210",
        "Contact +1 202-555-0147",
        "Reach me at (202) 555-0147",
    ],
)
def test_detect_common_phone_formats(detector, text):
    assert detector.detect(text)["phone"] is True


@pytest.mark.parametrize(
    "text",
    [
        "Order reference 1234567890",
        "Transaction ID 9876543210",
        "Build number 1234567890123456",
        "The year is 20261215",
        "Code 12345",
    ],
)
def test_reject_ambiguous_numeric_identifiers(detector, text):
    assert detector.detect(text)["phone"] is False


def test_detect_phone_when_contact_context_follows_number(detector):
    assert detector.detect("9876543210 is my mobile number")["phone"] is True


def test_redact_formatted_phone(detector):
    text = "Mobile: +91 98765-43210"

    assert detector.redact(text) == "Mobile: [REDACTED_PHONE]"


def test_redact_does_not_change_numeric_identifier(detector):
    text = "Transaction ID 9876543210"

    assert detector.redact(text) == text


def test_redact_multiple_phone_numbers(detector):
    text = "Call 9876543210 or reach me at +1 202-555-0147"

    assert detector.redact(text) == (
        "Call [REDACTED_PHONE] or reach me at [REDACTED_PHONE]"
    )


def test_detect_does_not_return_matched_values(detector):
    result = detector.detect(
        "Email test@example.com or call 9876543210"
    )

    assert result == {"email": True, "phone": True}
    assert "test@example.com" not in str(result)
    assert "9876543210" not in str(result)

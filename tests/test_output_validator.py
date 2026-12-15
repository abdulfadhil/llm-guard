import pytest

from app.security.output_validator import OutputValidator


@pytest.fixture
def validator():
    return OutputValidator(max_length=20)


def test_valid_output(validator):
    result = validator.validate("Hello, user!")
    assert result.is_valid is True


def test_empty_output(validator):
    result = validator.validate("")
    assert result.is_valid is False


def test_whitespace_output(validator):
    result = validator.validate("   ")
    assert result.is_valid is False


def test_non_string_output(validator):
    result = validator.validate(123)
    assert result.is_valid is False


def test_output_exceeds_max_length(validator):
    result = validator.validate("This output is longer than twenty characters")
    assert result.is_valid is False


def test_output_at_max_length():
    validator = OutputValidator(max_length=5)

    result = validator.validate("Hello")

    assert result.is_valid is True


@pytest.mark.parametrize("max_length", [True, False, "10", 10.5, None])
def test_invalid_max_length_type(max_length):
    with pytest.raises(TypeError):
        OutputValidator(max_length=max_length)


@pytest.mark.parametrize("max_length", [0, -1, -10])
def test_invalid_max_length_value(max_length):
    with pytest.raises(ValueError):
        OutputValidator(max_length=max_length)


def test_valid_json_object():
    validator = OutputValidator()

    result = validator.validate_json(
        '{"status": "success", "message": "Completed"}',
        required_fields=["status", "message"],
    )

    assert result.is_valid is True


def test_valid_json_array():
    validator = OutputValidator()

    result = validator.validate_json(
        '[{"id": 1}, {"id": 2}]',
        expected_type="array",
    )

    assert result.is_valid is True


def test_invalid_json_syntax():
    validator = OutputValidator()

    result = validator.validate_json('{"status": success}')

    assert result.is_valid is False


def test_json_wrong_root_type():
    validator = OutputValidator()

    result = validator.validate_json(
        '["item1", "item2"]',
        expected_type="object",
    )

    assert result.is_valid is False


def test_json_missing_required_fields():
    validator = OutputValidator()

    result = validator.validate_json(
        '{"status": "success"}',
        required_fields=["status", "message"],
    )

    assert result.is_valid is False
    assert "message" in result.reasons[0]


def test_json_duplicate_keys():
    validator = OutputValidator()

    result = validator.validate_json(
        '{"status": "success", "status": "failed"}',
    )

    assert result.is_valid is False


def test_json_rejects_nonstandard_constants():
    validator = OutputValidator()

    result = validator.validate_json('{"score": NaN}')

    assert result.is_valid is False


def test_json_exceeds_max_length():
    validator = OutputValidator(max_length=10)

    result = validator.validate_json('{"message": "This is too long"}')

    assert result.is_valid is False


def test_json_invalid_expected_type():
    validator = OutputValidator()

    result = validator.validate_json(
        '{"status": "success"}',
        expected_type="string",
    )

    assert result.is_valid is False


def test_json_required_fields_must_be_strings():
    validator = OutputValidator()

    result = validator.validate_json(
        '{"status": "success"}',
        required_fields=["status", 123],
    )

    assert result.is_valid is False

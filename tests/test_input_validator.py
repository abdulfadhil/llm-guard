import pytest

from app.security.input_validator import InputValidator


@pytest.fixture
def validator():
    return InputValidator(max_length=20)


def test_valid_input(validator):
    result = validator.validate("Hello, AI!")
    assert result.is_valid is True


def test_empty_input(validator):
    result = validator.validate("")
    assert result.is_valid is False


def test_whitespace_input(validator):
    result = validator.validate("   ")
    assert result.is_valid is False


def test_non_string_input(validator):
    result = validator.validate(123)
    assert result.is_valid is False


def test_input_exceeds_max_length(validator):
    result = validator.validate("This input is longer than twenty characters")
    assert result.is_valid is False


def test_input_at_max_length():
    validator = InputValidator(max_length=5)

    result = validator.validate("Hello")

    assert result.is_valid is True


@pytest.mark.parametrize("max_length", [True, False, "10", 10.5, None])
def test_invalid_max_length_type(max_length):
    with pytest.raises(TypeError):
        InputValidator(max_length=max_length)


@pytest.mark.parametrize("max_length", [0, -1, -10])
def test_invalid_max_length_value(max_length):
    with pytest.raises(ValueError):
        InputValidator(max_length=max_length)

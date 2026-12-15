
"""Input validation for LLM Guard."""

from dataclasses import dataclass


@dataclass
class ValidationResult:
    """Store the result of input validation."""

    is_valid: bool
    reason: str


class InputValidator:
    """Validate user input before security analysis."""

    def __init__(self, max_length: int = 5000) -> None:
        if isinstance(max_length, bool) or not isinstance(max_length, int):
            raise TypeError("Maximum length must be an integer.")

        if max_length <= 0:
            raise ValueError("Maximum length must be greater than zero.")

        self.max_length = max_length

    def validate(self, text: str) -> ValidationResult:
        """Check input type, emptiness and maximum length."""

        if not isinstance(text, str):
            return ValidationResult(False, "Input must be a string.")

        if not text.strip():
            return ValidationResult(False, "Input cannot be empty.")

        if len(text) > self.max_length:
            return ValidationResult(
                False,
                f"Input exceeds the {self.max_length}-character limit.",
            )

        return ValidationResult(True, "Input is valid.")

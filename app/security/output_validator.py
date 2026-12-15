"""Output validation for LLM Guard."""

import json
from dataclasses import dataclass
from typing import Any


@dataclass
class OutputValidationResult:
    """Store the result of output validation."""

    is_valid: bool
    reasons: list[str]


class OutputValidator:
    """Validate text and structured JSON output."""

    def __init__(self, max_length: int = 10000) -> None:
        if isinstance(max_length, bool) or not isinstance(max_length, int):
            raise TypeError("Maximum length must be an integer.")

        if max_length <= 0:
            raise ValueError("Maximum length must be greater than zero.")

        self.max_length = max_length

    def validate(self, text: str) -> OutputValidationResult:
        """Check output type, emptiness and maximum length."""

        if not isinstance(text, str):
            return OutputValidationResult(
                False,
                ["Output must be a string."],
            )

        reasons = []

        if not text.strip():
            reasons.append("Output cannot be empty.")

        if len(text) > self.max_length:
            reasons.append(
                f"Output exceeds the {self.max_length}-character limit."
            )

        return OutputValidationResult(
            is_valid=not reasons,
            reasons=reasons,
        )

    def validate_json(
        self,
        text: str,
        expected_type: str = "object",
        required_fields: list[str] | None = None,
    ) -> OutputValidationResult:
        """Validate JSON syntax, root type and required object fields."""

        result = self.validate(text)

        if not result.is_valid:
            return result

        if expected_type not in ("object", "array"):
            return OutputValidationResult(
                False,
                ["Expected type must be 'object' or 'array'."],
            )

        def reject_duplicate_keys(
            pairs: list[tuple[str, Any]],
        ) -> dict[str, Any]:
            parsed: dict[str, Any] = {}

            for key, value in pairs:
                if key in parsed:
                    raise ValueError(f"Duplicate JSON key: {key}")

                parsed[key] = value

            return parsed

        def reject_nonstandard_constant(value: str) -> None:
            raise ValueError(f"Invalid JSON constant: {value}")

        try:
            data = json.loads(
                text,
                object_pairs_hook=reject_duplicate_keys,
                parse_constant=reject_nonstandard_constant,
            )
        except (json.JSONDecodeError, ValueError) as error:
            return OutputValidationResult(
                False,
                [f"Invalid JSON: {error}"],
            )

        if expected_type == "object" and not isinstance(data, dict):
            return OutputValidationResult(
                False,
                ["JSON output must be an object."],
            )

        if expected_type == "array" and not isinstance(data, list):
            return OutputValidationResult(
                False,
                ["JSON output must be an array."],
            )

        if required_fields is not None:
            if not isinstance(data, dict):
                return OutputValidationResult(
                    False,
                    ["Required fields can only be checked on JSON objects."],
                )

            if not all(isinstance(field, str) for field in required_fields):
                return OutputValidationResult(
                    False,
                    ["Required field names must be strings."],
                )

            missing_fields = [
                field for field in required_fields if field not in data
            ]

            if missing_fields:
                return OutputValidationResult(
                    False,
                    [
                        "Missing required fields: "
                        + ", ".join(missing_fields)
                    ],
                )

        return OutputValidationResult(True, [])

"""Heuristic detection and redaction for common PII categories.

Currently supports email addresses and phone-like numbers. This is not a
complete PII scanner or a country-specific phone-number validation library.
"""

import re


class PIIDetector:
    """Detect and redact common email addresses and phone numbers."""

    EMAIL_PATTERN = re.compile(
        r"(?<![\w.+-])[A-Za-z0-9._%+-]+"
        r"@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*"
        r"\.[A-Za-z]{2,}(?![\w.-])"
    )

    PHONE_CANDIDATE_PATTERN = re.compile(
        r"(?<!\w)\+?\d(?:[\d\s().-]*\d)?(?!\w)"
    )

    PHONE_CONTEXT_PATTERN = re.compile(
        r"\b(?:call|phone|mobile|telephone|contact|reach|whatsapp|"
        r"tel|number|dial)\b",
        re.IGNORECASE,
    )

    @classmethod
    def _is_phone_candidate(cls, text: str, match: re.Match[str]) -> bool:
        """Apply conservative heuristics to a phone-like numeric candidate."""
        candidate = match.group(0)
        digits = re.sub(r"\D", "", candidate)

        if not 10 <= len(digits) <= 15:
            return False

        # A contiguous 10-digit number is ambiguous.
        # Require nearby phone-related wording.
        is_contiguous_local_number = (
            len(digits) == 10
            and re.fullmatch(r"\d{10}", candidate) is not None
        )

        if is_contiguous_local_number:
            start = max(0, match.start() - 32)
            end = min(len(text), match.end() + 16)

            if not cls.PHONE_CONTEXT_PATTERN.search(text[start:end]):
                return False

        return True

    @classmethod
    def _phone_matches(cls, text: str) -> list[re.Match[str]]:
        """Return accepted phone-like candidates in the input."""
        return [
            match
            for match in cls.PHONE_CANDIDATE_PATTERN.finditer(text)
            if cls._is_phone_candidate(text, match)
        ]

    def detect(self, text: str) -> dict[str, bool]:
        """Return detected PII categories without exposing matched values."""
        if not isinstance(text, str):
            return {"email": False, "phone": False}

        return {
            "email": bool(self.EMAIL_PATTERN.search(text)),
            "phone": bool(self._phone_matches(text)),
        }

    def redact(self, text: str) -> str:
        """Replace detected email addresses and accepted phone candidates."""
        if not isinstance(text, str):
            raise TypeError("Input must be a string.")

        redacted_text = self.EMAIL_PATTERN.sub(
            "[REDACTED_EMAIL]",
            text,
        )

        # Replace right-to-left to preserve earlier match positions.
        for match in reversed(self._phone_matches(redacted_text)):
            redacted_text = (
                redacted_text[:match.start()]
                + "[REDACTED_PHONE]"
                + redacted_text[match.end():]
            )

        return redacted_text

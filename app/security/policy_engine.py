
"""Security policy engine for input decisions."""

from dataclasses import dataclass


@dataclass
class PolicyResult:
    """Store the security decision and its reasons."""

    decision: str
    reasons: list[str]


class PolicyEngine:
    """Determine whether input should be allowed, flagged, or blocked."""

    ALLOW = "ALLOW"
    FLAG = "FLAG"
    BLOCK = "BLOCK"

    def evaluate(
        self,
        is_valid: bool,
        injection_detected: bool,
        pii_detected: dict[str, bool],
    ) -> PolicyResult:
        """Apply security rules and return the appropriate decision."""

        if not is_valid:
            return PolicyResult(
                decision=self.BLOCK,
                reasons=["Input validation failed."],
            )

        reasons = []

        if injection_detected:
            reasons.append("Potential prompt injection detected.")

        pii_found = any(pii_detected.values())

        if pii_found:
            reasons.append(
                "Potential personally identifiable information detected."
            )

        if injection_detected:
            return PolicyResult(self.BLOCK, reasons)

        if pii_found:
            return PolicyResult(self.FLAG, reasons)

        return PolicyResult(
            self.ALLOW,
            ["No configured security rules triggered."],
        )

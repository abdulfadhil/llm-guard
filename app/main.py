"""Main security pipeline for LLM Guard."""

from app.logging.security_logger import SecurityLogger
from app.security.injection_detector import InjectionDetector
from app.security.input_validator import InputValidator
from app.security.output_validator import OutputValidator
from app.security.pii_detector import PIIDetector
from app.security.policy_engine import PolicyEngine


class LLMGuard:
    """Coordinate security checks for LLM inputs and outputs."""

    def __init__(self, log_file: str = "logs/security.log") -> None:
        self.input_validator = InputValidator()
        self.injection_detector = InjectionDetector()
        self.pii_detector = PIIDetector()
        self.policy_engine = PolicyEngine()
        self.output_validator = OutputValidator()
        self.security_logger = SecurityLogger(log_file)

    def analyze(self, text: str) -> dict[str, object]:
        """Analyze user input and return a security decision."""

        validation = self.input_validator.validate(text)

        injection_analysis = self.injection_detector.analyze(text)

        pii_detected = {
            "email": False,
            "phone": False,
        }
        redacted_input = None

        if validation.is_valid:
            pii_detected = self.pii_detector.detect(text)
            redacted_input = self.pii_detector.redact(text)

        policy = self.policy_engine.evaluate(
            is_valid=validation.is_valid,
            injection_detected=injection_analysis.is_suspicious,
            pii_detected=pii_detected,
        )

        result = {
            "decision": policy.decision,
            "is_valid": validation.is_valid,
            "reason": validation.reason,
            "injection_detected": injection_analysis.is_suspicious,
            "injection_details": injection_analysis.to_dict(),
            "pii_detected": pii_detected,
            "redacted_input": redacted_input,
            "policy_reasons": policy.reasons,
        }

        self.security_logger.log_event(result)

        return result

    def validate_output(self, text: str) -> dict[str, object]:
        """Validate basic constraints on generated text."""

        validation = self.output_validator.validate(text)

        return {
            "is_valid": validation.is_valid,
            "reasons": validation.reasons,
        }


    def validate_json_output(
        self,
        text: str,
        expected_type: str = "object",
        required_fields: list[str] | None = None,
    ) -> dict[str, object]:
        """Validate structured JSON output."""

        validation = self.output_validator.validate_json(
            text,
            expected_type=expected_type,
            required_fields=required_fields,
        )

        return {
            "is_valid": validation.is_valid,
            "reasons": validation.reasons,
        }

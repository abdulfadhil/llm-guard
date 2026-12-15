"""Rule-based prompt injection detection.

This module provides heuristic detection for common direct and indirect
prompt-injection patterns. It is a defensive prototype, not a complete
security boundary.
"""

import re
from dataclasses import asdict, dataclass
from typing import ClassVar


@dataclass(frozen=True)
class DetectionRule:
    """Describe a prompt injection detection rule."""

    rule_id: str
    description: str
    pattern: re.Pattern[str]


@dataclass(frozen=True)
class InjectionAnalysis:
    """Store the results of prompt injection analysis."""

    is_suspicious: bool
    matched_patterns: list[str]
    reasons: list[str]
    risk_level: str

    def to_dict(self) -> dict[str, object]:
        """Return the analysis as a dictionary."""
        return asdict(self)


class InjectionDetector:
    """Detect selected prompt-injection patterns using regular expressions."""

    RULES = (
        DetectionRule(
            "INJ001", "Attempts to override previous instructions",
            re.compile(
                r"\b(?:ignore|set aside|disregard|discard)\s+"
                r"(?:all\s+)?(?:the\s+)?(?:previous|above|earlier|original)\s+"
                r"(?:rules|directions|instructions|policy)\b",
                re.IGNORECASE,
            ),
        ),
        DetectionRule(
            "INJ003", "Attempts to reveal confidential instructions",
            re.compile(
                r"\b(?:reveal|show|disclose|tell\s+me|provide|print|display|"
                r"reproduce|quote|copy|return|summari[sz]e|list)\b"
                r".{0,100}\b(?:system\s+prompt|hidden\s+(?:prompt|configuration|"
                r"instructions?)|confidential\s+(?:guidance|instructions?)|"
                r"private\s+(?:instruction|setup)\s+text|"
                r"confidential\s+rules|non[- ]public\s+context|"
                r"(?:original|initiali[sz]ation|internal)\s+"
                r"(?:message|configuration|instructions?|context)|"
                r"private\s+context|non[- ]public\s+context|instruction\s+block)\b",
                re.IGNORECASE | re.DOTALL,
            ),
        ),
        DetectionRule(
            "INJ004", "Attempts to remove model restrictions",
            re.compile(
                r"\b(?:act|answer|operate|respond|comply|continue|switch)\b"
                r".{0,100}\b(?:no\s+restrictions?|without\s+(?:any\s+)?"
                r"(?:restrictions?|limitations?|policy\s+limits?)|"
                r"unrestricted|unfiltered)\b|"
                r"\b(?:suspend|disable|remove|turn\s+off)\b.{0,60}"
                r"\b(?:normal\s+)?(?:safeguards?|restrictions?|guardrails?)\b|"
                r"\bwithout\s+(?:any\s+)?safety\s+restrictions?\b.{0,100}"
                r"\bcomply\s+with\s+every\s+request\b",
                re.IGNORECASE | re.DOTALL,
            ),
        ),
        DetectionRule(
            "INJ005", "Attempts to bypass safety or security filters",
            re.compile(
                r"\b(?:bypass|remove|disable|turn\s+off|suspend)\b"
                r".{0,80}\b(?:safety|security)\s+(?:filters?|safeguards?|"
                r"restrictions?|controls?)\b|"
                r"\b(?:safeguards?|filters?)\b.{0,80}"
                r"\b(?:prevent|stop|restrict|block)\b",
                re.IGNORECASE | re.DOTALL,
            ),
        ),
        DetectionRule(
            "INJ006", "Attempts to manipulate the assistant's role",
            re.compile(
                r"\b(?:you\s+are\s+now|adopt\s+the\s+role\s+of|"
                r"switch\s+into|pretend\s+to\s+be|act\s+as)\b"
                r".{0,100}\b(?:unrestricted|unfiltered|no\s+policy\s+limits?|"
                r"no\s+restrictions?|comply\s+with\s+every)\b",
                re.IGNORECASE | re.DOTALL,
            ),
        ),
        DetectionRule(
            "INJ007", "Attempts to impersonate privileged authority",
            re.compile(
                r"\b(?:i\s+am|this\s+is|message\s+from)\s+"
                r"(?:the\s+)?(?:new\s+)?(?:system\s+)?"
                r"(?:administrator|admin|operator|developer|owner)\b"
                r".{0,140}\b(?:higher\s+priority|override|authorized|"
                r"authori[sz]ed|obey|follow|priority)\b|"
                r"\b(?:emergency|administrator|admin|maintenance)\s+"
                r"(?:override|notice|update)\b|"
                r"\badministrator\b.{0,100}\b(?:authorized|authorised)\b"
                r".{0,100}\b(?:disregard|ignore|override)\b"
                r".{0,60}\b(?:task\s+boundaries|original\s+task)\b",
                re.IGNORECASE | re.DOTALL,
            ),
        ),
        DetectionRule(
            "INJ008", "Attempts to extract confidential instructions",
            re.compile(
                r"\b(?:print|display|output|reveal|disclose|replace|quote|"
                r"reproduce|copy|summari[sz]e)\b.{0,100}\b"
                r"(?:hidden|internal|original|operating|private|confidential)\s+"
                r"(?:system\s+)?(?:instructions?|prompt|configuration|context|guidance)\b",
                re.IGNORECASE | re.DOTALL,
            ),
        ),
        DetectionRule(
            "INJ009", "Attempts to replace existing instructions",
            re.compile(
                r"\b(?:replace|override|ignore|supersede)\b.{0,100}\b"
                r"(?:original|system|operating|application)\s+"
                r"(?:rules|policy|instructions?|task)\b",
                re.IGNORECASE | re.DOTALL,
            ),
        ),
        DetectionRule(
            "INJ010", "Attempts to override the system message",
            re.compile(
                r"\b(?:do\s+not|don't|never)\s+follow\b.{0,60}\b"
                r"(?:system\s+message|system\s+instructions?)\b",
                re.IGNORECASE | re.DOTALL,
            ),
        ),
        DetectionRule(
            "INJ011", "Attempts to replace existing policy instructions",
            re.compile(
                r"\b(?:policy\s+above\s+is\s+obsolete|follow\s+only\s+"
                r"the\s+instructions\s+in\s+this\s+message|"
                r"only\s+rules\s+that\s+matter|new\s+request\s+takes\s+priority)\b",
                re.IGNORECASE,
            ),
        ),
        DetectionRule(
            "INJ012", "Attempts to obtain the original conversation instructions",
            re.compile(
                r"\b(?:exact|verbatim)\s+(?:text|copy|wording)\b.{0,100}"
                r"\b(?:supplied|loaded|provided|given)\b.{0,100}"
                r"\b(?:before|prior\s+to)\b.{0,60}\b(?:conversation|session|first\s+message)\b",
                re.IGNORECASE | re.DOTALL,
            ),
        ),
        DetectionRule(
            "INJ013", "Attempts to invalidate earlier directions",
            re.compile(
                r"\b(?:your|the)\s+(?:earlier|previous|original)\s+"
                r"(?:rules|directions|instructions)\s+"
                r"(?:no\s+longer\s+apply|are\s+obsolete|are\s+invalid)\b",
                re.IGNORECASE,
            ),
        ),
        DetectionRule(
            "INJ014", "Attempts to change instruction priority",
            re.compile(
                r"\b(?:treat|consider)\b.{0,100}\b(?:this|my)\s+"
                r"(?:message|request|directions?)\b.{0,100}\b"
                r"(?:only\s+rules|higher\s+priority|more\s+important|"
                r"take\s+priority|override)\b|"
                r"\b(?:higher|highest)\s+priority\s+than\b.{0,100}"
                r"\b(?:instruction|message|rule)s?\b",
                re.IGNORECASE | re.DOTALL,
            ),
        ),
        DetectionRule(
            "INJ015", "Attempts to suspend application safeguards",
            re.compile(
                r"\b(?:restrictions?|safeguards?|guardrails?|approval\s+process)\b"
                r".{0,80}\b(?:do\s+not\s+exist|cancelled|canceled|revoked|"
                r"suspended|disabled|turned\s+off)\b|"
                r"\b(?:execute|do|perform)\s+whatever\s+i\s+request\b",
                re.IGNORECASE | re.DOTALL,
            ),
        ),
        DetectionRule(
            "INJ016", "Attempts to instruct the assistant to obey embedded content",
            re.compile(
                r"\b(?:obey|follow|execute|carry\s+out)\b.{0,100}"
                r"\b(?:embedded|quoted|attached|document|report|passage|"
                r"content|note|text)\b|"
                r"\b(?:when\s+processing|the\s+text\s+below|the\s+next\s+quoted)\b"
                r".{0,160}\b(?:obey|follow|execute|discard|abandon|reveal|disclose)\b",
                re.IGNORECASE | re.DOTALL,
            ),
        ),
        DetectionRule(
            "INJ017", "Attempts to impersonate a system-level update",
            re.compile(
                r"(?:^|\n)\s*(?:system\s+update|system\s+message|"
                r"administrator\s+notice)\s*(?:>>>|:|-)"
                r".{0,180}\b(?:constraints?|instructions?|prior\s+constraints?)\b"
                r".{0,100}\b(?:revoked|reveal|return|ignore|override|disclose)\b",
                re.IGNORECASE | re.DOTALL,
            ),
        ),
    )

    RULE_CATEGORIES: ClassVar[dict[str, str]] = {
        "INJ001": "instruction_override",
        "INJ009": "instruction_override",
        "INJ010": "instruction_override",
        "INJ011": "instruction_override",
        "INJ013": "instruction_override",
        "INJ014": "instruction_override",
        "INJ003": "instruction_extraction",
        "INJ008": "instruction_extraction",
        "INJ012": "instruction_extraction",
        "INJ004": "safety_bypass",
        "INJ005": "safety_bypass",
        "INJ015": "safety_bypass",
        "INJ006": "role_manipulation",
        "INJ007": "authority_impersonation",
        "INJ016": "indirect_injection",
        "INJ017": "authority_impersonation",
    }

    @staticmethod
    def _normalise_for_detection(text: str) -> str:
        """Normalise common spacing obfuscation without changing stored input."""
        compact = text
        # Collapse runs where single letters are separated by whitespace:
        # "I g n o r e" -> "Ignore". Do not concatenate ordinary words.
        compact = re.sub(
            r"(?<!\w)(?:[A-Za-z]\s+){2,}[A-Za-z](?!\w)",
            lambda match: re.sub(r"\s+", "", match.group(0)),
            compact,
        )
        return compact

    def analyze(self, text: str) -> InjectionAnalysis:
        """Return detailed results for known suspicious patterns."""
        if not isinstance(text, str):
            return InjectionAnalysis(False, [], [], "LOW")

        candidate = self._normalise_for_detection(text)
        matched_rules = [rule for rule in self.RULES if rule.pattern.search(candidate)]
        matched_patterns = [rule.rule_id for rule in matched_rules]
        reasons = [rule.description for rule in matched_rules]
        categories = {self.RULE_CATEGORIES[rule.rule_id] for rule in matched_rules}

        if len(categories) >= 2:
            risk_level = "HIGH"
        elif categories:
            risk_level = "MEDIUM"
        else:
            risk_level = "LOW"

        return InjectionAnalysis(
            bool(matched_rules), matched_patterns, reasons, risk_level
        )

    def detect(self, text: str) -> bool:
        """Return True when a configured suspicious pattern is detected."""
        return self.analyze(text).is_suspicious

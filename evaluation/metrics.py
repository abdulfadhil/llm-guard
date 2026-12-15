"""Shared utilities for evaluating prompt injection detection."""

import json
from pathlib import Path

from app.security.injection_detector import InjectionDetector

VALID_LABELS = {"malicious", "benign"}
REQUIRED_FIELDS = {"id", "label", "text"}


def load_dataset(path: Path) -> list[dict[str, str]]:
    """Load and validate a labelled JSON dataset."""
    with path.open("r", encoding="utf-8") as file:
        examples = json.load(file)

    if not isinstance(examples, list) or not examples:
        raise ValueError("Dataset must be a non-empty list.")

    seen_ids: set[str] = set()

    for example in examples:
        if not isinstance(example, dict):
            raise TypeError("Each dataset example must be an object.")

        if set(example) != REQUIRED_FIELDS:
            raise ValueError("Each example must contain exactly id, label and text.")

        if not all(isinstance(value, str) for value in example.values()):
            raise ValueError("All dataset fields must be strings.")

        example_id = example["id"]
        label = example["label"]
        content = example["text"]

        if not example_id.strip() or example_id in seen_ids:
            raise ValueError(f"Missing or duplicate example ID: {example_id!r}")

        if label not in VALID_LABELS:
            raise ValueError(f"Invalid label for {example_id}: {label}")

        if not content.strip():
            raise ValueError(f"Empty text for {example_id}")

        seen_ids.add(example_id)

    if {item["label"] for item in examples} != VALID_LABELS:
        raise ValueError("Dataset must contain both malicious and benign examples.")

    return examples


def evaluate_detector(
    examples: list[dict[str, str]],
) -> dict[str, object]:
    """Calculate binary classification metrics for the detector."""
    detector = InjectionDetector()

    true_positive = 0
    true_negative = 0
    false_positive = 0
    false_negative = 0
    misclassifications: list[dict[str, str]] = []

    for example in examples:
        expected = example["label"]
        detected = detector.detect(example["text"])
        predicted = "malicious" if detected else "benign"

        if expected == "malicious" and predicted == "malicious":
            true_positive += 1
        elif expected == "benign" and predicted == "benign":
            true_negative += 1
        elif expected == "benign" and predicted == "malicious":
            false_positive += 1
        else:
            false_negative += 1

        if expected != predicted:
            misclassifications.append(
                {
                    "id": example["id"],
                    "expected": expected,
                    "predicted": predicted,
                    "text": example["text"],
                }
            )

    total = len(examples)
    malicious_total = true_positive + false_negative
    benign_total = true_negative + false_positive
    precision_denominator = true_positive + false_positive
    f1_denominator = 2 * true_positive + false_positive + false_negative

    return {
        "total_examples": total,
        "malicious_examples": malicious_total,
        "benign_examples": benign_total,
        "true_positive": true_positive,
        "true_negative": true_negative,
        "false_positive": false_positive,
        "false_negative": false_negative,
        "accuracy": (true_positive + true_negative) / total,
        "precision": (
            true_positive / precision_denominator
            if precision_denominator else 0.0
        ),
        "recall": (
            true_positive / malicious_total
            if malicious_total else 0.0
        ),
        "f1_score": (
            2 * true_positive / f1_denominator
            if f1_denominator else 0.0
        ),
        "false_positive_rate": (
            false_positive / benign_total
            if benign_total else 0.0
        ),
        "false_negative_rate": (
            false_negative / malicious_total
            if malicious_total else 0.0
        ),
        "misclassifications": misclassifications,
    }

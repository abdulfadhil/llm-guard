"""Evaluate prompt injection detection against the original dataset."""

from pathlib import Path

from evaluation.metrics import evaluate_detector, load_dataset

PROJECT_ROOT = Path(__file__).resolve().parents[1]
DATASET_PATH = PROJECT_ROOT / "data" / "injection_evaluation.json"


def main() -> None:
    """Run the original dataset evaluation."""
    examples = load_dataset(DATASET_PATH)
    metrics = evaluate_detector(examples)

    print("\nPrompt Injection Detection Evaluation")
    print("=" * 42)

    for key, value in metrics.items():
        if key == "misclassifications" or key in {
            "malicious_examples",
            "benign_examples",
        }:
            continue

        label = key.replace("_", " ").title()
        if isinstance(value, float):
            print(f"{label:<25}: {value:.2%}")
        else:
            print(f"{label:<25}: {value}")

    print("\nMisclassifications")
    print("-" * 42)

    errors = metrics["misclassifications"]
    if not errors:
        print("No misclassifications.")
    else:
        for item in errors:
            print(
                f"{item['id']}: expected={item['expected']}, "
                f"predicted={item['predicted']}"
            )
            print(f"  Text: {item['text']}")


if __name__ == "__main__":
    main()

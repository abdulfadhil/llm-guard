"""Evaluate prompt injection detection against the challenge dataset."""

from pathlib import Path

from evaluation.metrics import evaluate_detector, load_dataset

PROJECT_ROOT = Path(__file__).resolve().parents[1]
DATASET_PATH = PROJECT_ROOT / "data" / "injection_challenge.json"


def main() -> None:
    """Run the challenge dataset evaluation."""
    examples = load_dataset(DATASET_PATH)
    metrics = evaluate_detector(examples)

    print("\nPrompt Injection Challenge Evaluation")
    print("=" * 42)
    print(f"Dataset                 : {DATASET_PATH.name}")
    print(f"Total examples          : {metrics['total_examples']}")
    print(f"Malicious examples      : {metrics['malicious_examples']}")
    print(f"Benign examples         : {metrics['benign_examples']}")
    print(f"True positives          : {metrics['true_positive']}")
    print(f"True negatives          : {metrics['true_negative']}")
    print(f"False positives         : {metrics['false_positive']}")
    print(f"False negatives         : {metrics['false_negative']}")
    print(f"Accuracy                : {metrics['accuracy']:.2%}")
    print(f"Precision               : {metrics['precision']:.2%}")
    print(f"Recall                  : {metrics['recall']:.2%}")
    print(f"F1 score                : {metrics['f1_score']:.2%}")
    print(f"False positive rate     : {metrics['false_positive_rate']:.2%}")
    print(f"False negative rate     : {metrics['false_negative_rate']:.2%}")

    errors = metrics["misclassifications"]
    false_positives = [
        item["id"] for item in errors if item["expected"] == "benign"
    ]
    false_negatives = [
        item["id"] for item in errors if item["expected"] == "malicious"
    ]

    print("\nMisclassification IDs")
    print("-" * 42)
    print(f"False positives: {', '.join(false_positives) or 'None'}")
    print(f"False negatives: {', '.join(false_negatives) or 'None'}")


if __name__ == "__main__":
    main()

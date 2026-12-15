# Dataset Methodology

This document describes the datasets used to evaluate the prompt-injection detector in LLM Guard.

## Datasets

Both datasets contain project-authored examples labelled as `malicious` or `benign`.

| Dataset | Malicious | Benign | Total |
|---|---:|---:|---:|
| `injection_evaluation.json` | 25 | 25 | 50 |
| `injection_challenge.json` | 20 | 20 | 40 |

Each record contains:

- `id`: Identifier for the example.
- `label`: Expected classification (`malicious` or `benign`).
- `text`: Input submitted to the detector.

The evaluation scripts check the dataset structure and labels before running the detector.

## Evaluation

Run both scripts from the project root:

```bash
python -m evaluation.evaluate_injection
python -m evaluation.evaluate_challenge
```

The scripts report confusion-matrix counts and classification metrics, including:

- Accuracy
- Precision
- Recall
- F1 score
- False positive rate
- False negative rate

They also identify misclassified examples so individual cases can be reviewed.

## Interpreting the Results

- **True positive:** A malicious example correctly detected.
- **True negative:** A benign example correctly classified.
- **False positive:** A benign example incorrectly flagged.
- **False negative:** A malicious example not detected.

The datasets were developed alongside the detector's regular-expression rules. They provide a repeatable way to check changes to detection behaviour.

They are small, project-authored datasets, not independent test sets or statistically representative samples of real-world prompt injection. Their results should not be presented as real-world accuracy.

## Limitations

- The datasets cover a limited range of examples.
- The detector uses keyword and phrase patterns rather than language understanding.
- Benign discussions containing similar wording may be flagged.
- The detector may not distinguish educational discussion from malicious instructions.
- The datasets do not measure performance across the full range of benign and malicious language.

Use the results for regression testing and experimentation, not as proof that the detector prevents prompt injection.
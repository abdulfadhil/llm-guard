# LLM Guard

A Python-based prototype for testing input validation, prompt-injection detection, PII handling, and output validation.

## Overview

LLM applications can receive suspicious instructions and personal information through user input. LLM Guard demonstrates a local approach to checking input and validating output.

It combines input validation, rule-based prompt-injection detection, PII detection and redaction, policy decisions, output validation, and security logging. A Streamlit dashboard provides an interface for testing these features.

This is a local prototype. It does not connect to an LLM API or act as a production security gateway.

## Features

- **Input validation:** Checks input type, empty values, and maximum length.
- **Prompt-injection detection:** Uses regular-expression patterns to identify selected suspicious instructions.
- **PII detection and redaction:** Identifies common email addresses and selected phone-number formats.
- **Policy decisions:** Returns `ALLOW`, `FLAG`, or `BLOCK` based on configured rules.
- **Output validation:** Checks text length and basic JSON structure, including root type and required fields.
- **Security logging:** Records decision metadata without storing submitted text or detected PII values.
- **Evaluation:** Includes two project-authored datasets for testing detector behaviour.

## Tech Stack

| Technology | Purpose |
|---|---|
| Python | Application logic |
| Streamlit | Interactive dashboard |
| Regex | Pattern matching for input detection |
| JSON | Storing datasets and validating output |

## Project Structure

```text
llm-guard/
├── .github/
│   └── workflows/
├── app/
│   ├── logging/
│   └── security/
├── dashboard/
├── data/
├── docs/
├── evaluation/
├── screenshots/
├── tests/
├── .gitignore
├── LICENSE
├── README.md
├── requirements.txt
└── requirements-dev.txt
```

## Screenshots

### Dashboard

![LLM Guard dashboard](screenshots/dashboard-overview.png)

### Prompt-injection detection

![Prompt-injection detection](screenshots/prompt-injection-detection.png)

### PII detection and redaction

![PII detection and redaction](screenshots/pii-detection-redaction.png)

## Setup and Run

### Requirements

- Python 3.13
- pip

### 1. Create a virtual environment

```bash
python -m venv .venv
```

Activate on Windows PowerShell:

```powershell
.venv\Scripts\Activate.ps1
```

Activate on macOS or Linux:

```bash
source .venv/bin/activate
```

### 2. Install dependencies

```bash
python -m pip install -r requirements.txt
```

### 3. Start the dashboard

```bash
python -m streamlit run dashboard/dashboard.py
```

Open the local URL displayed in the terminal, normally `http://localhost:8501`.

## Tests and Evaluation

### Run the automated tests

```bash
python -m pytest -q
```

### Run the evaluation scripts

```bash
python -m evaluation.evaluate_injection
python -m evaluation.evaluate_challenge
```

### Evaluation Results

The detector was evaluated using two small, project-authored datasets.

| Metric | Evaluation Dataset | Challenge Dataset |
|---|---:|---:|
| Examples | 50 | 40 |
| Accuracy | 90.00% | 95.00% |
| Precision | 83.33% | 90.91% |
| Recall | 100.00% | 100.00% |
| F1 Score | 90.91% | 95.24% |
| False Positives | 5 | 2 |
| False Negatives | 0 | 0 |

These datasets are intended for repeatable testing and regression checks. They are not independent benchmarks or measures of real-world detection accuracy.

The false positives include benign educational and research text containing suspicious phrases. This reflects a limitation of the current pattern-based approach.

For more information, see [Dataset Methodology](docs/dataset-methodology.md).

## Limitations

- Prompt-injection detection relies on configured patterns and may miss unfamiliar attacks.
- Benign text may be flagged when it contains similar wording.
- PII detection supports selected email and phone-number formats, not every type of personal information.
- Policy decisions follow fixed rules rather than understanding context or intent.
- Output validation checks format and structure, not factual accuracy or content safety.
- The project has no live LLM API integration.

## License

This project is licensed under the MIT License. See [LICENSE](LICENSE) for details.

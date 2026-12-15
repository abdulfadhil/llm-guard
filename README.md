# LLM Guard

A Python project for testing input validation, prompt-injection detection, PII handling, and output validation in LLM applications.

## The Problem

LLM applications can receive suspicious instructions and personal information through user input. They also need to check whether generated outputs follow the expected format.

Without proper checks, applications may process invalid input, expose sensitive information, or accept unexpected output.

## The Solution

LLM Guard uses Python-based validation and rule-based detection to inspect user input, identify selected security risks, and apply policy decisions. It also checks generated text and JSON output.

A Streamlit dashboard provides a local interface for testing these features.

The project is a local prototype. It does not connect to an LLM API or act as a production security gateway.

## Key Features

- **Input Validation:** Checks input types, empty values, and maximum length.
- **Prompt-Injection Detection:** Uses regular-expression patterns to identify selected suspicious instructions.
- **PII Detection and Redaction:** Identifies common email addresses and selected phone-number formats.
- **Policy Engine:** Applies `ALLOW`, `FLAG`, or `BLOCK` decisions based on configured rules.
- **Output Validation:** Checks text length and JSON structure, including root type and required fields.
- **Security Logging:** Records decision metadata without storing submitted text or detected PII values.
- **Evaluation:** Includes two project-authored datasets for testing detector behaviour.

## Tech Stack

| Technology | Purpose |
|---|---|
| Python | Application logic |
| Streamlit | Interactive dashboard |
| Regular Expressions | Pattern-based detection |
| JSON | Evaluation datasets and output validation |

## How It Works

1. The user submits text through the dashboard.
2. The application validates the input.
3. Security checks look for selected prompt-injection patterns and personal information.
4. The policy engine returns an `ALLOW`, `FLAG`, or `BLOCK` decision.
5. Detected PII can be redacted.
6. Output validation checks text and JSON structure.
7. Security logs record the decision metadata.

## Screenshots

### Dashboard

![LLM Guard dashboard](screenshots/dashboard-overview.png)

### Prompt-Injection Detection

![Prompt-injection detection](screenshots/prompt-injection-detection.png)

### PII Detection and Redaction

![PII detection and redaction](screenshots/pii-detection-redaction.png)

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
├── .gitattributes
├── .gitignore
├── LICENSE
├── README.md
├── requirements.txt
└── requirements-dev.txt
```

## Getting Started

### Requirements

- Python 3.13
- pip
- Git

### 1. Clone the repository

```bash
git clone https://github.com/abdulfadhil/llm-guard.git
cd llm-guard
```

### 2. Create a virtual environment

```bash
python -m venv .venv
```

Activate it on Windows PowerShell:

```powershell
.venv\Scripts\Activate.ps1
```

On macOS or Linux:

```bash
source .venv/bin/activate
```

### 3. Install dependencies

```bash
python -m pip install -r requirements.txt
```

### 4. Run the dashboard

```bash
python -m streamlit run dashboard/dashboard.py
```

Open the local URL displayed in the terminal, normally `http://localhost:8501`.

## Testing and Evaluation

### Run the tests

```bash
python -m pytest -q
```

### Run the evaluation scripts

```bash
python -m evaluation.evaluate_injection
python -m evaluation.evaluate_challenge
```

### Evaluation Results

The detector was tested using two small, project-authored datasets.

| Metric | Evaluation Dataset | Challenge Dataset |
|---|---:|---:|
| Examples | 50 | 40 |
| Accuracy | 90.00% | 95.00% |
| Precision | 83.33% | 90.91% |
| Recall | 100.00% | 100.00% |
| F1 Score | 90.91% | 95.24% |
| False Positives | 5 | 2 |
| False Negatives | 0 | 0 |

These results describe performance on the included datasets. They are not independent benchmarks or measures of real-world detection accuracy.

See [Dataset Methodology](docs/dataset-methodology.md) for details.

## Limitations

- Detection relies on configured patterns and may miss unfamiliar attacks.
- Benign text may be flagged when it contains similar phrases.
- PII detection supports selected email and phone-number formats.
- Policy decisions follow fixed rules rather than understanding context or intent.
- Output validation checks format and structure, not factual accuracy or content safety.
- The project does not connect to a live LLM API.

## License

This project is licensed under the MIT License. See [LICENSE](LICENSE) for details.
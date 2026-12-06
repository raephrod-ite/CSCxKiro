# 🛡️ RestoreSafe

RestoreSafe — a recovery decision engine that finds the signal in the noise: the 3 poisoned backups hidden among 500 that report success.

## Theme

Signal in the Noise

- The Noise: 500 successful backups.
- The Signal: 3 poisoned backups.
- The Mission: Identify the safest available recovery point.

## Features

- Ransomware incident timeline correlation
- Compromised backup detection
- AWS malware scanning coverage gap analysis
- Interactive backup timeline visualization
- Safe restore point identification
- Resource-specific recovery recommendations
- Recovery plan CSV export

## Project Structure

```text
RestoreSafe/
├── generate_data.py
├── requirements.txt
├── app.py
├── README.md
└── backups.csv
```

backups.csv is automatically generated.

## Installation

```bash
pip install -r requirements.txt
```

## Run

```bash
python generate_data.py && streamlit run app.py
```

## Technology Stack

- Python
- Streamlit
- Pandas
- Plotly

## Recovery Decision Logic

A backup is considered a safe recovery candidate when:

1. Its simulated malware validation result is CLEAN.
2. Its restore test result is PASS.
3. It was created before the attacker entered the environment.

Backups with suspicious or infected results are flagged.
Backups created during attacker dwell time require additional validation.

## Demo Configuration

- Total backups: 500
- Flagged compromised backups: 3
- Resource types: 5
- Individual resources: 6
- Attacker entry: February 14, 2024, 03:17 UTC
- Ransomware detonation: March 1, 2024, 14:02 UTC

The 40% probability creates a candidate pool from which exactly
three poisoned backups are selected to match the hackathon theme.

Safety metrics remain hidden until the analysis button is clicked.
Timestamps are normalized to UTC for consistent comparisons.

The restore point represents the latest eligible pre-intrusion
backup, minimizing unnecessary data loss.

## Limitations

This is a synthetic proof of concept, not a live AWS integration.

Malware validation and restore test results are simulated.
Unsupported AWS resources require independent validation.
Successful restore tests alone do not prove malware absence.
Production recovery requires forensic and application-level validation.

## AWS Reference

https://docs.aws.amazon.com/guardduty/latest/ug/malware-protection-backup.html

## Pitch

"AWS tells you if the backup succeeded. We tell you if it's safe to restore from — across every resource type, correlated with the incident timeline."
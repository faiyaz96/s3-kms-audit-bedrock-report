# S3 KMS Audit + Bedrock Report

Generate an executive report about S3 buckets that do not use default SSE-KMS using Amazon Bedrock (Claude 3 Haiku) from a CSV.

## Structure
- `audit_s3.py` – scans your account and writes `s3_kms_audit.csv`
- `s3_kms_report.py` – reads the CSV and asks Bedrock Claude for an executive summary + remediation plan
- `examples/s3_kms_audit.example.csv` – sample input
- `requirements.txt`

## Usage
```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt

# 1) Generate CSV
python audit_s3.py   # outputs s3_kms_audit.csv

# 2) Generate report via Bedrock
export AWS_REGION=eu-west-2
export AWS_BEDROCK_REGION=eu-west-2
python s3_kms_report.py
```

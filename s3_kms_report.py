# file: summarize_s3_kms.py
import os, csv, json, boto3, sys
from textwrap import shorten
from botocore.exceptions import ClientError

MODEL_ID = "anthropic.claude-3-haiku-20240307-v1:0"

AWS_REGION     = os.getenv("AWS_REGION", "eu-west-2")      # your general region
BEDROCK_REGION = os.getenv("AWS_BEDROCK_REGION", "eu-west-2")  # Bedrock region you want

def load_rows(path="s3_kms_audit.csv"):
    with open(path, newline="") as f:
        return list(csv.DictReader(f))

def build_context(rows, max_items=100):
    not_kms = [r for r in rows if r.get("uses_kms") != "YES"]
    lines = []
    for r in not_kms[:max_items]:
        line = f"{r['bucket']} | {r['region']} | enc={r['default_encryption']} | note={r.get('note','')}"
        lines.append(shorten(line, width=200, placeholder="…"))
    return not_kms, "\n".join(lines)

def ensure_model_available(model_id: str):
    """
    Check if the model is listed in this account+region.
    Uses Bedrock control-plane, NOT bedrock-runtime.
    """
    bedrock_ctl = boto3.client("bedrock", region_name=BEDROCK_REGION)
    try:
        resp = bedrock_ctl.list_foundation_models()
        ids = {m["modelId"] for m in resp.get("modelSummaries", [])}
        return model_id in ids
    except ClientError as e:
        # If listing is denied by org policy, skip the check and let invoke tell us.
        if e.response["Error"]["Code"] in ("AccessDeniedException",):
            return None
        raise

def ask_claude(summary_context: str) -> str:
    # runtime client for inference
    bedrock_rt = boto3.client("bedrock-runtime", region_name=BEDROCK_REGION)

    available = ensure_model_available(MODEL_ID)
    if available is False:
        raise SystemExit(
            f"Model '{MODEL_ID}' not visible in region '{BEDROCK_REGION}'. "
            "Enable it in Amazon Bedrock → Model access for this account/region."
        )

    system_prompt = ("You are a cloud security analyst. Write a crisp executive summary for management, "
                     "then clear remediation steps. Use UK English, be concise and action-oriented.")
    user_prompt = f"""
Data: Buckets NOT using SSE-KMS (aws:kms) by default
---
{summary_context}

Task:
1) Executive summary (2–4 bullet points) with business risk.
2) Top 5 highest-risk items and why (include region + bucket).
3) Remediation plan: specific steps (console + Terraform/policy), quick wins in 48h.
4) Include a generic S3 bucket policy that enforces SSE-KMS (placeholder KMS key ARN).
"""

    body = {
        "anthropic_version": "bedrock-2023-05-31",
        "system": system_prompt,                  # system at top-level
        "messages": [                             # roles must be user/assistant only
            {"role": "user", "content": [{"type": "text", "text": user_prompt}]}
        ],
        "max_tokens": 800,
        "temperature": 0.2
    }

    try:
        resp = bedrock_rt.invoke_model(
            modelId=MODEL_ID,
            body=json.dumps(body),
            contentType="application/json",
            accept="application/json"
        )
    except ClientError as e:
        code = e.response["Error"]["Code"]
        if code == "AccessDeniedException":
            raise SystemExit(
                f"AccessDenied: '{MODEL_ID}' isn’t enabled for Bedrock in '{BEDROCK_REGION}'. "
                "Go to Amazon Bedrock → Model access (eu-west-2) and enable the Anthropic model."
            )
        raise

    out = json.loads(resp["body"].read())
    parts = [c.get("text", "") for c in out.get("content", []) if c.get("type") == "text"]
    return "\n".join(parts).strip()

if __name__ == "__main__":
    print(f"Using AWS_REGION={AWS_REGION}, BEDROCK_REGION={BEDROCK_REGION}, MODEL_ID={MODEL_ID}")

    rows = load_rows("s3_kms_audit.csv")
    not_kms, context = build_context(rows)
    if not not_kms:
        print("All buckets already use SSE-KMS by default. ✅")
        sys.exit(0)

    report = ask_claude(context)
    print("\n===== MANAGEMENT REPORT =====\n")
    print(report)

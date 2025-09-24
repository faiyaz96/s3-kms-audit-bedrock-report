#!/usr/bin/env python3
import os, csv, sys, json
import boto3
from botocore.exceptions import ClientError

def get_bucket_region(s3_client, bucket):
    try:
        r = s3_client.get_bucket_location(Bucket=bucket)
        loc = r.get("LocationConstraint")
        # Classic quirk: None or '' means us-east-1
        return loc or "eu-west-2"
    except ClientError as e:
        return f"ERROR:{e.response['Error']['Code']}"

def get_bucket_encryption(s3_client, bucket):
    """Return (algo, kms_key_arn, bucket_key_enabled, note)."""
    try:
        r = s3_client.get_bucket_encryption(Bucket=bucket)
        rules = r["ServerSideEncryptionConfiguration"]["Rules"]
        rule = rules[0]["ApplyServerSideEncryptionByDefault"]
        algo = rule.get("SSEAlgorithm")
        kms_key = rule.get("KMSMasterKeyID") or rule.get("KMSMasterKeyId")
        bucket_key_enabled = rules[0].get("BucketKeyEnabled", False)
        return algo, kms_key, bucket_key_enabled, ""
    except ClientError as e:
        code = e.response["Error"]["Code"]
        if code in ("ServerSideEncryptionConfigurationNotFoundError", "NoSuchBucketEncryption"):
            return None, None, False, "No default encryption"
        elif code in ("AccessDenied", "AllAccessDisabled"):
            return None, None, False, f"ERROR:{code}"
        else:
            return None, None, False, f"ERROR:{code}"

def main():
    profile = os.getenv("AWS_PROFILE")
    region_hint = os.getenv("AWS_REGION", "eu-west-2")
    session = boto3.Session(profile_name=profile, region_name=region_hint)
    s3 = session.client("s3")  # global endpoint is fine for list_buckets

    buckets = s3.list_buckets().get("Buckets", [])
    rows = []
    for b in buckets:
        name = b["Name"]
        region = get_bucket_region(s3, name)
        # Use region-specific client for per-bucket calls (some orgs enforce this)
        s3_reg = session.client("s3", region_name=region if not str(region).startswith("ERROR:") else region_hint)
        algo, kms_key, bucket_key_enabled, note = get_bucket_encryption(s3_reg, name)
        uses_kms = (algo == "aws:kms")
        rows.append({
            "bucket": name,
            "region": region,
            "default_encryption": algo or "NONE",
            "kms_key": kms_key or "",
            "bucket_key_enabled": bucket_key_enabled,
            "uses_kms": "YES" if uses_kms else "NO",
            "note": note,
        })

    # Write CSV
    out = "s3_kms_audit.csv"
    with open(out, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=["bucket","region","default_encryption","uses_kms","kms_key","bucket_key_enabled","note"])
        w.writeheader()
        w.writerows(rows)

    # Print summary
    not_kms = [r for r in rows if r["uses_kms"] != "YES"]
    print(f"\nBuckets scanned: {len(rows)}")
    print(f"Buckets NOT using KMS default encryption: {len(not_kms)}")
    for r in not_kms:
        print(f" - {r['bucket']} [{r['region']}] enc={r['default_encryption']} note={r['note']}")

    print(f"\nCSV written: {out}")

if __name__ == "__main__":
    try:
        main()
    except Exception as e:
        print("ERROR:", e)
        sys.exit(1)

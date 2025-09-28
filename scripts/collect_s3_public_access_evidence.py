"""
collect_s3_public_access_evidence.py

Purpose
-------
Pull evidence that S3 buckets are *not* publicly readable by:
1) Querying AWS Config rule `s3-bucket-public-read-prohibited`
2) Cross-checking each bucket's policy via S3's PolicyStatus API
3) Writing timestamped CSV + Markdown evidence files under ../evidence/

Why this matters
----------------
Auditors ask for proof. Instead of screenshots, this creates repeatable,
timestamped artifacts that map to SOC 2 / ISO 27001 access control requirements.

How to run
----------
# optional: set a named profile (recommended)
$Env:AWS_PROFILE="admin"

# run (Windows PowerShell)
python .\scripts\collect_s3_public_access_evidence.py --region us-east-1

You can also pass a different rule or profile:
python .\scripts\collect_s3_public_access_evidence.py --region us-east-1 --rule s3-bucket-public-read-prohibited --profile admin
"""

import os
import sys
import csv
import datetime
import argparse
import boto3
from botocore.exceptions import ClientError, NoCredentialsError, ProfileNotFound


DEFAULT_RULE = "s3-bucket-public-read-prohibited"


def make_session(region: str, profile: str | None):
    """Create a boto3 Session with an optional profile."""
    try:
        if profile:
            return boto3.Session(region_name=region, profile_name=profile)
        return boto3.Session(region_name=region)
    except ProfileNotFound as e:
        print(f"[ERROR] AWS profile not found: {e}", file=sys.stderr)
        sys.exit(2)


def evidence_paths():
    """Return (evidence_dir, csv_path, md_path) for today's run."""
    today = datetime.datetime.utcnow().strftime("%Y%m%d")
    here = os.path.dirname(os.path.abspath(__file__))
    evidence_dir = os.path.join(here, "..", "evidence")
    os.makedirs(evidence_dir, exist_ok=True)
    csv_path = os.path.join(evidence_dir, f"compliance-{today}.csv")
    md_path = os.path.join(evidence_dir, f"summary-{today}.md")
    return evidence_dir, csv_path, md_path, today


def get_config_results(config_client, rule_name: str):
    """
    Ask AWS Config for all evaluation results of a rule.
    Returns list of dicts: [{resourceId, complianceType, annotation}]
    """
    results, token = [], None
    while True:
        params = {
            "ConfigRuleName": rule_name,
            "ComplianceTypes": ["COMPLIANT", "NON_COMPLIANT"],
        }
        if token:
            params["NextToken"] = token

        resp = config_client.get_compliance_details_by_config_rule(**params)

        for ev in resp.get("EvaluationResults", []):
            q = ev["EvaluationResultIdentifier"]["EvaluationResultQualifier"]
            results.append(
                {
                    "resourceId": q["ResourceId"],             # usually bucket name
                    "complianceType": ev["ComplianceType"],    # COMPLIANT / NON_COMPLIANT
                    "annotation": ev.get("Annotation", ""),
                }
            )

        token = resp.get("NextToken")
        if not token:
            break
    return results


def bucket_policy_is_public(s3_client, bucket: str) -> bool:
    """
    Return True if the bucket policy makes it public, else False.
    If the bucket has no policy or we lack access, return False for this simple control.
    """
    try:
        resp = s3_client.get_bucket_policy_status(Bucket=bucket)
        return resp.get("PolicyStatus", {}).get("IsPublic", False)
    except ClientError as e:
        code = e.response["Error"]["Code"]
        if code in ("NoSuchBucketPolicy", "NoSuchBucket", "AccessDenied"):
            return False
        raise


def write_csv(csv_path: str, rows: list[dict]):
    headers = [
        "Account",
        "Region",
        "Control",
        "Frameworks",
        "RuleName",
        "Bucket",
        "PolicyPublic",
        "ConfigCompliance",
        "Annotation",
    ]
    with open(csv_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=headers)
        writer.writeheader()
        for r in rows:
            writer.writerow(r)


def write_markdown(md_path: str, today: str, account: str, arn: str,
                   region: str, rule_name: str, compliant: int, noncompliant: int):
    with open(md_path, "w", encoding="utf-8") as f:
        f.write("# Evidence Summary — No Public S3 Buckets\n\n")
        f.write(f"- **Date (UTC):** {today}\n")
        f.write(f"- **Account:** {account}\n")
        f.write(f"- **Caller ARN:** {arn}\n")
        f.write(f"- **Region:** {region}\n")
        f.write(f"- **Config Rule:** `{rule_name}`\n")
        f.write(f"- **Compliant:** {compliant}\n")
        f.write(f"- **Noncompliant:** {noncompliant}\n")
        f.write("\n## Framework Mapping (high level)\n")
        f.write("- SOC 2 — Security (logical access, change management)\n")
        f.write("- ISO 27001 — Annex A (access control & data protection)\n")
        f.write("\n## Artifacts\n")
        f.write(f"- CSV: `evidence/compliance-{today}.csv`\n")


def main():
    # ----- args -----
    parser = argparse.ArgumentParser(description="Collect evidence for non-public S3 buckets.")
    parser.add_argument("--region", default=os.getenv("AWS_REGION", "us-east-1"),
                        help="AWS region to query (default: env AWS_REGION or us-east-1)")
    parser.add_argument("--rule", default=DEFAULT_RULE,
                        help=f"AWS Config rule name (default: {DEFAULT_RULE})")
    parser.add_argument("--profile", default=os.getenv("AWS_PROFILE"),
                        help="Optional AWS named profile to use (default: env AWS_PROFILE)")
    args = parser.parse_args()

    # ----- boto3 clients -----
    try:
        session = make_session(args.region, args.profile)
        config = session.client("config")
        s3 = session.client("s3")
        sts = session.client("sts")
    except NoCredentialsError:
        print("[ERROR] No AWS credentials found. Run `aws configure` or set a profile.", file=sys.stderr)
        sys.exit(2)

    # ----- identity & paths -----
    caller = sts.get_caller_identity()
    account = caller["Account"]
    arn = caller["Arn"]
    evidence_dir, csv_path, md_path, today = evidence_paths()

    # ----- list buckets so we avoid policy calls for non-existent names -----
    buckets = {b["Name"] for b in s3.list_buckets().get("Buckets", [])}

    # ----- get config evaluations -----
    evaluations = get_config_results(config, args.rule)

    # ----- build CSV rows -----
    rows = []
    for item in evaluations:
        bucket = item["resourceId"]
        policy_public = bucket_policy_is_public(s3, bucket) if bucket in buckets else ""
        rows.append(
            {
                "Account": account,
                "Region": args.region,
                "Control": "No public S3 buckets",
                "Frameworks": "SOC 2 (Security); ISO 27001 (Annex A access control)",
                "RuleName": args.rule,
                "Bucket": bucket,
                "PolicyPublic": policy_public,
                "ConfigCompliance": item["complianceType"],
                "Annotation": item.get("annotation", ""),
            }
        )

    # ----- write artifacts -----
    write_csv(csv_path, rows)
    compliant = sum(1 for r in rows if r["ConfigCompliance"] == "COMPLIANT")
    noncompliant = sum(1 for r in rows if r["ConfigCompliance"] == "NON_COMPLIANT")
    write_markdown(md_path, today, account, arn, args.region, args.rule, compliant, noncompliant)

    print(f"Wrote: {csv_path}")
    print(f"Wrote: {md_path}")

if __name__ == "__main__":
    main()





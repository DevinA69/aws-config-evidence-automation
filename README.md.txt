# Project 2 — Automated Evidence Collection (S3 Public Access)

This project automates evidence collection for the AWS Config rule **`s3-bucket-public-read-prohibited`**.

## What It Does
- Queries AWS Config for all S3 buckets evaluated by the rule.
- Cross-checks each bucket’s policy using S3’s `get_bucket_policy_status`.
- Generates timestamped evidence under `./evidence/`:
  - **CSV** (`compliance-YYYYMMDD.csv`) — machine-readable results
  - **Markdown** (`summary-YYYYMMDD.md`) — easy-to-read summary for auditors

## Why It Matters
Auditors and frameworks (SOC 2, ISO 27001) often require proof that no S3 buckets are publicly readable.  
Instead of screenshots, this tool produces **repeatable, timestamped artifacts** that improve accuracy, speed, and audit readiness.

## Prerequisites
- Python 3.x
- AWS CLI installed and configured with an **IAM user** (not root)
- boto3 installed (`pip install -r requirements.txt`)

## Quickstart
```powershell
# clone or download this repo, then:
cd project-2-evidence-automation

# set up virtual environment (recommended)
python -m venv .venv
.venv\Scripts\activate

# install dependencies
pip install -r requirements.txt

# optional: use your named profile
$Env:AWS_PROFILE = "admin"

# run the script
python .\scripts\collect_s3_public_access_evidence.py --region us-east-1

# AWS Security Automation Toolkit

This repository contains small, focused Python scripts that help me audit AWS security configuration using `boto3`.  
The idea is to have simple, readable tools that I can extend over time instead of one big complex framework.

Right now the toolkit covers three main areas:

## What’s included

### 1. IAM Audit (`scripts/iam_audit.py`)

Checks basics around IAM hygiene, for example:

- Lists IAM users
- Highlights users without MFA
- Shows access key age for each user
- Flags very old or unused keys (based on last used timestamp)
- Prints a summary of risky findings

### 2. S3 Security Audit (`scripts/s3_audit.py`)

Performs a quick security review of S3 buckets:

- Lists all buckets in the account
- Warns if a bucket is publicly accessible
- Checks if default encryption is enabled
- Checks if “Block Public Access” is turned on
- Prints a short summary of risky buckets

### 3. CloudTrail Security Audit (`scripts/cloudtrail_audit.py`)

Looks at CloudTrail trails and their log buckets:

- Lists all configured CloudTrails
- Shows whether each trail is:
  - Logging or not
  - Multi-region or single region
  - Including global service events
  - Using log file integrity validation
- Checks the S3 log bucket for:
  - Default encryption
  - HTTPS enforcement via `aws:SecureTransport` in the bucket policy
- Prints a summary of weak or missing settings

All scripts are written to fail safely: if credentials or permissions are missing, they print a clear error instead of crashing.

---

## Requirements

- Python 3.10+ (I’m using it on Ubuntu)
- `boto3`
- An AWS CLI profile (for this lab I use: `cloudsec-lab`)

---

## Setup

```bash
# Clone the repo (example)
git clone https://github.com/<your-username>/aws-security-automation-toolkit.git
cd aws-security-automation-toolkit

# Optional: create virtualenv
python3 -m venv .venv
source .venv/bin/activate

# Install dependencies
pip install -r requirements.txt

### Run all audits at once

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

python run_all.py

#!/usr/bin/env bash
# Run Prowler (in Docker) against S3, IAM and EC2 in ap-south-1 and summarise.
# Usage: ./run-prowler.sh before|after
# Needs AWS credentials in the environment, e.g.:
#   eval "$(aws configure export-credentials --profile lab --format env)"
set -uo pipefail

LABEL="${1:?Usage: ./run-prowler.sh before|after}"
OUT_DIR="prowler-output"   # git-ignored (contains the account ID)
mkdir -p "$OUT_DIR"

echo "Running Prowler ($LABEL) in Docker. This takes about 5-10 minutes..."
MSYS_NO_PATHCONV=1 docker run --rm \
  -e AWS_ACCESS_KEY_ID -e AWS_SECRET_ACCESS_KEY -e AWS_SESSION_TOKEN \
  -v "$(pwd)/$OUT_DIR:/out" \
  prowlercloud/prowler:latest aws \
  --region ap-south-1 \
  --services s3 iam ec2 \
  --output-formats csv html \
  --output-directory /out \
  --output-filename "$LABEL" \
  --no-banner
# Prowler exits non-zero when it finds FAILs. That is expected.

CSV="$(ls -t "$OUT_DIR"/"$LABEL"*.csv 2>/dev/null | head -1)"
if [ -z "$CSV" ]; then
  echo "No CSV found in $OUT_DIR. Check the Prowler output above for errors."
  exit 1
fi

python summarise.py "$CSV" "$LABEL"

#!/usr/bin/env bash
# Run Prowler against S3, IAM and EC2 in ap-south-1 and summarise the results.
# Usage: ./run-prowler.sh before    (after the insecure apply)
#        ./run-prowler.sh after     (after the fixed apply)
set -uo pipefail

LABEL="${1:?Usage: ./run-prowler.sh before|after}"
OUT_DIR="prowler-output"   # raw output is git-ignored (it contains the account ID)

echo "Running Prowler ($LABEL). This takes about 5-10 minutes..."
prowler aws \
  --region ap-south-1 \
  --services s3 iam ec2 \
  --output-formats csv html \
  --output-directory "$OUT_DIR" \
  --output-filename "$LABEL" \
  --no-banner
# Prowler exits with a non-zero code when it finds FAILs. That is expected.

CSV="$(ls -t "$OUT_DIR"/"$LABEL"*.csv 2>/dev/null | head -1)"
if [ -z "$CSV" ]; then
  echo "No CSV found in $OUT_DIR. Check the Prowler output above for errors."
  exit 1
fi

python3 summarise.py "$CSV" "$LABEL"

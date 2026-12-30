#!/usr/bin/env bash
# Test the auto-remediation: make two risky changes and time how long the
# Lambda takes to undo each one. Cleans up its test resources at the end.
# Usage: ./test.sh | tee results.txt
set -uo pipefail

REGION="ap-south-1"
BUCKET="lab-test-public-$RANDOM$RANDOM"
SG_ID=""
MAX_WAIT=300   # seconds

cleanup() {
  echo
  echo "Cleaning up test resources..."
  aws s3api delete-bucket --bucket "$BUCKET" --region "$REGION" 2>/dev/null
  [ -n "$SG_ID" ] && aws ec2 delete-security-group --group-id "$SG_ID" --region "$REGION" 2>/dev/null
  echo "Done."
}
trap cleanup EXIT

echo "=== Test 1: S3 bucket made public ==="
aws s3api create-bucket --bucket "$BUCKET" --region "$REGION" \
  --create-bucket-configuration LocationConstraint="$REGION" >/dev/null
echo "Created bucket $BUCKET (Block Public Access is ON by default)."
sleep 5
aws s3api delete-public-access-block --bucket "$BUCKET" --region "$REGION"
START=$(date +%s)
echo "$(date -u +%H:%M:%S) Turned Block Public Access OFF. Waiting for the Lambda..."

while true; do
  CFG=$(aws s3api get-public-access-block --bucket "$BUCKET" --region "$REGION" \
        --query 'PublicAccessBlockConfiguration' --output json 2>/dev/null || echo "{}")
  if echo "$CFG" | grep -q '"BlockPublicPolicy": true'; then
    echo "$(date -u +%H:%M:%S) FIXED: Block Public Access is back ON after $(( $(date +%s) - START )) seconds."
    break
  fi
  if (( $(date +%s) - START > MAX_WAIT )); then
    echo "Not fixed within $MAX_WAIT seconds. Check the Lambda logs."
    break
  fi
  sleep 10
done

echo
echo "=== Test 2: SSH opened to the internet ==="
VPC_ID=$(aws ec2 describe-vpcs --filters Name=is-default,Values=true \
         --query 'Vpcs[0].VpcId' --output text --region "$REGION")
SG_ID=$(aws ec2 create-security-group --group-name "lab-test-sg-$RANDOM" \
        --description "Auto-remediation test" --vpc-id "$VPC_ID" \
        --query GroupId --output text --region "$REGION")
aws ec2 authorize-security-group-ingress --group-id "$SG_ID" --protocol tcp \
  --port 22 --cidr 0.0.0.0/0 --region "$REGION" >/dev/null
START=$(date +%s)
echo "$(date -u +%H:%M:%S) Opened port 22 to 0.0.0.0/0 on $SG_ID. Waiting for the Lambda..."

while true; do
  OPEN=$(aws ec2 describe-security-groups --group-ids "$SG_ID" --region "$REGION" \
         --query "SecurityGroups[0].IpPermissions[?FromPort==\`22\`].IpRanges[].CidrIp" --output text)
  if ! echo "$OPEN" | grep -q "0.0.0.0/0"; then
    echo "$(date -u +%H:%M:%S) FIXED: the open SSH rule was removed after $(( $(date +%s) - START )) seconds."
    break
  fi
  if (( $(date +%s) - START > MAX_WAIT )); then
    echo "Not fixed within $MAX_WAIT seconds. Check the Lambda logs."
    break
  fi
  sleep 10
done

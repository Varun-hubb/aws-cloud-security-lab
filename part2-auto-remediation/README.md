# Part 2: Auto-remediation

```
API call --> CloudTrail --> EventBridge rule --> Lambda (Python) --> revert + SNS email
```

| Risky change | EventBridge matches | Lambda does |
|---|---|---|
| S3 bucket made public | `PutBucketPolicy`, `PutBucketAcl`, `PutBucketPublicAccessBlock`, `DeleteBucketPublicAccessBlock` | Turns all 4 Block Public Access settings back on |
| SSH/RDP opened to the internet | `AuthorizeSecurityGroupIngress` | Removes only the `0.0.0.0/0` / `::/0` rules on ports 22 and 3389 |

Design choices:
- **Least privilege:** the Lambda role can only read/set Block Public Access, describe/revoke security group rules and publish to one SNS topic.
- **No loops:** the function ignores events caused by its own role.
- **Surgical fixes:** safe rules (for example 443 open, or 22 from a private range) are left alone.

## How to run (AWS CloudShell)
```bash
terraform init
terraform apply -var alert_email=you@example.com   # then confirm the SNS email
./test.sh | tee results.txt
terraform destroy -var alert_email=you@example.com
```

## Results
_To be added after the run._

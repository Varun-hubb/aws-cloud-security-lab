# Part 2: Auto-remediation

```
API call --> CloudTrail --> EventBridge rule --> Lambda (Python) --> revert + SNS email

| Risky change | EventBridge matches | Lambda does |
|---|---|---|
| S3 bucket made public | `PutBucketPolicy`, `PutBucketAcl`, `PutBucketPublicAccessBlock`, `DeleteBucketPublicAccessBlock` | Turns all 4 Block Public Access settings back on |
| SSH/RDP opened to the internet | `AuthorizeSecurityGroupIngress` | Removes only the `0.0.0.0/0` / `::/0` rules on ports 22 and 3389 |

## Results ([test output](results.txt))

| Test | Time to auto-fix |
|---|---|
| Block Public Access turned off on a new bucket | **13 seconds** |
| SSH (22) opened to `0.0.0.0/0` | **12 seconds** (14 s in an earlier run) |

Each fix also sent an email alert through SNS with who made the change and what was reverted.

![Test results](../docs/screenshots/part2-test-results.png)
![Alert email](../docs/screenshots/part2-alert-email.png)

## Design choices
- **Least privilege:** the Lambda role can only read/set Block Public Access, describe/revoke security group rules and publish to one SNS topic.
- **No loops:** the function ignores events caused by its own role, so its own fix does not trigger it again.
- **Surgical fixes:** safe rules (for example 443 open, or 22 from a private range) are left alone. Tested locally with mocked AWS calls before deploying.

## What I learned
- **A new trail needs a few minutes.** My first S3 test ran about 2 minutes after creating the trail and was never delivered to EventBridge; the Lambda logs showed only the later SSH event. Rerun a few minutes later, both fixes worked.
- **Debug with evidence:** `aws logs tail` showed the Lambda never received the S3 event, and `aws cloudtrail lookup-events` confirmed CloudTrail recorded `DeleteBucketPublicAccessBlock`, which ruled out the Lambda code.
- **Detect vs prevent:** this reacts within seconds, but the bucket was briefly exposed. Preventive controls (account-level Block Public Access, Service Control Policies) stop it from happening at all, and auto-remediation is the safety net.

## How to run
```bash
terraform init
terraform apply -var alert_email=you@example.com   # then confirm the SNS email
# wait a few minutes for the trail to start delivering events
./test.sh | tee results.txt
terraform destroy -var alert_email=you@example.com
```

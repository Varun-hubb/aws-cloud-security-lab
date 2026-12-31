# Part 1: Misconfigure, detect, fix

One Terraform config, two modes. `secure=false` builds common cloud mistakes on purpose; `secure=true` fixes the same resources in code. Prowler 5.56 (in Docker) scanned S3, IAM and EC2 before and after.

| Resource | Insecure | Fixed |
|---|---|---|
| S3 bucket `lab-data-*` | Block Public Access off, bucket policy lets anyone read `customers.csv` | All 4 Block Public Access settings on, no public policy, versioning on |
| Security group `lab-web-sg` | SSH (22) and RDP (3389) open to `0.0.0.0/0` | No inbound rules (admin via SSM Session Manager) |
| IAM role `lab-app-role` | Inline policy `Action: *`, `Resource: *` | Read-only on its own bucket |
| Account settings | No password policy, EBS encryption off by default | Strict password policy, EBS encryption by default |

## Results

**Proof of exposure:** before the fix, `curl` on the object URL returned the customer file to anyone. After the fix it returned `AccessDenied`.

**Prowler findings on the lab resources** ([before](results-before.md) · [after](results-after.md))

| | Before | After |
|---|---|---|
| FAIL findings | 20 | 10 |
| Critical | 2 | 0 |
| High | 5 | 1 |

**Whole account (S3, IAM, EC2):** 39 FAIL / 34 PASS before → 22 FAIL / 50 PASS after.

Fixed in code, among others:
- `s3_bucket_public_access` (critical) and `s3_bucket_level_public_access_block` (high)
- `iam_inline_policy_no_administrative_privileges` (critical)
- `iam_inline_policy_allows_privilege_escalation` (high)
- `s3_bucket_cross_account_access` (high), `s3_bucket_object_versioning` (medium)

## Finding: the scanner did not see the open SSH/RDP ports
Prowler reported the security group only as `ec2_securitygroup_not_used`, not as "SSH open to the internet". Prowler skips unused resources by default, and this group was not attached to an instance. **Lesson:** know what your scanner checks by default. An unused but open security group is still a risk, because anyone can attach it to a new instance later.

## Remaining findings (accepted for a lab)
`s3_bucket_kms_encryption`, `s3_bucket_secure_transport_policy`, `s3_bucket_server_access_logging_enabled`, `s3_bucket_lifecycle_enabled`, `s3_bucket_object_lock`, `s3_bucket_no_mfa_delete`, `s3_bucket_cross_region_replication`, `s3_bucket_event_notifications_enabled`, `iam_role_cross_service_confused_deputy_prevention`, `ec2_securitygroup_not_used`. In production I would add a TLS-only bucket policy and SSE-KMS first, and decide on the rest by data sensitivity and cost.

## Screenshots
![Bucket exposed](../docs/screenshots/part1-bucket-exposed.png)
![Prowler before](../docs/screenshots/part1-prowler-before.png)
![Prowler before, part 2](../docs/screenshots/part1-prowler-before-2.png)
![Bucket fixed](../docs/screenshots/part1-bucket-fixed.png)
![Prowler after](../docs/screenshots/part1-prowler-after.png)

## How to run
```bash
terraform init
terraform apply                      # insecure
./run-prowler.sh before
terraform apply -var secure=true     # fixed
./run-prowler.sh after
terraform destroy -var secure=true
```

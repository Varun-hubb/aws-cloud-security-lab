# Prowler results: before

Services scanned: S3, IAM, EC2 (region ap-south-1)

| Status | Count (whole account) |
|---|---|
| PASS | 34 |
| FAIL | 39 |
| MANUAL | 0 |

**FAIL findings on this lab's resources: 20**

| Check | Severity | Resource |
|---|---|---|
| ec2_securitygroup_not_used | low | lab-web-sg |
| iam_inline_policy_allows_privilege_escalation | high | arn:aws:iam::<account-id>:role/lab-app-role |
| iam_inline_policy_no_administrative_privileges | critical | arn:aws:iam::<account-id>:role/lab-app-role |
| iam_inline_policy_no_full_access_to_cloudtrail | high | arn:aws:iam::<account-id>:role/lab-app-role |
| iam_inline_policy_no_full_access_to_kms | medium | arn:aws:iam::<account-id>:role/lab-app-role |
| iam_inline_policy_no_wildcard_marketplace_subscribe | medium | arn:aws:iam::<account-id>:role/lab-app-role |
| iam_role_access_not_stale_to_bedrock | medium | arn:aws:iam::<account-id>:role/lab-app-role |
| iam_role_cross_service_confused_deputy_prevention | high | arn:aws:iam::<account-id>:role/lab-app-role |
| s3_bucket_cross_account_access | high | arn:aws:s3:::lab-data-5b43fa |
| s3_bucket_cross_region_replication | low | arn:aws:s3:::lab-data-5b43fa |
| s3_bucket_event_notifications_enabled | low | arn:aws:s3:::lab-data-5b43fa |
| s3_bucket_kms_encryption | medium | arn:aws:s3:::lab-data-5b43fa |
| s3_bucket_level_public_access_block | high | arn:aws:s3:::lab-data-5b43fa |
| s3_bucket_lifecycle_enabled | low | arn:aws:s3:::lab-data-5b43fa |
| s3_bucket_no_mfa_delete | medium | arn:aws:s3:::lab-data-5b43fa |
| s3_bucket_object_lock | low | arn:aws:s3:::lab-data-5b43fa |
| s3_bucket_object_versioning | medium | arn:aws:s3:::lab-data-5b43fa |
| s3_bucket_public_access | critical | arn:aws:s3:::lab-data-5b43fa |
| s3_bucket_secure_transport_policy | medium | arn:aws:s3:::lab-data-5b43fa |
| s3_bucket_server_access_logging_enabled | medium | arn:aws:s3:::lab-data-5b43fa |

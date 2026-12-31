# Prowler results: after

Services scanned: S3, IAM, EC2 (region ap-south-1)

| Status | Count (whole account) |
|---|---|
| PASS | 50 |
| FAIL | 22 |
| MANUAL | 0 |

**FAIL findings on this lab's resources: 10**

| Check | Severity | Resource |
|---|---|---|
| ec2_securitygroup_not_used | low | lab-web-sg |
| iam_role_cross_service_confused_deputy_prevention | high | arn:aws:iam::<account-id>:role/lab-app-role |
| s3_bucket_cross_region_replication | low | arn:aws:s3:::lab-data-5b43fa |
| s3_bucket_event_notifications_enabled | low | arn:aws:s3:::lab-data-5b43fa |
| s3_bucket_kms_encryption | medium | arn:aws:s3:::lab-data-5b43fa |
| s3_bucket_lifecycle_enabled | low | arn:aws:s3:::lab-data-5b43fa |
| s3_bucket_no_mfa_delete | medium | arn:aws:s3:::lab-data-5b43fa |
| s3_bucket_object_lock | low | arn:aws:s3:::lab-data-5b43fa |
| s3_bucket_secure_transport_policy | medium | arn:aws:s3:::lab-data-5b43fa |
| s3_bucket_server_access_logging_enabled | medium | arn:aws:s3:::lab-data-5b43fa |

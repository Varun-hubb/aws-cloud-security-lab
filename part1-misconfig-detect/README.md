# Part 1: Misconfigure, detect, fix

One Terraform config, two modes. `secure=false` builds common cloud mistakes on purpose; `secure=true` fixes the same resources in code.

| Resource | Insecure | Fixed |
|---|---|---|
| S3 bucket `lab-data-*` | Block Public Access off, bucket policy lets anyone read `customers.csv` | All 4 Block Public Access settings on, no public policy, versioning on |
| Security group `lab-web-sg` | SSH (22) and RDP (3389) open to `0.0.0.0/0` | No inbound rules (admin via SSM Session Manager) |
| IAM role `lab-app-role` | Inline policy `Action: *`, `Resource: *` | Read-only on its own bucket |
| Account settings | No password policy, EBS encryption off by default | Strict password policy, EBS encryption by default |

## How to run (AWS CloudShell)
```bash
terraform init
terraform apply                      # insecure
./run-prowler.sh before
terraform apply -var secure=true     # fixed
./run-prowler.sh after
terraform destroy -var secure=true
```

## Results
_To be added after the run._

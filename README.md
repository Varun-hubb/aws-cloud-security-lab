# AWS Cloud Security Lab

A hands-on lab where I build, attack, detect and fix common cloud security problems on AWS and Kubernetes.

**Status:** Complete (Jan 2027). All four parts built, tested and torn down.

## What this lab covers

| Part | What I do | Tools |
|---|---|---|
| 1. Misconfigure and detect | Deploy a deliberately weak AWS setup (over-permissive IAM, public S3, open SSH), find the issues, fix them in code, rescan | Terraform, Prowler, AWS Security Hub |
| 2. Auto-remediation | Detect risky changes from CloudTrail and revert them automatically, with an email alert | CloudTrail, EventBridge, Lambda (Python, boto3), SNS |
| 3. WAF testing | Put OWASP Juice Shop behind AWS WAF, attack it with SQLi and XSS, tune the rules, review WAF logs | AWS WAF, ALB, EC2, Burp Suite |
| 4. Kubernetes hardening | Scan images, check the cluster against CIS, enforce policies that block risky pods | kind, Trivy, kube-bench, Kyverno |

## Repo layout

    part1-misconfig-detect/   Terraform + scan results
    part2-auto-remediation/   Lambda code + EventBridge rules
    part3-waf/                WAF rules + attack notes + logs
    part4-kubernetes/         manifests + policies + scan results
    docs/                     diagrams and screenshots

## Safety

Lab account only. No real data. All paid resources are deleted after each test.

## Author

Varun Konge Â· [LinkedIn](https://www.linkedin.com/in/varunk13) Â· [TryHackMe](https://tryhackme.com/p/Varunmaxx)


## Results at a glance

| Part | Result |
|---|---|
| [1. Misconfigure and detect](part1-misconfig-detect/) | Prowler FAILs on lab resources **20 → 10**, critical **2 → 0**, high **5 → 1**. Found that Prowler skips unused security groups by default. |
| [2. Auto-remediation](part2-auto-remediation/) | Public S3 bucket auto-fixed in **13 s**, SSH open to the internet removed in **12 s**, with email alerts. |
| [3. WAF testing](part3-waf/) | SQLi admin login bypass worked without WAF; with WAF **4 of 5 attacks blocked (403)**, normal traffic unaffected, rate limit blocked **150/150** requests. |
| [4. Kubernetes hardening](part4-kubernetes/) | Trivy: **62** HIGH/CRITICAL in app libraries vs 1 in the OS. kube-bench **63 PASS / 12 FAIL**. Kyverno blocked privileged and `:latest` pods. |

Everything is Terraform, so any part can be rebuilt with `terraform apply` and removed with `terraform destroy`.

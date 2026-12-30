# AWS Cloud Security Lab

A hands-on lab where I build, attack, detect and fix common cloud security problems on AWS and Kubernetes.

**Status:** Part 4 (Kubernetes) complete. Parts 1-3 (AWS) in progress.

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


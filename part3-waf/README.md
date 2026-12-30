# Part 3: AWS WAF in front of OWASP Juice Shop

```
Allowed IPs --> AWS WAF --> Application Load Balancer --> EC2 (Juice Shop in Docker)
```

**WAF rules:** rate limit (100 requests / 5 min per IP), AWS Common Rule Set, SQL injection rule set, Known Bad Inputs. Logs go to CloudWatch (`aws-waf-logs-lab`).

**Hardening around the app:** ALB reachable only from my IPs, EC2 reachable only from the ALB, no SSH key (SSM only), IMDSv2 required, encrypted root volume.

## Tests (`attack.sh`)
Normal requests, SQLi login bypass (`' OR 1=1--`), SQLi UNION in search, XSS, path traversal, Log4Shell header, and a rate-limit burst.

## How to run (AWS CloudShell)
```bash
MYIP=$(curl -s https://checkip.amazonaws.com)
terraform init
terraform apply -var "allowed_cidrs=[\"$MYIP/32\"]"
./attack.sh before | tee results-before.txt
terraform apply -var "allowed_cidrs=[\"$MYIP/32\"]" -var waf_enabled=true
./attack.sh after  | tee results-after.txt
./attack.sh rate   | tee results-rate.txt
terraform destroy -var "allowed_cidrs=[\"$MYIP/32\"]"
```

## Results
_To be added after the run._

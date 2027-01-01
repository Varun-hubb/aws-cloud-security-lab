# Part 3: AWS WAF in front of OWASP Juice Shop
My IP --> AWS WAF --> Application Load Balancer --> EC2 (Juice Shop in Docker)

**WAF rules:** rate limit (100 requests / 5 min per IP), AWS Common Rule Set, SQL injection rule set, Known Bad Inputs. Logs to CloudWatch (`aws-waf-logs-lab`).

**Hardening around the app:** ALB reachable only from my IP, EC2 reachable only from the ALB, no SSH key (SSM only), IMDSv2 required, encrypted root volume.

## Results ([WAF off](results-before.txt) · [WAF on](results-after.txt) · [rate limit](results-rate.txt))

| Request | WAF off | WAF on |
|---|---|---|
| Normal: home page | 200 | 200 |
| Normal: product search | 200 | 200 |
| SQLi login bypass (`' OR 1=1--`) | **200, logged in as admin** | **403 blocked** |
| SQLi UNION in search | 500 (database error) | **403 blocked** |
| XSS in search | 200 | **403 blocked** |
| Log4Shell header (`${jndi:ldap://...}`) | 200 | **403 blocked** |
| Path traversal (`/ftp/../../etc/passwd`) | 400 | 400 |

**Rate limit:** first burst of 150 requests: all 200. Next burst 60 seconds later: all 150 returned **403**.

- With the WAF off, the SQL injection logged me in as the admin user without a password (Juice Shop confirmed the "Login Admin" challenge).
- With the WAF on, 4 of 5 attacks were blocked and normal traffic still worked.
- Path traversal returned 400 both times: the load balancer rejected the malformed path before it reached the WAF or the app.

![Juice Shop admin login via SQLi](../docs/screenshots/part3-juice-shop.png)
![Attacks with WAF off](../docs/screenshots/part3-attacks-waf-off.png)
![Attacks with WAF on](../docs/screenshots/part3-attacks-waf-on.png)
![Rate limit](../docs/screenshots/part3-rate-limit.png)

## What I learned
- **A WAF is a layer, not a fix.** It blocked these payloads, but the SQL injection is still in the code. The real fix is parameterised queries; the WAF buys time and stops common attacks.
- **Rate limiting is not instant.** AWS WAF evaluates counts in short intervals, so the first fast burst got through. It protects against sustained abuse, not every single request.
- **Check false positives.** Normal requests still returned 200 with all managed rules on, which is the first thing to verify before enforcing a WAF in production.

## How to run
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

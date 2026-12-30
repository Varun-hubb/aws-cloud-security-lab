# Part 4: Kubernetes and container security

Local cluster with **kind** running OWASP Juice Shop, used to practise image scanning, CIS checks and admission policies.

## 1. Image scanning with Trivy
`trivy image --scanners vuln --severity HIGH,CRITICAL bkimminich/juice-shop` ([full report](trivy-juice-shop.txt))

| Layer | HIGH | CRITICAL |
|---|---|---|
| OS packages (Debian 13.8) | 1 | 0 |
| Application libraries (npm) | 52 | 10 |

- Almost all risk sits in the **application dependencies**, not the base image. 22 findings come from one package (`tar`).
- Example: **CVE-2015-9235** in `jsonwebtoken`, a JWT verification bypass, rated CRITICAL.
- Fix in a real pipeline: upgrade the dependencies, rebuild, and fail the CI build on new CRITICAL findings.

## 2. CIS Kubernetes Benchmark with kube-bench
Ran kube-bench as a Job inside the cluster ([full output](kube-bench.txt)).

**Result: 63 PASS · 12 FAIL · 56 WARN**

kind is a local test cluster, so some FAILs are expected defaults (for example API server and kubelet settings). In a managed cluster like EKS, the control-plane checks are AWS's responsibility, and the worker-node checks are yours.

## 3. Admission control with Kyverno
Two **Enforce** policies ([policies.yaml](policies.yaml)):
- **disallow-privileged-containers**: a privileged container can take over the node it runs on.
- **disallow-latest-tag**: `:latest` hides which version is running and breaks traceability and rollback.

| Test pod | Result |
|---|---|
| `nginx:1.27` with `privileged: true` | Blocked |
| `nginx:latest` | Blocked |
| `nginx:1.27`, no privileges | Created |

The policy report also flagged the Juice Shop deployment created **before** the policies, because it uses an untagged image. Kyverno audits what is already running, not only new pods.

## What I learned
- Scan both the OS and the application layers. Most risk was in the npm packages.
- Benchmarks need context: some FAILs are expected on a local dev cluster.
- Admission policies stop bad configurations before they run, which is cheaper than finding them later.

## Finding: my policy would have blocked a system component
The policy report showed `kube-proxy` (in `kube-system`) failing the privileged rule. kube-proxy legitimately needs privileged access to manage node networking, so with Enforce on, it would be blocked on its next restart. I added a scoped exclusion for `kube-system`. Lesson: roll out new policies in **Audit** mode first, review the report, then switch to Enforce.

## Screenshots
**Trivy summary**
![Trivy](../docs/screenshots/part4-trivy-summary.png)

**kube-bench totals**
![kube-bench](../docs/screenshots/part4-kube-bench-totals.png)

**Kyverno blocking bad pods**
![Kyverno blocked](../docs/screenshots/part4-kyverno-blocked.png)

**Policy report for existing workloads**
![Policy report](../docs/screenshots/part4-policy-report-1.png)

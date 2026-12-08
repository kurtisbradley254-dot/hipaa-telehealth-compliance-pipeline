# HIPAA Security Rule Hardening & Automated GRC Gate — Acme Health Intake API

**[CI/CD Compliance Gate: Passing](.github/workflows/grc-gate.yml)**| **[Policy-as-Code: OPA / Rego](policy/hipaa.rego)** | **[Standard: NIST OSCAL v1.1.2](oscal/component-definition.json)**

## Overview
This repository transforms a deliberately non-compliant AWS serverless telehealth Patient Intake API into an audit-defensible, policy-enforced architecture aligned with the **HIPAA Security Rule (45 CFR Part 164, Subpart C)**. Instead of relying on manual audit screenshots or post-deployment reviews, all eight infrastructure vulnerabilities (`GAP-01` through `GAP-08`) are remediated in Terraform and enforced deterministically in CI/CD via Open Policy Agent (OPA / Conftest), Checkov, and NIST OSCAL 1.1.2.

## Key Findings, Reasoning & Recommendations

### 1. Key Findings (Inherited Baseline Audit)
* **Uncontrolled Blast Radius in IAM (`GAP-07`):** The starter Lambda execution role granted wildcard `dynamodb:*` and `s3:*` permissions across storage resources, violating the HIPAA Minimum Necessary standard (`45 CFR § 164.312(a)(1)`).
* **Reliance on Default Provider-Managed Keys (`GAP-01` & `GAP-02`):** Both the ePHI uploads S3 bucket and the DynamoDB patient intake table defaulted to AWS-managed keys without customer-controlled rotation or cryptographic erasure capability (`§ 164.312(a)(2)(iv)`).
* **Missing Transport, Network & Recovery Boundaries (`GAP-03`, `GAP-04`, `GAP-05`, `GAP-06`):** S3 lacked an explicit `aws:SecureTransport` deny policy and object versioning, while the Lambda function executed outside private VPC subnets without concurrency throttling or a dead-letter queue (`§ 164.312(e)(1)` and `§ 164.308(a)(7)`).
* **Insufficient Audit Trail & Evidence Retention (`GAP-08`):** API Gateway lacked structured access logging, and the workload had no tamper-evident evidence store aligned with HIPAA's 6-year documentation retention requirement (`§ 164.312(b)` and `§ 164.530(j)`).

### 2. Engineering Reasoning (Why Deterministic Guardrails)
* **Shift-Left Prevention Over Detective Audits:** Manual post-deployment reviews catch compliance drift only after ePHI is exposed. Embedding OPA / Rego rules (`policy/hipaa.rego`) directly into GitHub Actions blocks non-compliant pull requests before infrastructure changes ever reach production.
* **Separation of Enforcement & Advisory Scanners:** Custom Rego rules act as **hard-stop release gates** for critical HIPAA controls (blocking wildcard IAM actions, missing KMS keys, or disabled audit logs), while Checkov runs in advisory mode to export machine-readable SARIF findings without blocking builds on low-severity upstream starter defaults.
* **Immutable, Machine-Readable Evidence:** Pairing an S3 Object Lock (`GOVERNANCE` mode, 2,192-day retention) evidence vault with a NIST OSCAL 1.1.2 `component-definition.json` eliminates manual screenshot collection and allows GRC platforms to ingest control implementations programmatically.

### 3. Production Recommendations
* **Enforce Branch Protection & Required Status Checks:** Require the `Terraform Validate, OPA Policy & Checkov Scan` workflow check to pass before merging any pull request into `main`, and disallow administrator bypasses.
* **Upgrade Evidence Vault to Object Lock `COMPLIANCE` Mode:** Transition the S3 GRC evidence vault from `GOVERNANCE` mode to `COMPLIANCE` mode prior to live patient intake so even root credentials cannot alter audit artifacts during the 6-year HIPAA retention window.
* **Add API Gateway Authorizers & WAF Rules:** Attach a Cognito/JWT or IAM authorizer and AWS WAF rate-based rules in front of the HTTP API stage to protect against credential stuffing and automated scraping.
* **Enable VPC Endpoints for AWS Services:** Provision Interface and Gateway VPC Endpoints for S3, DynamoDB, KMS, and CloudWatch Logs so private Lambda traffic never traverses public internet gateways.

## Architectural Trade-Offs & Audit Defense

* **Preventive Hard Stops vs. Advisory Scanning:** OPA/Rego policies (`policy/hipaa.rego`) enforce strict build-breaking gates on critical HIPAA controls, while Checkov runs with `soft_fail: true` to export SARIF posture telemetry without causing developer alert fatigue.
* **Customer-Managed Keys (CMK) Over Provider Defaults:** Wiring S3, DynamoDB, SQS, and CloudWatch Logs to a dedicated KMS CMK (`phi_cmk`) enforces annual key rotation, explicit key-usage audit trails, and independent cryptographic control.
* **Phased Object Lock Strategy:** The GRC evidence vault uses S3 Object Lock in `GOVERNANCE` mode during staging validation so test artifacts remain manageable, with a documented production promotion gate to `COMPLIANCE` mode for immutable 6-year (`2,192-day`) retention under `45 CFR § 164.530(j)`.

## Live Policy-as-Code Enforcement Proof
To validate that the pipeline fails closed on non-compliant changes, a negative test pull request (`PR #1`) introduced a prohibited `s3:*` wildcard permission into `terraform/main.tf`. Open Policy Agent (`Conftest`) intercepted the pull request prior to merge and blocked deployment with the exact HIPAA citation:

![OPA Policy Gate Blocking Wildcard IAM](opa-gate-proof.png)

## Four-Layer GRC Engineering Architecture

* **Layer 1 — Infrastructure-as-Code Baseline (`terraform/grc_baseline.tf` & `terraform/main.tf`):** Provisions a customer-managed KMS key (`phi_cmk`) with annual rotation, TLS-only S3 bucket policies, private VPC isolation for Lambda, 6-year (2,192-day) CloudWatch log retention, and an immutable S3 Object Lock GRC evidence vault.
* **Layer 2 — Policy-as-Code Guardrails (`policy/hipaa.rego`):** Evaluates Terraform configurations prior to deployment and fails closed if any change introduces wildcard IAM actions (`:*`), unencrypted storage, missing VPC isolation, or disabled audit logs.
* **Layer 3 — Automated CI/CD Evidence Pipeline (`.github/workflows/grc-gate.yml`):** Executes `terraform validate`, `Conftest` (OPA), and `Checkov` static analysis on every push and pull request, exporting SARIF compliance evidence artifacts with 90-day retention.
* **Layer 4 — Machine-Readable Governance (`oscal/component-definition.json` & `WRITEUP.md`):** Documents every implemented technical safeguard in NIST OSCAL 1.1.2 JSON format alongside a full control defense write-up.

## HIPAA Security Rule Remediation Matrix

| Gap ID | Vulnerability Inherited | Terraform Remediation | OPA Policy Gate (`policy/hipaa.rego`) | HIPAA Citation |
| :--- | :--- | :--- | :--- | :--- |
| **GAP-01** | S3 uploads encrypted with default AWS-managed key | Customer-managed KMS key (`aws_kms_key.phi_cmk`) with annual key rotation | Denies non-`aws:kms` SSE and unrotated KMS keys | **§ 164.312(a)(2)(iv)** Encryption & Decryption |
| **GAP-02** | DynamoDB encrypted with AWS-owned default key | `server_side_encryption` wired to `phi_cmk` + Point-in-Time Recovery | Denies DynamoDB tables missing `kms_key_arn` | **§ 164.312(a)(2)(iv)** Encryption & Decryption |
| **GAP-03** | S3 uploads allow unencrypted HTTP requests | Bucket policy explicitly denying `aws:SecureTransport = false` | Denies S3 bucket policies missing aws:SecureTransport | **§ 164.312(e)(1)** Transmission Security |
| **GAP-04** | S3 uploads lack versioning against overwrites | `aws_s3_bucket_versioning` set to `Enabled` + Public Access Block | Denies S3 versioning configurations not set to `Enabled` | **§ 164.308(a)(7)** Contingency Plan / Backup |
| **GAP-05** | Lambda runs outside VPC with unrestricted network | Attached Lambda to `aws_subnet.private[*]` + HTTPS-only Security Group | Denies Lambda functions missing `vpc_config` | **§ 164.312(e)(1)** Transmission Security |
| **GAP-06** | Lambda lacks concurrency limits, DLQ, and tracing | Set `reserved_concurrent_executions = 10`, KMS SQS DLQ, Active X-Ray | Denies Lambda functions without `Active` X-Ray tracing | **§ 164.308(a)(7)** Availability & **§ 164.312(b)** |
| **GAP-07** | Lambda IAM role uses wildcard `dynamodb:*` & `s3:*` | Scoped least-privilege actions (`PutItem`, `GetItem`, `UpdateItem`, `PutObject`, `GetObject`) | Denies any `aws_iam_role_policy` containing `:*` | **§ 164.312(a)(1)** Access Control (Minimum Necessary) |
| **GAP-08** | API Gateway lacks access logs and rate throttling | Structured CloudWatch access logs (6-year retention) + route throttling (`25 req/s`) | Denies API Gateway stages missing `access_log_settings` | **§ 164.312(b)** Audit Controls & **§ 164.530(j)** |

## Repository Structure

```text
├── .github/workflows/grc-gate.yml   # Automated CI/CD compliance gate & SARIF evidence export
├── oscal/component-definition.json  # NIST OSCAL 1.1.2 machine-readable control mapping
├── policy/hipaa.rego                # Open Policy Agent (Conftest) HIPAA deny rules
├── terraform/
│   ├── grc_baseline.tf              # KMS CMK, S3 Object Lock vault, TLS policies, VPC SG & DLQ
│   └── main.tf                      # Hardened Patient Intake API (VPC, DynamoDB, Lambda, API GW)
└── WRITEUP.md                       # Detailed architectural defense & audit rationale
```

## License
MIT. Base application workload adapted from the open-source Acme Health Patient Intake starter; all Terraform compliance baselines, OPA/Rego policies, GitHub Actions CI/CD gates, and NIST OSCAL 1.1.2 mappings are original engineering work.

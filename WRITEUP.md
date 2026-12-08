# HIPAA Security Rule Hardening & Automated GRC Gate — Acme Health Intake API

## Executive Summary
This repository transforms a deliberately non-compliant AWS serverless telehealth Patient Intake API into an audit-defensible, policy-enforced architecture aligned with the **HIPAA Security Rule (45 CFR Part 164, Subpart C)**. Rather than relying on manual screenshots or post-deployment audit checklists, all eight infrastructure vulnerabilities (`GAP-01` through `GAP-08`) are remediated in Terraform and enforced deterministically in CI/CD via Open Policy Agent (OPA / Rego), Checkov, and NIST OSCAL 1.1.2.

## Control Mapping & Remediation Matrix

| Gap ID | Vulnerability Inherited | Terraform Remediation | OPA Policy Gate (`policy/hipaa.rego`) | HIPAA Security Rule Citation |
| :--- | :--- | :--- | :--- | :--- |
| **GAP-01** | S3 uploads encrypted with default AWS-managed key | Customer-managed KMS key (`aws_kms_key.phi_cmk`) with annual key rotation | Denies non-`aws:kms` SSE and unrotated KMS keys | **§ 164.312(a)(2)(iv)** Encryption & Decryption |
| **GAP-02** | DynamoDB encrypted with AWS-owned default key | `server_side_encryption` wired to `phi_cmk` + Point-in-Time Recovery | Denies DynamoDB tables missing `kms_key_arn` | **§ 164.312(a)(2)(iv)** Encryption & Decryption |
| **GAP-03** | S3 uploads allow unencrypted HTTP requests | Bucket policy explicitly denying `aws:SecureTransport = false` | Enforced via Terraform & Checkov static gate | **§ 164.312(e)(1)** Transmission Security |
| **GAP-04** | S3 uploads lack versioning against overwrites | `aws_s3_bucket_versioning` set to `Enabled` + Public Access Block | Denies S3 versioning configurations not set to `Enabled` | **§ 164.308(a)(7)** Contingency Plan / Backup |
| **GAP-05** | Lambda runs outside VPC with unrestricted network | Attached Lambda to `aws_subnet.private[*]` + HTTPS-only Security Group | Denies Lambda functions missing `vpc_config` | **§ 164.312(e)(1)** Transmission Security |
| **GAP-06** | Lambda lacks concurrency limits, DLQ, and tracing | Set `reserved_concurrent_executions = 10`, KMS SQS DLQ, Active X-Ray | Denies Lambda functions without `Active` X-Ray tracing | **§ 164.308(a)(7)** Availability & **§ 164.312(b)** |
| **GAP-07** | Lambda IAM role uses wildcard `dynamodb:*` & `s3:*` | Scoped least-privilege actions (`PutItem`, `GetItem`, `UpdateItem`, `PutObject`, `GetObject`) | Denies any `aws_iam_role_policy` containing `:*` | **§ 164.312(a)(1)** Access Control (Minimum Necessary) |
| **GAP-08** | API Gateway lacks access logs and rate throttling | Structured CloudWatch access logs (6-year retention) + route throttling (`25 req/s`) | Denies API Gateway stages missing `access_log_settings` | **§ 164.312(b)** Audit Controls & **§ 164.530(j)** |

## Architecture Layers
1. **Infrastructure Baseline (`terraform/grc_baseline.tf` & `terraform/main.tf`):** Provisions customer-managed encryption, network isolation, 6-year (2,192-day) log retention per `45 CFR § 164.530(j)`, and an immutable S3 Object Lock (`GOVERNANCE` mode) GRC evidence vault.
2. **Policy-as-Code (`policy/hipaa.rego`):** Evaluates Terraform configurations prior to deployment and fails closed if any developer attempts to introduce wildcard IAM privileges, unencrypted storage, or disabled audit logs.
3. **CI/CD Evidence Pipeline (`.github/workflows/grc-gate.yml`):** Runs `terraform validate`, `Conftest`, and `Checkov` automatically on every push and pull request, exporting SARIF compliance artifacts with 90-day retention.
4. **Machine-Readable Governance (`oscal/component-definition.json`):** Documents every implemented technical safeguard in NIST OSCAL 1.1.2 format for automated GRC ingestion.
5. 

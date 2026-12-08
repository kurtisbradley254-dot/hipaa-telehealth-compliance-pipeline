package main

# =============================================================================
# HIPAA Security Rule Policy-as-Code Suite (OPA / Conftest)
# Evaluates Terraform HCL configurations prior to deployment
# =============================================================================

# GAP-01 & GAP-02: Require Customer-Managed KMS Keys (CMK) for DynamoDB and S3
# HIPAA 45 CFR § 164.312(a)(2)(iv) — Encryption and Decryption
deny[msg] {
  table := input.resource.aws_dynamodb_table[name]
  not table.server_side_encryption.kms_key_arn
  msg := sprintf("[HIPAA § 164.312(a)(2)(iv)] DynamoDB table '%s' must specify a customer-managed KMS key (kms_key_arn).", [name])
}

deny[msg] {
  sse := input.resource.aws_s3_bucket_server_side_encryption_configuration[name]
  rule := sse.rule[_]
  rule.apply_server_side_encryption_by_default.sse_algorithm != "aws:kms"
  msg := sprintf("[HIPAA § 164.312(a)(2)(iv)] S3 bucket encryption '%s' must enforce aws:kms.", [name])
}

# GAP-01: Require Automatic KMS Key Rotation
# HIPAA 45 CFR § 164.312(a)(2)(iv)
deny[msg] {
  key := input.resource.aws_kms_key[name]
  key.enable_key_rotation != true
  msg := sprintf("[HIPAA § 164.312(a)(2)(iv)] KMS key '%s' must have enable_key_rotation = true.", [name])
}

# GAP-03: Require TLS-Only Transport Policy on S3 Buckets
# HIPAA 45 CFR § 164.312(e)(1) — Transmission Security
deny[msg] {
  pol := input.resource.aws_s3_bucket_policy[name]
  not contains(pol.policy, "aws:SecureTransport")
  msg := sprintf("[HIPAA § 164.312(e)(1)] S3 bucket policy '%s' must explicitly enforce aws:SecureTransport.", [name])
}

# GAP-04: Require S3 Bucket Versioning for ePHI Recoverability
# HIPAA 45 CFR § 164.308(a)(7) — Contingency Plan / Data Backup
deny[msg] {
  ver := input.resource.aws_s3_bucket_versioning[name]
  ver.versioning_configuration.status != "Enabled"
  msg := sprintf("[HIPAA § 164.308(a)(7)] S3 bucket versioning '%s' must be set to Enabled.", [name])
}

# GAP-05 & GAP-06: Require Lambda VPC Isolation and Active X-Ray Tracing
# HIPAA 45 CFR § 164.312(e)(1) & § 164.312(b)
deny[msg] {
  fn := input.resource.aws_lambda_function[name]
  not fn.vpc_config
  msg := sprintf("[HIPAA § 164.312(e)(1)] Lambda function '%s' must be deployed inside a private VPC (vpc_config required).", [name])
}

deny[msg] {
  fn := input.resource.aws_lambda_function[name]
  fn.tracing_config.mode != "Active"
  msg := sprintf("[HIPAA § 164.312(b)] Lambda function '%s' must enable Active X-Ray tracing.", [name])
}

# GAP-07: Block Wildcard IAM Actions (Enforce Minimum Necessary)
# HIPAA 45 CFR § 164.312(a)(1) — Access Control
deny[msg] {
  pol := input.resource.aws_iam_role_policy[name]
  contains(pol.policy, ":*")
  msg := sprintf("[HIPAA § 164.312(a)(1)] IAM inline policy '%s' contains prohibited wildcard action (:*).", [name])
}

# GAP-08: Require API Gateway Access Logging
# HIPAA 45 CFR § 164.312(b) — Audit Controls
deny[msg] {
  stage := input.resource.aws_apigatewayv2_stage[name]
  not stage.access_log_settings
  msg := sprintf("[HIPAA § 164.312(b)] API Gateway stage '%s' must configure access_log_settings.", [name])
}

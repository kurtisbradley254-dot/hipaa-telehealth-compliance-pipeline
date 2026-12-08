package main

import rego.v1

# =============================================================================
# HIPAA Security Rule Policy-as-Code Suite (OPA / Conftest)
# Evaluates Terraform HCL/JSON configurations prior to deployment
# =============================================================================

# GAP-01 & GAP-02: Require Customer-Managed KMS Keys (CMK) for S3 and DynamoDB
# HIPAA 45 CFR § 164.312(a)(2)(iv) — Encryption and Decryption
deny contains msg if {
  some name, table in input.resource.aws_dynamodb_table
  not table.server_side_encryption.kms_key_arn
  msg := sprintf("[HIPAA § 164.312(a)(2)(iv)] DynamoDB table '%s' must specify a customer-managed KMS key (kms_key_arn).", [name])
}

deny contains msg if {
  some name, sse in input.resource.aws_s3_bucket_server_side_encryption_configuration
  rule := sse.rule[_]
  rule.apply_server_side_encryption_by_default.sse_algorithm != "aws:kms"
  msg := sprintf("[HIPAA § 164.312(a)(2)(iv)] S3 bucket encryption '%s' must enforce aws:kms.", [name])
}

# GAP-01: Require Automatic KMS Key Rotation
# HIPAA 45 CFR § 164.312(a)(2)(iv)
deny contains msg if {
  some name, key in input.resource.aws_kms_key
  key.enable_key_rotation != true
  msg := sprintf("[HIPAA § 164.312(a)(2)(iv)] KMS key '%s' must have enable_key_rotation = true.", [name])
}

# GAP-04: Require S3 Bucket Versioning for ePHI Recoverability
# HIPAA 45 CFR § 164.308(a)(7) — Contingency Plan / Data Backup
deny contains msg if {
  some name, ver in input.resource.aws_s3_bucket_versioning
  ver.versioning_configuration.status != "Enabled"
  msg := sprintf("[HIPAA § 164.308(a)(7)] S3 bucket versioning '%s' must be set to Enabled.", [name])
}

# GAP-05 & GAP-06: Require Lambda VPC Isolation and Active X-Ray Tracing
# HIPAA 45 CFR § 164.312(e)(1) & § 164.312(b)
deny contains msg if {
  some name, fn in input.resource.aws_lambda_function
  not fn.vpc_config
  msg := sprintf("[HIPAA § 164.312(e)(1)] Lambda function '%s' must be deployed inside a private VPC (vpc_config required).", [name])
}

deny contains msg if {
  some name, fn in input.resource.aws_lambda_function
  fn.tracing_config.mode != "Active"
  msg := sprintf("[HIPAA § 164.312(b)] Lambda function '%s' must enable Active X-Ray tracing.", [name])
}

# GAP-07: Block Wildcard IAM Actions (Enforce Minimum Necessary)
# HIPAA 45 CFR § 164.312(a)(1) — Access Control
deny contains msg if {
  some name, pol in input.resource.aws_iam_role_policy
  contains(pol.policy, ":*")
  msg := sprintf("[HIPAA § 164.312(a)(1)] IAM inline policy '%s' contains prohibited wildcard action (:*).", [name])
}

# GAP-08: Require API Gateway Access Logging
# HIPAA 45 CFR § 164.312(b) — Audit Controls
deny contains msg if {
  some name, stage in input.resource.aws_apigatewayv2_stage
  not stage.access_log_settings
  msg := sprintf("[HIPAA § 164.312(b)] API Gateway stage '%s' must configure access_log_settings.", [name])
}

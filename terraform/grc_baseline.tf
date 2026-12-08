###############################################################################
# GRC Baseline Layer — HIPAA Security Rule Controls (Acme Health)
# Maps to: 45 CFR § 164.308, § 164.310, § 164.312
###############################################################################

data "aws_caller_identity" "current" {}

# -----------------------------------------------------------------------------
# GAP-01 & GAP-02: Customer-Managed KMS Key (CMK) with Automatic Rotation
# HIPAA § 164.312(a)(2)(iv) — Encryption and Decryption
# -----------------------------------------------------------------------------
resource "aws_kms_key" "phi_cmk" {
  description             = "Customer-managed KMS key for Acme Health ePHI at rest"
  deletion_window_in_days = 30
  enable_key_rotation     = true

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "EnableRootAccountPermissions"
        Effect = "Allow"
        Principal = {
          AWS = "arn:aws:iam::${data.aws_caller_identity.current.account_id}:root"
        }
        Action   = "kms:*"
        Resource = "*"
      },
      {
        Sid    = "AllowCloudWatchLogsEncryption"
        Effect = "Allow"
        Principal = {
          Service = "logs.${var.aws_region}.amazonaws.com"
        }
        Action = [
          "kms:Encrypt*",
          "kms:Decrypt*",
          "kms:ReEncrypt*",
          "kms:GenerateDataKey*",
          "kms:Describe*"
        ]
        Resource = "*"
      }
    ]
  })
}

resource "aws_kms_alias" "phi_cmk" {
  name          = "alias/${local.name_prefix}-phi-cmk-${local.suffix}"
  target_key_id = aws_kms_key.phi_cmk.key_id
}

# -----------------------------------------------------------------------------
# GAP-01, GAP-03, GAP-04: Hardened S3 Uploads Bucket (CMK, Versioning, TLS-Only)
# HIPAA § 164.312(a)(2)(iv), § 164.312(e)(1), § 164.308(a)(7)
# -----------------------------------------------------------------------------
resource "aws_s3_bucket_server_side_encryption_configuration" "uploads" {
  bucket = aws_s3_bucket.uploads.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.phi_cmk.arn
    }
    bucket_key_enabled = true
  }
}

resource "aws_s3_bucket_versioning" "uploads" {
  bucket = aws_s3_bucket.uploads.id

  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_public_access_block" "uploads" {
  bucket                  = aws_s3_bucket.uploads.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_policy" "uploads_tls_only" {
  bucket = aws_s3_bucket.uploads.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "DenyInsecureTransport"
        Effect    = "Deny"
        Principal = "*"
        Action    = "s3:*"
        Resource = [
          aws_s3_bucket.uploads.arn,
          "${aws_s3_bucket.uploads.arn}/*"
        ]
        Condition = {
          Bool = {
            "aws:SecureTransport" = "false"
          }
        }
      }
    ]
  })
}

# -----------------------------------------------------------------------------
# GAP-05 & GAP-06: Lambda VPC Security Group, DLQ, and VPC Execution Role
# HIPAA § 164.312(e)(1) & § 164.308(a)(7)
# -----------------------------------------------------------------------------
resource "aws_security_group" "lambda_vpc" {
  name        = "${local.name_prefix}-lambda-sg-${local.suffix}"
  description = "Restrictive egress-only security group for HIPAA intake Lambda"
  vpc_id      = aws_vpc.main.id

  egress {
    description = "HTTPS egress to AWS service endpoints"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_iam_role_policy_attachment" "lambda_vpc_access" {
  role       = aws_iam_role.lambda.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWSLambdaVPCAccessExecutionRole"
}

resource "aws_sqs_queue" "lambda_dlq" {
  name              = "${local.name_prefix}-intake-dlq-${local.suffix}"
  kms_master_key_id = aws_kms_key.phi_cmk.id
}

resource "aws_iam_role_policy" "lambda_dlq_and_xray" {
  name = "intake-dlq-xray-least-privilege"
  role = aws_iam_role.lambda.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["sqs:SendMessage"]
        Resource = aws_sqs_queue.lambda_dlq.arn
      },
      {
        Effect   = "Allow"
        Action   = ["xray:PutTraceSegments", "xray:PutTelemetryRecords"]
        Resource = "*"
      }
    ]
  })
}

# -----------------------------------------------------------------------------
# GAP-08 & Continuous Audit: API Gateway Access Logs + Immutable Evidence Vault
# HIPAA § 164.312(b) — Audit Controls & 6-Year Retention (§ 164.530(j))
# -----------------------------------------------------------------------------
resource "aws_cloudwatch_log_group" "apigw_access" {
  name              = "/aws/apigateway/${local.name_prefix}-intake-${local.suffix}"
  retention_in_days = 2192 # 6 years per HIPAA 45 CFR § 164.530(j)
  kms_key_id        = aws_kms_key.phi_cmk.arn
}

resource "aws_s3_bucket" "grc_evidence_vault" {
  bucket              = "${local.name_prefix}-evidence-vault-${local.suffix}"
  object_lock_enabled = true
}

resource "aws_s3_bucket_versioning" "grc_evidence_vault" {
  bucket = aws_s3_bucket.grc_evidence_vault.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "grc_evidence_vault" {
  bucket = aws_s3_bucket.grc_evidence_vault.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.phi_cmk.arn
    }
  }
}

resource "aws_s3_bucket_public_access_block" "grc_evidence_vault" {
  bucket                  = aws_s3_bucket.grc_evidence_vault.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_object_lock_configuration" "grc_evidence_vault" {
  bucket = aws_s3_bucket.grc_evidence_vault.id
  rule {
    default_retention {
      mode = "GOVERNANCE"
      days = 2192
    }
  }
}

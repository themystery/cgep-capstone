######################################################################
# Evidence vault — S3 + Object Lock (WORM) for signed pipeline evidence.
# Every pipeline run lands under runs/<run_id>/.
#
# Lock mode: GOVERNANCE by default (lab). Objects are still immutable to
# every principal except account root (see DenyGovernanceBypassExceptRoot),
# while the lab account can still be torn down. Production evidence should
# run COMPLIANCE with >= 2190 days (HIPAA 164.316(b)(2) six-year retention):
# not even root can shorten it.
#
# SOC 2 CC7.2/CC4.1 | HIPAA 164.312(b),(c)(1), 164.316(b)(2) | CMMC AU.L2-3.3.8
######################################################################

variable "evidence_lock_mode" {
  type        = string
  description = "GOVERNANCE for lab work; COMPLIANCE for real evidence (irreversible)."
  default     = "GOVERNANCE"
  validation {
    condition     = contains(["GOVERNANCE", "COMPLIANCE"], var.evidence_lock_mode)
    error_message = "evidence_lock_mode must be GOVERNANCE or COMPLIANCE."
  }
}

variable "evidence_retention_days" {
  type        = number
  description = "Default Object Lock retention per object. 1 for labs; 2190 (6 yrs, HIPAA 164.316) for real."
  default     = 1
}

locals {
  account_root_arn = "arn:${local.partition}:iam::${local.account_id}:root"
}

# Dedicated key: evidence custody separate from PHI custody.
# Also encrypts CloudTrail log files + the CloudTrail log group
# (cloudtrail.tf) and the security-alerts SNS topic (monitoring.tf), so
# the key policy lets those services use it — each scoped to this account.
# The gh-apply CI role is denied administration of this key (oidc-trust.tf).
data "aws_iam_policy_document" "evidence_key" {
  statement {
    sid       = "EnableAccountAdministration"
    effect    = "Allow"
    actions   = ["kms:*"]
    resources = ["*"]
    principals {
      type        = "AWS"
      identifiers = [local.account_root_arn]
    }
  }

  statement {
    sid       = "AllowCloudTrailEncrypt"
    effect    = "Allow"
    actions   = ["kms:GenerateDataKey*"]
    resources = ["*"]
    principals {
      type        = "Service"
      identifiers = ["cloudtrail.amazonaws.com"]
    }
    condition {
      test     = "StringLike"
      variable = "kms:EncryptionContext:aws:cloudtrail:arn"
      values   = ["arn:${local.partition}:cloudtrail:*:${local.account_id}:trail/*"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceArn"
      values   = [local.trail_arn]
    }
  }

  statement {
    sid       = "AllowCloudTrailDescribeKey"
    effect    = "Allow"
    actions   = ["kms:DescribeKey"]
    resources = ["*"]
    principals {
      type        = "Service"
      identifiers = ["cloudtrail.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceArn"
      values   = [local.trail_arn]
    }
  }

  # CloudWatch Logs encrypts the CloudTrail log group with this key.
  statement {
    sid    = "AllowCloudWatchLogs"
    effect = "Allow"
    actions = [
      "kms:Encrypt*",
      "kms:Decrypt*",
      "kms:ReEncrypt*",
      "kms:GenerateDataKey*",
      "kms:Describe*",
    ]
    resources = ["*"]
    principals {
      type        = "Service"
      identifiers = ["logs.${local.region}.amazonaws.com"]
    }
    condition {
      test     = "ArnLike"
      variable = "kms:EncryptionContext:aws:logs:arn"
      values   = ["arn:${local.partition}:logs:${local.region}:${local.account_id}:log-group:*"]
    }
  }

  # CloudWatch alarms publish to the KMS-encrypted security-alerts topic.
  statement {
    sid       = "AllowCloudWatchAlarmsToEncryptedSns"
    effect    = "Allow"
    actions   = ["kms:Decrypt", "kms:GenerateDataKey*"]
    resources = ["*"]
    principals {
      type        = "Service"
      identifiers = ["cloudwatch.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [local.account_id]
    }
  }
}

resource "aws_kms_key" "evidence" {
  description             = "${local.name_prefix} CMK for audit evidence (vault + CloudTrail)"
  enable_key_rotation     = true
  rotation_period_in_days = 365
  deletion_window_in_days = 30
  policy                  = data.aws_iam_policy_document.evidence_key.json
}

resource "aws_kms_alias" "evidence" {
  name          = "alias/acme-health-evidence-${local.suffix}"
  target_key_id = aws_kms_key.evidence.key_id
}

resource "aws_s3_bucket" "evidence_vault" {
  # Deliberately NOT under the "acme-health-intake-*" prefix the apply role controls.
  bucket              = "acme-health-evidence-vault-${local.suffix}"
  object_lock_enabled = true # must be set at creation
}

resource "aws_s3_bucket_versioning" "evidence_vault" {
  bucket = aws_s3_bucket.evidence_vault.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_object_lock_configuration" "evidence_vault" {
  bucket = aws_s3_bucket.evidence_vault.id
  rule {
    default_retention {
      mode = var.evidence_lock_mode
      days = var.evidence_retention_days
    }
  }
  depends_on = [aws_s3_bucket_versioning.evidence_vault]
}

resource "aws_s3_bucket_server_side_encryption_configuration" "evidence_vault" {
  bucket = aws_s3_bucket.evidence_vault.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.evidence.arn
    }
    bucket_key_enabled = true
  }
}

resource "aws_s3_bucket_public_access_block" "evidence_vault" {
  bucket                  = aws_s3_bucket.evidence_vault.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

data "aws_iam_policy_document" "evidence_vault" {
  statement {
    sid       = "DenyInsecureTransport"
    effect    = "Deny"
    actions   = ["s3:*"]
    resources = [aws_s3_bucket.evidence_vault.arn, "${aws_s3_bucket.evidence_vault.arn}/*"]
    principals {
      type        = "*"
      identifiers = ["*"]
    }
    condition {
      test     = "Bool"
      variable = "aws:SecureTransport"
      values   = ["false"]
    }
  }

  statement {
    sid       = "DenyBucketDeletionExceptRoot"
    effect    = "Deny"
    actions   = ["s3:DeleteBucket"]
    resources = [aws_s3_bucket.evidence_vault.arn]
    principals {
      type        = "*"
      identifiers = ["*"]
    }
    condition {
      test     = "StringNotEquals"
      variable = "aws:PrincipalArn"
      values   = [local.account_root_arn]
    }
  }

  # Makes GOVERNANCE mode meaningful: only root can shorten/override retention.
  statement {
    sid       = "DenyGovernanceBypassExceptRoot"
    effect    = "Deny"
    actions   = ["s3:BypassGovernanceRetention"]
    resources = ["${aws_s3_bucket.evidence_vault.arn}/*"]
    principals {
      type        = "*"
      identifiers = ["*"]
    }
    condition {
      test     = "StringNotEquals"
      variable = "aws:PrincipalArn"
      values   = [local.account_root_arn]
    }
  }
}

resource "aws_s3_bucket_policy" "evidence_vault" {
  bucket = aws_s3_bucket.evidence_vault.id
  policy = data.aws_iam_policy_document.evidence_vault.json
  depends_on = [
    aws_s3_bucket_public_access_block.evidence_vault,
    aws_s3_bucket_object_lock_configuration.evidence_vault,
  ]
}

# Upload-only access for CI: write + head-object under runs/, nothing else.
data "aws_iam_policy_document" "evidence_writer" {
  statement {
    sid       = "WriteEvidence"
    effect    = "Allow"
    actions   = ["s3:PutObject", "s3:GetObject", "s3:GetObjectVersion"]
    resources = ["${aws_s3_bucket.evidence_vault.arn}/runs/*"]
  }
  statement {
    sid       = "ListRuns"
    effect    = "Allow"
    actions   = ["s3:ListBucket"]
    resources = [aws_s3_bucket.evidence_vault.arn]
    condition {
      test     = "StringLike"
      variable = "s3:prefix"
      values   = ["runs/*"]
    }
  }
  statement {
    sid       = "UseEvidenceKey"
    effect    = "Allow"
    actions   = ["kms:GenerateDataKey", "kms:Decrypt"]
    resources = [aws_kms_key.evidence.arn]
  }
}

resource "aws_iam_policy" "evidence_writer" {
  name   = "${local.name_prefix}-evidence-writer"
  policy = data.aws_iam_policy_document.evidence_writer.json
}

resource "aws_iam_role_policy_attachment" "gh_plan_evidence" {
  role       = aws_iam_role.gh_plan.name
  policy_arn = aws_iam_policy.evidence_writer.arn
}

resource "aws_iam_role_policy_attachment" "gh_apply_evidence" {
  role       = aws_iam_role.gh_apply.name
  policy_arn = aws_iam_policy.evidence_writer.arn
}

output "evidence_vault_name" {
  value       = aws_s3_bucket.evidence_vault.id
  description = "Set as GitHub repo variable EVIDENCE_VAULT."
}

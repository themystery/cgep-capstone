######################################################################
# GitHub Actions OIDC trust — keyless CI auth for the evidence pipeline.
#
#   gh-plan   any branch/PR  -> ReadOnly + vault upload, PHI reads denied
#   gh-apply  main / production environment only -> manage workload
#
# Bootstrap: apply this file (and the vault/trail) once as an admin.
# gh-apply cannot modify its own roles, the vault, or the trail bucket.
#
# SOC 2 CC6.1/CC6.3 | HIPAA 164.312(a)(1),(d) | CMMC AC.L2-3.1.5, IA.L2-3.5.2
######################################################################

variable "github_org" {
  type        = string
  description = "GitHub owner of the capstone repo."
}

variable "github_repo" {
  type    = string
  default = "cgep-capstone"
}

variable "create_github_oidc_provider" {
  type        = bool
  description = "false when the account already has the GitHub OIDC provider (it does — created in the oidc-trust lab)."
  default     = false
}

resource "aws_iam_openid_connect_provider" "github" {
  count           = var.create_github_oidc_provider ? 1 : 0
  url             = "https://token.actions.githubusercontent.com"
  client_id_list  = ["sts.amazonaws.com"]
  thumbprint_list = ["6938fd4d98bab03faadb97b34396831e3780aea1"]
}

data "aws_iam_openid_connect_provider" "github" {
  count = var.create_github_oidc_provider ? 0 : 1
  url   = "https://token.actions.githubusercontent.com"
}

locals {
  github_oidc_provider_arn = (var.create_github_oidc_provider
    ? aws_iam_openid_connect_provider.github[0].arn
  : data.aws_iam_openid_connect_provider.github[0].arn)

  # Both sub formats: legacy, and repos created after Jul 15 2026 (owner/repo IDs).
  gh_sub_prefixes = [
    "repo:${var.github_org}/${var.github_repo}",
    "repo:${var.github_org}@*/${var.github_repo}@*",
  ]

  gh_role_arns = [
    "arn:${local.partition}:iam::${local.account_id}:role/${local.name_prefix}-gh-plan",
    "arn:${local.partition}:iam::${local.account_id}:role/${local.name_prefix}-gh-apply",
  ]
}

# ---------------------------------------------------------- Trust policies

data "aws_iam_policy_document" "gh_plan_trust" {
  statement {
    effect  = "Allow"
    actions = ["sts:AssumeRoleWithWebIdentity"]
    principals {
      type        = "Federated"
      identifiers = [local.github_oidc_provider_arn]
    }
    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:aud"
      values   = ["sts.amazonaws.com"]
    }
    condition {
      test     = "StringLike"
      variable = "token.actions.githubusercontent.com:sub"
      values   = [for p in local.gh_sub_prefixes : "${p}:*"]
    }
  }
}

data "aws_iam_policy_document" "gh_apply_trust" {
  statement {
    effect  = "Allow"
    actions = ["sts:AssumeRoleWithWebIdentity"]
    principals {
      type        = "Federated"
      identifiers = [local.github_oidc_provider_arn]
    }
    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:aud"
      values   = ["sts.amazonaws.com"]
    }
    # Only main branch or the protected 'production' environment can apply.
    condition {
      test     = "StringLike"
      variable = "token.actions.githubusercontent.com:sub"
      values = flatten([for p in local.gh_sub_prefixes : [
        "${p}:ref:refs/heads/main",
        "${p}:environment:production",
      ]])
    }
  }
}

# ------------------------------------------------------------------- Roles

resource "aws_iam_role" "gh_plan" {
  name                 = "${local.name_prefix}-gh-plan"
  assume_role_policy   = data.aws_iam_policy_document.gh_plan_trust.json
  max_session_duration = 3600
}

resource "aws_iam_role" "gh_apply" {
  name                 = "${local.name_prefix}-gh-apply"
  assume_role_policy   = data.aws_iam_policy_document.gh_apply_trust.json
  max_session_duration = 3600
}

# Both roles need to read everything to run `terraform plan` / refresh.
resource "aws_iam_role_policy_attachment" "gh_plan_readonly" {
  role       = aws_iam_role.gh_plan.name
  policy_arn = "arn:aws:iam::aws:policy/ReadOnlyAccess"
}

resource "aws_iam_role_policy_attachment" "gh_apply_readonly" {
  role       = aws_iam_role.gh_apply.name
  policy_arn = "arn:aws:iam::aws:policy/ReadOnlyAccess"
}

# ReadOnlyAccess includes data-plane reads. A PR pipeline must never read PHI.
resource "aws_iam_role_policy" "gh_plan_deny_phi" {
  name = "deny-phi-data-reads"
  role = aws_iam_role.gh_plan.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid    = "DenyPhiDataPlane"
      Effect = "Deny"
      Action = [
        "dynamodb:GetItem", "dynamodb:BatchGetItem", "dynamodb:Query",
        "dynamodb:Scan", "dynamodb:PartiQLSelect",
        "s3:GetObject", "s3:GetObjectVersion",
      ]
      Resource = [
        aws_dynamodb_table.intake.arn,
        "${aws_s3_bucket.uploads.arn}/*",
      ]
    }]
  })
}

# ---------------------------------- Apply permissions (scoped to workload)

data "aws_iam_policy_document" "gh_apply" {
  statement {
    sid    = "ManageWorkloadServices"
    effect = "Allow"
    actions = [
      "lambda:*", "apigateway:*", "dynamodb:*", "sqs:*", "logs:*",
      "xray:*", "ec2:*",
    ]
    resources = ["*"]
    condition {
      test     = "StringEquals"
      variable = "aws:RequestedRegion"
      values   = [local.region]
    }
  }

  statement {
    sid     = "ManageWorkloadBuckets"
    effect  = "Allow"
    actions = ["s3:*"]
    resources = [
      "arn:${local.partition}:s3:::${local.name_prefix}-*",
      "arn:${local.partition}:s3:::${local.name_prefix}-*/*",
    ]
  }

  statement {
    sid    = "ManageKeys"
    effect = "Allow"
    actions = [
      "kms:CreateKey", "kms:CreateAlias", "kms:DeleteAlias", "kms:UpdateAlias",
      "kms:PutKeyPolicy", "kms:EnableKeyRotation", "kms:TagResource", "kms:UntagResource",
      "kms:ScheduleKeyDeletion", "kms:CreateGrant", "kms:Encrypt", "kms:Decrypt",
      "kms:GenerateDataKey*", "kms:Describe*", "kms:Get*", "kms:List*",
    ]
    resources = ["*"]
  }

  statement {
    sid    = "ManageWorkloadRoles"
    effect = "Allow"
    actions = [
      "iam:CreateRole", "iam:DeleteRole", "iam:UpdateRole", "iam:UpdateAssumeRolePolicy",
      "iam:TagRole", "iam:UntagRole",
      "iam:PutRolePolicy", "iam:DeleteRolePolicy",
      "iam:AttachRolePolicy", "iam:DetachRolePolicy",
    ]
    resources = ["arn:${local.partition}:iam::${local.account_id}:role/${local.name_prefix}-*"]
  }

  statement {
    sid       = "PassWorkloadRolesToLambda"
    effect    = "Allow"
    actions   = ["iam:PassRole"]
    resources = ["arn:${local.partition}:iam::${local.account_id}:role/${local.name_prefix}-*"]
    condition {
      test     = "StringEquals"
      variable = "iam:PassedToService"
      values   = ["lambda.amazonaws.com"]
    }
  }

  # Anti-escalation: the pipeline can never modify its own trust or permissions.
  statement {
    sid    = "DenySelfModification"
    effect = "Deny"
    actions = [
      "iam:Update*", "iam:Put*", "iam:Delete*", "iam:Attach*",
      "iam:Detach*", "iam:Tag*", "iam:Untag*", "iam:Create*",
    ]
    resources = local.gh_role_arns
  }

  # The pipeline cannot stop or reconfigure the trail that audits it.
  statement {
    sid    = "DenyAuditTampering"
    effect = "Deny"
    actions = [
      "cloudtrail:StopLogging", "cloudtrail:DeleteTrail",
      "cloudtrail:UpdateTrail", "cloudtrail:PutEventSelectors",
    ]
    resources = ["*"]
  }

  # The pipeline cannot administer, disable or delete the audit-custody key,
  # nor grant itself new uses of it. SOC 2 CC6.1, CC7.2 | NIST sc-12
  statement {
    sid    = "DenyEvidenceKeyAdministration"
    effect = "Deny"
    actions = [
      "kms:PutKeyPolicy", "kms:ScheduleKeyDeletion", "kms:CancelKeyDeletion",
      "kms:DisableKey", "kms:EnableKey", "kms:DisableKeyRotation",
      "kms:CreateGrant", "kms:RevokeGrant", "kms:RetireGrant",
      "kms:UpdateKeyDescription", "kms:UpdatePrimaryRegion",
      "kms:CreateAlias", "kms:DeleteAlias", "kms:UpdateAlias",
      "kms:TagResource", "kms:UntagResource",
    ]
    resources = [aws_kms_key.evidence.arn]
  }

  # The pipeline cannot delete, shorten retention of, or decrypt-detach the
  # audit log groups. SOC 2 CC7.2 | NIST au-9
  statement {
    sid    = "DenyAuditLogTampering"
    effect = "Deny"
    actions = [
      "logs:DeleteLogGroup", "logs:DeleteLogStream",
      "logs:PutRetentionPolicy", "logs:DeleteRetentionPolicy",
      "logs:DisassociateKmsKey", "logs:AssociateKmsKey",
      "logs:DeleteMetricFilter", "logs:PutMetricFilter",
      "logs:DeleteSubscriptionFilter", "logs:PutSubscriptionFilter",
    ]
    resources = [
      aws_cloudwatch_log_group.api_access.arn,
      "${aws_cloudwatch_log_group.api_access.arn}:*",
      aws_cloudwatch_log_group.cloudtrail.arn,
      "${aws_cloudwatch_log_group.cloudtrail.arn}:*",
    ]
  }
}

resource "aws_iam_role_policy" "gh_apply" {
  name   = "workload-apply"
  role   = aws_iam_role.gh_apply.id
  policy = data.aws_iam_policy_document.gh_apply.json
}

output "gh_plan_role_arn" {
  value       = aws_iam_role.gh_plan.arn
  description = "Set as GitHub repo variable AWS_ROLE_ARN (PR / plan jobs)."
}

output "gh_apply_role_arn" {
  value       = aws_iam_role.gh_apply.arn
  description = "Set as GitHub variable AWS_APPLY_ROLE_ARN (main / apply job)."
}

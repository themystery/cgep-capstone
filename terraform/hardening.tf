######################################################################
# New resources that close the GAPS.md findings on the starter workload.
# Changes to the starter's own resources live in hardening_override.tf.
######################################################################

######################################################################
# S3 uploads bucket — GAP-01, GAP-03, GAP-04
######################################################################

# GAP-01: SSE-KMS with customer CMK
# HIPAA 164.312(a)(2)(iv) | SOC 2 CC6.1 | CMMC SC.L2-3.13.11
resource "aws_s3_bucket_server_side_encryption_configuration" "uploads" {
  bucket = aws_s3_bucket.uploads.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.phi.arn
    }
    bucket_key_enabled = true
  }
}

# Explicit (not just AWS-default) public access block — auditable evidence.
resource "aws_s3_bucket_public_access_block" "uploads" {
  bucket                  = aws_s3_bucket.uploads.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

# GAP-03: deny non-TLS and TLS < 1.2
# HIPAA 164.312(e)(1) | SOC 2 CC6.7 | CMMC SC.L2-3.13.8
data "aws_iam_policy_document" "uploads_tls_only" {
  statement {
    sid       = "DenyInsecureTransport"
    effect    = "Deny"
    actions   = ["s3:*"]
    resources = [aws_s3_bucket.uploads.arn, "${aws_s3_bucket.uploads.arn}/*"]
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
    sid       = "DenyOutdatedTLS"
    effect    = "Deny"
    actions   = ["s3:*"]
    resources = [aws_s3_bucket.uploads.arn, "${aws_s3_bucket.uploads.arn}/*"]
    principals {
      type        = "*"
      identifiers = ["*"]
    }
    condition {
      test     = "NumericLessThan"
      variable = "s3:TlsVersion"
      values   = ["1.2"]
    }
  }
}

resource "aws_s3_bucket_policy" "uploads" {
  bucket     = aws_s3_bucket.uploads.id
  policy     = data.aws_iam_policy_document.uploads_tls_only.json
  depends_on = [aws_s3_bucket_public_access_block.uploads]
}

# GAP-04: versioning
# HIPAA 164.308(a)(7) | SOC 2 A1.2 | CMMC MP.L2-3.8.9
resource "aws_s3_bucket_versioning" "uploads" {
  bucket = aws_s3_bucket.uploads.id
  versioning_configuration {
    status = "Enabled"
  }
}

######################################################################
# GAP-05: private networking for the Lambda
# Private subnets have no NAT, so the Lambda reaches S3/DynamoDB only via
# gateway endpoints (free; traffic never leaves the AWS network).
# HIPAA 164.312(e)(1) | SOC 2 CC6.6 | CMMC SC.L2-3.13.1
######################################################################

resource "aws_route_table" "private" {
  vpc_id = aws_vpc.main.id
  tags   = { Name = "${local.name_prefix}-private-rt" }
}

resource "aws_route_table_association" "private" {
  count          = 2
  subnet_id      = aws_subnet.private[count.index].id
  route_table_id = aws_route_table.private.id
}

resource "aws_vpc_endpoint" "s3" {
  vpc_id            = aws_vpc.main.id
  service_name      = "com.amazonaws.${local.region}.s3"
  vpc_endpoint_type = "Gateway"
  route_table_ids   = [aws_route_table.private.id]
  tags              = { Name = "${local.name_prefix}-s3-endpoint" }
}

resource "aws_vpc_endpoint" "dynamodb" {
  vpc_id            = aws_vpc.main.id
  service_name      = "com.amazonaws.${local.region}.dynamodb"
  vpc_endpoint_type = "Gateway"
  route_table_ids   = [aws_route_table.private.id]
  tags              = { Name = "${local.name_prefix}-dynamodb-endpoint" }
}

# No inline rules: the provider strips AWS's default allow-all egress.
resource "aws_security_group" "lambda" {
  name        = "${local.name_prefix}-lambda-${local.suffix}"
  description = "Intake Lambda: HTTPS egress to S3 and DynamoDB endpoints only"
  vpc_id      = aws_vpc.main.id
}

resource "aws_vpc_security_group_egress_rule" "lambda_s3" {
  security_group_id = aws_security_group.lambda.id
  description       = "HTTPS to S3 gateway endpoint"
  prefix_list_id    = aws_vpc_endpoint.s3.prefix_list_id
  ip_protocol       = "tcp"
  from_port         = 443
  to_port           = 443
}

resource "aws_vpc_security_group_egress_rule" "lambda_dynamodb" {
  security_group_id = aws_security_group.lambda.id
  description       = "HTTPS to DynamoDB gateway endpoint"
  prefix_list_id    = aws_vpc_endpoint.dynamodb.prefix_list_id
  ip_protocol       = "tcp"
  from_port         = 443
  to_port           = 443
}

resource "aws_iam_role_policy_attachment" "lambda_vpc" {
  role       = aws_iam_role.lambda.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWSLambdaVPCAccessExecutionRole"
}

######################################################################
# GAP-07: least-privilege policy for the intake Lambda, attached by
# aws_iam_role_policy.lambda_inline in hardening_override.tf.
# Exactly what handler.py does: PutItem, PutObject under uploads/, DLQ send,
# PHI-key use only through S3 / DynamoDB / SQS.
# HIPAA 164.312(a)(1) | SOC 2 CC6.3 | CMMC AC.L2-3.1.5
######################################################################

data "aws_iam_policy_document" "lambda_inline" {
  statement {
    sid       = "WriteSubmissions"
    actions   = ["dynamodb:PutItem"]
    resources = [aws_dynamodb_table.intake.arn]
  }

  statement {
    sid       = "WriteUploads"
    actions   = ["s3:PutObject"]
    resources = ["${aws_s3_bucket.uploads.arn}/uploads/*"]
  }

  statement {
    sid       = "SendToDLQ"
    actions   = ["sqs:SendMessage"]
    resources = [aws_sqs_queue.intake_dlq.arn]
  }

  statement {
    sid       = "UsePhiKeyViaServicesOnly"
    actions   = ["kms:Encrypt", "kms:Decrypt", "kms:GenerateDataKey", "kms:DescribeKey"]
    resources = [aws_kms_key.phi.arn]

    condition {
      test     = "StringEquals"
      variable = "kms:ViaService"
      values = [
        "s3.${local.region}.amazonaws.com",
        "dynamodb.${local.region}.amazonaws.com",
        "sqs.${local.region}.amazonaws.com",
      ]
    }
  }
}

######################################################################
# GAP-06: DLQ, X-Ray, reserved concurrency
# SOC 2 CC7.2 | CMMC SI.L2-3.14.6
######################################################################

variable "lambda_reserved_concurrency" {
  type        = number
  description = "Reserved concurrency cap for the intake Lambda. Requires account concurrency limit > 10."
  default     = 10
}

resource "aws_sqs_queue" "intake_dlq" {
  name                              = "${local.name_prefix}-dlq-${local.suffix}"
  message_retention_seconds         = 1209600 # 14 days
  kms_master_key_id                 = aws_kms_key.phi.arn
  kms_data_key_reuse_period_seconds = 300
}

resource "aws_iam_role_policy_attachment" "lambda_xray" {
  role       = aws_iam_role.lambda.name
  policy_arn = "arn:aws:iam::aws:policy/AWSXRayDaemonWriteAccess"
}

######################################################################
# GAP-08: API access logging + throttling (WAF: see note below)
# HIPAA 164.312(b) | SOC 2 CC7.2 | CMMC AU.L2-3.3.1
#
# WAFv2 cannot be associated with API Gateway HTTP APIs (REST, CloudFront
# and ALB only). WAF is documented in OSCAL as a residual gap with
# throttling + access logging as compensating controls.
######################################################################

variable "api_throttle_rate" {
  type        = number
  description = "Steady-state requests/second across the API stage."
  default     = 50
}

variable "api_throttle_burst" {
  type        = number
  description = "Burst bucket size for the API stage."
  default     = 100
}

resource "aws_cloudwatch_log_group" "api_access" {
  name              = "/aws/apigateway/${local.name_prefix}-${local.suffix}"
  retention_in_days = 365
  kms_key_id        = aws_kms_key.phi.arn
}

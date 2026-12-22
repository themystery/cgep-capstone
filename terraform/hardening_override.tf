######################################################################
# Hardening overrides on the starter's resources.
#
# Terraform merges each block here into the same-named resource in
# main.tf (override-file semantics), so main.tf stays the pristine
# starter and each gap can be re-introduced by deleting one block.
#
# Required arguments (name, role, function_name, api_id) are restated
# with the SAME values as main.tf. They change nothing at plan time;
# they keep editors/linters that check this file standalone from
# flagging false "required attribute" errors. If main.tf changes one
# of these values, change it here too.
#
# Note: override blocks cannot use depends_on.
######################################################################

# GAP-02: DynamoDB encrypted with customer CMK
# HIPAA 164.312(a)(2)(iv) | SOC 2 CC6.1 | CMMC SC.L2-3.13.11
# Plus point-in-time recovery (35-day continuous backups)
# HIPAA 164.308(a)(7) | SOC 2 A1.2 | CMMC MP.L2-3.8.9
resource "aws_dynamodb_table" "intake" {
  name = "${local.name_prefix}-submissions-${local.suffix}" # same as main.tf

  server_side_encryption {
    enabled     = true
    kms_key_arn = aws_kms_key.phi.arn
  }

  point_in_time_recovery {
    enabled = true
  }
}

# GAP-07: least privilege — replaces dynamodb:* / s3:* with exactly what
# handler.py does (PutItem; PutObject under uploads/). The statements live in
# data.aws_iam_policy_document.lambda_inline (hardening.tf) so the policy-as-code
# gate can read the actions at plan time; a jsonencode() over not-yet-known ARNs
# would be opaque in the plan and fail policy gap07_lambda_least_privilege closed.
# HIPAA 164.312(a)(1) | SOC 2 CC6.3 | CMMC AC.L2-3.1.5
resource "aws_iam_role_policy" "lambda_inline" {
  role   = aws_iam_role.lambda.id # same as main.tf
  policy = data.aws_iam_policy_document.lambda_inline.json
}

# GAP-05 (VPC) + GAP-06 (reserved concurrency, X-Ray, DLQ)
# GAP-05: HIPAA 164.312(e)(1) | SOC 2 CC6.6 | CMMC SC.L2-3.13.1
# GAP-06: SOC 2 CC7.2 | CMMC SI.L2-3.14.6
resource "aws_lambda_function" "intake" {
  function_name = "${local.name_prefix}-handler-${local.suffix}" # same as main.tf
  role          = aws_iam_role.lambda.arn                        # same as main.tf

  reserved_concurrent_executions = var.lambda_reserved_concurrency

  vpc_config {
    subnet_ids         = aws_subnet.private[*].id
    security_group_ids = [aws_security_group.lambda.id]
  }

  tracing_config {
    mode = "Active"
  }

  dead_letter_config {
    target_arn = aws_sqs_queue.intake_dlq.arn
  }
}

# GAP-08: access logs (no request bodies — they contain PHI) + throttling
# HIPAA 164.312(b) | SOC 2 CC7.2 | CMMC AU.L2-3.3.1
resource "aws_apigatewayv2_stage" "default" {
  api_id = aws_apigatewayv2_api.intake.id # same as main.tf
  name   = "$default"                     # same as main.tf

  access_log_settings {
    destination_arn = aws_cloudwatch_log_group.api_access.arn
    format = jsonencode({
      requestId          = "$context.requestId"
      sourceIp           = "$context.identity.sourceIp"
      requestTime        = "$context.requestTime"
      httpMethod         = "$context.httpMethod"
      routeKey           = "$context.routeKey"
      status             = "$context.status"
      protocol           = "$context.protocol"
      responseLength     = "$context.responseLength"
      integrationLatency = "$context.integrationLatency"
      integrationError   = "$context.integrationErrorMessage"
    })
  }

  default_route_settings {
    throttling_rate_limit    = var.api_throttle_rate
    throttling_burst_limit   = var.api_throttle_burst
    detailed_metrics_enabled = true
  }
}

######################################################################
# Security + workload alerting.
#
# CloudTrail events (streamed to CloudWatch Logs in cloudtrail.tf) are
# matched by CIS AWS Foundations-style metric filters; workload health
# (DLQ depth, Lambda errors, API 5xx) is alarmed from service metrics.
# All alarms notify a KMS-encrypted SNS topic.
#
# Audit/monitoring layer: bootstrap as an admin, like the vault and the
# trail. gh-apply has no SNS/CloudWatch-alarm permissions and is denied
# metric-filter changes on the audit log groups (oidc-trust.tf).
#
# SOC 2 CC7.2, CC7.3 | HIPAA 164.308(a)(1)(ii)(D), 164.312(b) |
# CMMC SI.L2-3.14.6, SI.L2-3.14.7, AU.L2-3.3.4
######################################################################

variable "alert_email" {
  type        = string
  description = "Email subscribed to security alerts. Leave null to skip; the subscription must be confirmed from the inbox."
  default     = null
}

resource "aws_sns_topic" "security_alerts" {
  name              = "acme-health-security-alerts-${local.suffix}"
  kms_master_key_id = aws_kms_key.evidence.arn
}

resource "aws_sns_topic_subscription" "security_alerts_email" {
  count     = var.alert_email == null ? 0 : 1
  topic_arn = aws_sns_topic.security_alerts.arn
  protocol  = "email"
  endpoint  = var.alert_email
}

# ------------------------------------------------- CloudTrail event alarms

locals {
  security_metric_filters = {
    root-account-usage = {
      description = "Root user activity (CIS 1.7 / 4.3)"
      pattern     = "{ $.userIdentity.type = \"Root\" && $.userIdentity.invokedBy NOT EXISTS && $.eventType != \"AwsServiceEvent\" }"
    }
    cloudtrail-config-change = {
      description = "CloudTrail created, updated, stopped or deleted (CIS 4.5)"
      pattern     = "{ ($.eventName = CreateTrail) || ($.eventName = UpdateTrail) || ($.eventName = DeleteTrail) || ($.eventName = StartLogging) || ($.eventName = StopLogging) || ($.eventName = PutEventSelectors) }"
    }
    kms-key-disable-or-delete = {
      description = "Customer-managed key disabled or scheduled for deletion (CIS 4.7)"
      pattern     = "{ ($.eventSource = kms.amazonaws.com) && (($.eventName = DisableKey) || ($.eventName = ScheduleKeyDeletion) || ($.eventName = PutKeyPolicy)) }"
    }
    iam-policy-change = {
      description = "IAM policy created, changed, attached or detached (CIS 4.4)"
      pattern     = "{ ($.eventName = DeleteGroupPolicy) || ($.eventName = DeleteRolePolicy) || ($.eventName = DeleteUserPolicy) || ($.eventName = PutGroupPolicy) || ($.eventName = PutRolePolicy) || ($.eventName = PutUserPolicy) || ($.eventName = CreatePolicy) || ($.eventName = DeletePolicy) || ($.eventName = CreatePolicyVersion) || ($.eventName = DeletePolicyVersion) || ($.eventName = AttachRolePolicy) || ($.eventName = DetachRolePolicy) || ($.eventName = AttachUserPolicy) || ($.eventName = DetachUserPolicy) || ($.eventName = AttachGroupPolicy) || ($.eventName = DetachGroupPolicy) || ($.eventName = UpdateAssumeRolePolicy) }"
    }
    s3-bucket-policy-change = {
      description = "S3 bucket policy, ACL, encryption, versioning or Object Lock changed (CIS 4.8)"
      pattern     = "{ ($.eventSource = s3.amazonaws.com) && (($.eventName = PutBucketPolicy) || ($.eventName = DeleteBucketPolicy) || ($.eventName = PutBucketAcl) || ($.eventName = PutBucketEncryption) || ($.eventName = DeleteBucketEncryption) || ($.eventName = PutBucketVersioning) || ($.eventName = PutObjectLockConfiguration) || ($.eventName = PutBucketPublicAccessBlock) || ($.eventName = DeleteBucketPublicAccessBlock)) }"
    }
    unauthorized-api-calls = {
      description = "Access denied / unauthorized API calls (CIS 4.1)"
      pattern     = "{ ($.errorCode = \"*UnauthorizedOperation\") || ($.errorCode = \"AccessDenied*\") }"
    }
  }
}

resource "aws_cloudwatch_log_metric_filter" "security" {
  for_each       = local.security_metric_filters
  name           = each.key
  log_group_name = aws_cloudwatch_log_group.cloudtrail.name
  pattern        = each.value.pattern

  metric_transformation {
    name          = each.key
    namespace     = "AcmeHealth/Security"
    value         = "1"
    default_value = "0"
  }
}

resource "aws_cloudwatch_metric_alarm" "security" {
  for_each            = local.security_metric_filters
  alarm_name          = "acme-health-${each.key}-${local.suffix}"
  alarm_description   = each.value.description
  namespace           = "AcmeHealth/Security"
  metric_name         = aws_cloudwatch_log_metric_filter.security[each.key].metric_transformation[0].name
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  comparison_operator = "GreaterThanOrEqualToThreshold"
  # Unauthorized calls are noisy (plan-time probes); alert on a burst only.
  threshold          = each.key == "unauthorized-api-calls" ? 10 : 1
  treat_missing_data = "notBreaching"
  alarm_actions      = [aws_sns_topic.security_alerts.arn]
}

# ---------------------------------------------------- Workload health alarms

resource "aws_cloudwatch_metric_alarm" "dlq_not_empty" {
  alarm_name          = "acme-health-intake-dlq-not-empty-${local.suffix}"
  alarm_description   = "Failed intake invocations are waiting in the DLQ (GAP-06)."
  namespace           = "AWS/SQS"
  metric_name         = "ApproximateNumberOfMessagesVisible"
  dimensions          = { QueueName = aws_sqs_queue.intake_dlq.name }
  statistic           = "Maximum"
  period              = 300
  evaluation_periods  = 1
  comparison_operator = "GreaterThanThreshold"
  threshold           = 0
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.security_alerts.arn]
}

resource "aws_cloudwatch_metric_alarm" "lambda_errors" {
  alarm_name          = "acme-health-intake-lambda-errors-${local.suffix}"
  alarm_description   = "Intake Lambda is returning errors."
  namespace           = "AWS/Lambda"
  metric_name         = "Errors"
  dimensions          = { FunctionName = aws_lambda_function.intake.function_name }
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  comparison_operator = "GreaterThanOrEqualToThreshold"
  threshold           = 1
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.security_alerts.arn]
}

resource "aws_cloudwatch_metric_alarm" "api_5xx" {
  alarm_name        = "acme-health-intake-api-5xx-${local.suffix}"
  alarm_description = "Intake API is returning server errors."
  namespace         = "AWS/ApiGateway"
  metric_name       = "5xx"
  dimensions = {
    ApiId = aws_apigatewayv2_api.intake.id
    Stage = aws_apigatewayv2_stage.default.name
  }
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  comparison_operator = "GreaterThanOrEqualToThreshold"
  threshold           = 5
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.security_alerts.arn]
}

output "security_alerts_topic_arn" {
  value = aws_sns_topic.security_alerts.arn
}

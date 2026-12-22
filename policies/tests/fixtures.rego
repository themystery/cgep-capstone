# Plan-JSON fixtures shaped like `terraform show -json tfplan`.
#   starter  = cgep-app-starter main.tf as shipped (all eight gaps present)
#   hardened = starter + kms.tf, hardening.tf, hardening_override.tf, evidence-vault.tf, cloudtrail.tf
package compliance.fixtures

import rego.v1

c(v) := {"constant_value": v}

ref(addr, attr) := {"references": [sprintf("%s.%s", [addr, attr]), addr]}

res(t, n, e) := {"address": sprintf("%s.%s", [t, n]), "mode": "managed", "type": t, "name": n, "expressions": e}

doc(n, statements) := {
	"address": sprintf("data.aws_iam_policy_document.%s", [n]),
	"mode": "data", "type": "aws_iam_policy_document", "name": n,
	"expressions": {"statement": statements},
}

plan(resources, planned) := {
	"configuration": {"root_module": {"resources": resources}},
	"planned_values": {"root_module": {"resources": planned}},
	"variables": plan_variables,
}

plan_variables := {
	"evidence_lock_mode": {"value": "GOVERNANCE"},
	"evidence_retention_days": {"value": 1},
	"lambda_reserved_concurrency": {"value": 10},
}

lambda_env := [{"variables": {"references": [
	"aws_dynamodb_table.intake.name", "aws_dynamodb_table.intake",
	"aws_s3_bucket.uploads.id", "aws_s3_bucket.uploads",
]}}]

lambda_trust := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"lambda.amazonaws.com"},"Action":"sts:AssumeRole"}]}`

planned_lambda_role := {"address": "aws_iam_role.lambda", "values": {"assume_role_policy": lambda_trust}}

# ------------------------------------------------------------- starter

starter_resources := [
	res("aws_subnet", "public", {"map_public_ip_on_launch": c(true)}),
	res("aws_subnet", "private", {}),
	res("aws_s3_bucket", "uploads", {}),
	res("aws_dynamodb_table", "intake", {"hash_key": c("submission_id")}),
	res("aws_iam_role", "lambda", {"assume_role_policy": {}}),
	res("aws_iam_role_policy", "lambda_inline", {
		"role": ref("aws_iam_role.lambda", "id"),
		# jsonencode(...) over unknown ARNs: only references survive
		"policy": {"references": [
			"aws_dynamodb_table.intake.arn", "aws_dynamodb_table.intake",
			"aws_s3_bucket.uploads.arn", "aws_s3_bucket.uploads",
		]},
	}),
	res("aws_iam_role_policy_attachment", "lambda_basic", {
		"role": ref("aws_iam_role.lambda", "name"),
		"policy_arn": c("arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"),
	}),
	res("aws_lambda_function", "intake", {
		"role": ref("aws_iam_role.lambda", "arn"), "timeout": c(10),
		"environment": lambda_env,
	}),
	res("aws_apigatewayv2_stage", "default", {
		"api_id": ref("aws_apigatewayv2_api.intake", "id"),
		"name": c("$default"), "auto_deploy": c(true),
	}),
]

starter := plan(starter_resources, [planned_lambda_role])

# ------------------------------------------------------------ hardened

tls_deny := {
	"sid": c("DenyInsecureTransport"), "effect": c("Deny"), "actions": c(["s3:*"]),
	"condition": [{"test": c("Bool"), "variable": c("aws:SecureTransport"), "values": c(["false"])}],
}

bucket_set(name, key) := [
	res("aws_s3_bucket", name, {}),
	res("aws_s3_bucket_server_side_encryption_configuration", name, {
		"bucket": ref(sprintf("aws_s3_bucket.%s", [name]), "id"),
		"rule": [{"apply_server_side_encryption_by_default": [{
			"sse_algorithm": c("aws:kms"),
			"kms_master_key_id": ref(sprintf("aws_kms_key.%s", [key]), "arn"),
		}]}],
	}),
	res("aws_s3_bucket_versioning", name, {
		"bucket": ref(sprintf("aws_s3_bucket.%s", [name]), "id"),
		"versioning_configuration": [{"status": c("Enabled")}],
	}),
	res("aws_s3_bucket_policy", name, {
		"bucket": ref(sprintf("aws_s3_bucket.%s", [name]), "id"),
		"policy": ref(sprintf("data.aws_iam_policy_document.%s_policy", [name]), "json"),
	}),
	doc(sprintf("%s_policy", [name]), [tls_deny]),
]

hardened_core := [
	res("aws_subnet", "public", {"map_public_ip_on_launch": c(true)}),
	res("aws_subnet", "private", {}),
	res("aws_kms_key", "phi", {
		"enable_key_rotation": c(true), "rotation_period_in_days": c(365), "deletion_window_in_days": c(30),
	}),
	res("aws_kms_key", "evidence", {
		"enable_key_rotation": c(true), "rotation_period_in_days": c(365), "deletion_window_in_days": c(30),
	}),
	res("aws_dynamodb_table", "intake", {
		"hash_key": c("submission_id"),
		"server_side_encryption": [{"enabled": c(true), "kms_key_arn": ref("aws_kms_key.phi", "arn")}],
		"point_in_time_recovery": [{"enabled": c(true)}],
	}),
	res("aws_iam_role", "lambda", {"assume_role_policy": {}}),
	res("aws_iam_role_policy", "lambda_inline", {
		"role": ref("aws_iam_role.lambda", "id"),
		"policy": ref("data.aws_iam_policy_document.lambda_inline", "json"),
	}),
	doc("lambda_inline", [
		{"effect": c("Allow"), "actions": c(["dynamodb:PutItem"]), "resources": ref("aws_dynamodb_table.intake", "arn")},
		{"effect": c("Allow"), "actions": c(["s3:PutObject"])},
		{"effect": c("Allow"), "actions": c(["sqs:SendMessage"])},
		{"effect": c("Allow"), "actions": c(["kms:Encrypt", "kms:Decrypt", "kms:GenerateDataKey", "kms:DescribeKey"])},
	]),
	res("aws_iam_role_policy_attachment", "lambda_basic", {
		"role": ref("aws_iam_role.lambda", "name"),
		"policy_arn": c("arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"),
	}),
	res("aws_iam_role_policy_attachment", "lambda_vpc", {
		"role": ref("aws_iam_role.lambda", "name"),
		"policy_arn": c("arn:aws:iam::aws:policy/service-role/AWSLambdaVPCAccessExecutionRole"),
	}),
	res("aws_lambda_function", "intake", {
		"role": ref("aws_iam_role.lambda", "arn"),
		"reserved_concurrent_executions": {"references": ["var.lambda_reserved_concurrency"]},
		"vpc_config": [{
			"subnet_ids": {"references": ["aws_subnet.private", "aws_subnet.private[0].id"]},
			"security_group_ids": ref("aws_security_group.lambda", "id"),
		}],
		"tracing_config": [{"mode": c("Active")}],
		"dead_letter_config": [{"target_arn": ref("aws_sqs_queue.intake_dlq", "arn")}],
		"environment": lambda_env,
	}),
	res("aws_apigatewayv2_stage", "default", {
		"api_id": ref("aws_apigatewayv2_api.intake", "id"),
		"name": c("$default"),
		"access_log_settings": [{
			"destination_arn": ref("aws_cloudwatch_log_group.api_access", "arn"),
			"format": {},
		}],
		"default_route_settings": [{
			"throttling_rate_limit": {"references": ["var.api_throttle_rate"]},
			"throttling_burst_limit": {"references": ["var.api_throttle_burst"]},
		}],
	}),
]

bypass_deny := {
	"sid": c("DenyGovernanceBypassExceptRoot"), "effect": c("Deny"),
	"actions": c(["s3:BypassGovernanceRetention"]),
}

vault_and_trail := [
	res("aws_s3_bucket_object_lock_configuration", "evidence_vault", {
		"bucket": ref("aws_s3_bucket.evidence_vault", "id"),
		"rule": [{"default_retention": [{
			"mode": {"references": ["var.evidence_lock_mode"]},
			"days": {"references": ["var.evidence_retention_days"]},
		}]}],
	}),
	res("aws_cloudtrail", "main", {
		"s3_bucket_name": ref("aws_s3_bucket.cloudtrail", "id"),
		"kms_key_id": ref("aws_kms_key.evidence", "arn"),
		"is_multi_region_trail": c(true),
		"include_global_service_events": c(true),
		"enable_log_file_validation": c(true),
		"cloud_watch_logs_group_arn": {"references": ["aws_cloudwatch_log_group.cloudtrail.arn", "aws_cloudwatch_log_group.cloudtrail"]},
		"event_selector": [{
			"read_write_type": c("All"),
			"include_management_events": c(true),
		}],
	}),
]

vault_patch(r) := res("aws_s3_bucket", "evidence_vault", {"object_lock_enabled": c(true)}) if {
	r.address == "aws_s3_bucket.evidence_vault"
} else := doc("evidence_vault_policy", [tls_deny, bypass_deny]) if {
	r.address == "data.aws_iam_policy_document.evidence_vault_policy"
} else := r

generic_buckets := array.concat(
	bucket_set("uploads", "phi"),
	array.concat(bucket_set("evidence_vault", "evidence"), bucket_set("cloudtrail", "evidence")),
)

hardened_resources := array.concat(
	array.concat(hardened_core, vault_and_trail),
	[vault_patch(r) | some r in generic_buckets],
)

hardened := plan(hardened_resources, [planned_lambda_role])

# ------------------------------------------------------------- helpers
config_by_address(addr) := r if {
	some r in hardened_resources
	r.address == addr
}

# Replace the resource at `addr` in the hardened config.
hardened_with(addr, replacement) := plan(
	array.concat([r | some r in hardened_resources; r.address != addr], [replacement]),
	[planned_lambda_role],
)

# Remove resources at `addrs` from the hardened config.
hardened_without(addrs) := plan(
	[r | some r in hardened_resources; not r.address in addrs],
	[planned_lambda_role],
)

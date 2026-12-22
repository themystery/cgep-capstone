# Tests for policies/gap06_lambda_resilience.rego
#   GAP-06 - Lambda functions have reserved concurrency, a DLQ and X-Ray tracing
# Passing fixture: fx.hardened (remediated config). Failing fixtures: fx.starter
# (main.tf as shipped) and inline variants of the hardened config below.
package compliance.soc2.gap06_lambda_resilience_test

import data.compliance.fixtures as fx
import data.compliance.soc2.gap06_lambda_resilience as g6
import rego.v1

has_msg(denies, s) if {
	some m in denies
	contains(m, s)
}

test_hardened_passes_gap06 if count(g6.deny) == 0 with input as fx.hardened

test_starter_fails_gap06_concurrency if has_msg(g6.deny, "reserved_concurrent_executions") with input as fx.starter

test_starter_fails_gap06_dlq if has_msg(g6.deny, "dead_letter_config") with input as fx.starter

test_starter_fails_gap06_xray if has_msg(g6.deny, "tracing_config") with input as fx.starter

test_gap06_unreserved_literal_fails if {
	f := fx.res("aws_lambda_function", "intake", {
		"reserved_concurrent_executions": fx.c(-1),
		"tracing_config": [{"mode": fx.c("Active")}],
		"dead_letter_config": [{"target_arn": fx.ref("aws_sqs_queue.intake_dlq", "arn")}],
	})
	has_msg(g6.deny, "reserved_concurrent_executions") with input as fx.hardened_with(f.address, f)
}

test_gap06_passthrough_tracing_fails if {
	f := fx.res("aws_lambda_function", "intake", {
		"reserved_concurrent_executions": fx.c(10),
		"tracing_config": [{"mode": fx.c("PassThrough")}],
		"dead_letter_config": [{"target_arn": fx.ref("aws_sqs_queue.intake_dlq", "arn")}],
	})
	has_msg(g6.deny, "tracing_config") with input as fx.hardened_with(f.address, f)
}

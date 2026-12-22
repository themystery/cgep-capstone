# Tests for policies/gap05_lambda_vpc.rego
#   GAP-05 - Lambda functions run inside private VPC subnets
# Passing fixture: fx.hardened (remediated config). Failing fixtures: fx.starter
# (main.tf as shipped) and inline variants of the hardened config below.
package compliance.soc2.gap05_lambda_vpc_test

import data.compliance.fixtures as fx
import data.compliance.soc2.gap05_lambda_vpc as g5
import rego.v1

has_msg(denies, s) if {
	some m in denies
	contains(m, s)
}

test_hardened_passes_gap05 if count(g5.deny) == 0 with input as fx.hardened

test_starter_fails_gap05 if has_msg(g5.deny, "[GAP-05] aws_lambda_function.intake") with input as fx.starter

test_gap05_public_subnet_fails if {
	f := fx.res("aws_lambda_function", "intake", {
		"reserved_concurrent_executions": fx.c(10),
		"vpc_config": [{
			"subnet_ids": {"references": ["aws_subnet.public", "aws_subnet.public[0].id"]},
			"security_group_ids": fx.ref("aws_security_group.lambda", "id"),
		}],
		"tracing_config": [{"mode": fx.c("Active")}],
		"dead_letter_config": [{"target_arn": fx.ref("aws_sqs_queue.intake_dlq", "arn")}],
	})
	has_msg(g5.deny, "public subnet aws_subnet.public") with input as fx.hardened_with(f.address, f)
}

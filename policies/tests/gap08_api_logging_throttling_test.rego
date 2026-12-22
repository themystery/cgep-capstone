# Tests for policies/gap08_api_logging_throttling.rego
#   GAP-08 - API Gateway stages have access logging and throttling
# Passing fixture: fx.hardened (remediated config). Failing fixtures: fx.starter
# (main.tf as shipped) and inline variants of the hardened config below.
package compliance.soc2.gap08_api_logging_throttling_test

import data.compliance.fixtures as fx
import data.compliance.soc2.gap08_api_logging_throttling as g8
import rego.v1

has_msg(denies, s) if {
	some m in denies
	contains(m, s)
}

test_hardened_passes_gap08 if count(g8.deny) == 0 with input as fx.hardened

test_starter_fails_gap08_logging if has_msg(g8.deny, "access_log_settings") with input as fx.starter

test_starter_fails_gap08_throttling if has_msg(g8.deny, "throttling") with input as fx.starter

test_gap08_zero_throttle_fails if {
	s := fx.res("aws_apigatewayv2_stage", "default", {
		"access_log_settings": [{"destination_arn": fx.ref("aws_cloudwatch_log_group.api_access", "arn"), "format": fx.c("$context.requestId")}],
		"default_route_settings": [{"throttling_rate_limit": fx.c(0), "throttling_burst_limit": fx.c(100)}],
	})
	has_msg(g8.deny, "throttling") with input as fx.hardened_with(s.address, s)
}

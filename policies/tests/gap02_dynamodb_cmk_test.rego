# Tests for policies/gap02_dynamodb_cmk.rego
#   GAP-02 - DynamoDB tables encrypted with a customer-managed KMS key
# Passing fixture: fx.hardened (remediated config). Failing fixtures: fx.starter
# (main.tf as shipped) and inline variants of the hardened config below.
package compliance.soc2.gap02_dynamodb_cmk_test

import data.compliance.fixtures as fx
import data.compliance.soc2.gap02_dynamodb_cmk as g2
import rego.v1

has_msg(denies, s) if {
	some m in denies
	contains(m, s)
}

test_hardened_passes_gap02 if count(g2.deny) == 0 with input as fx.hardened

test_starter_fails_gap02 if has_msg(g2.deny, "[GAP-02] aws_dynamodb_table.intake") with input as fx.starter

test_gap02_aws_managed_key_fails if {
	t := fx.res("aws_dynamodb_table", "intake", {
		"server_side_encryption": [{"enabled": fx.c(true)}],
		"point_in_time_recovery": [{"enabled": fx.c(true)}],
	})
	has_msg(g2.deny, "no customer-managed kms_key_arn") with input as fx.hardened_with(t.address, t)
}

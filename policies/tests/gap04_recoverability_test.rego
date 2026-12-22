# Tests for policies/gap04_recoverability.rego
#   GAP-04 - PHI stores are recoverable (S3 versioning, DynamoDB PITR)
# Passing fixture: fx.hardened (remediated config). Failing fixtures: fx.starter
# (main.tf as shipped) and inline variants of the hardened config below.
package compliance.soc2.gap04_recoverability_test

import data.compliance.fixtures as fx
import data.compliance.soc2.gap04_recoverability as g4
import rego.v1

has_msg(denies, s) if {
	some m in denies
	contains(m, s)
}

test_hardened_passes_gap04 if count(g4.deny) == 0 with input as fx.hardened

test_starter_fails_gap04_versioning if has_msg(g4.deny, "aws_s3_bucket.uploads: versioning") with input as fx.starter

test_starter_fails_gap04_pitr if has_msg(g4.deny, "aws_dynamodb_table.intake: point_in_time_recovery") with input as fx.starter

test_reintroduce_gap04_remove_versioning if {
	has_msg(g4.deny, "versioning") with input as fx.hardened_without({"aws_s3_bucket_versioning.uploads"})
}

test_gap04_versioning_suspended_fails if {
	v := fx.res("aws_s3_bucket_versioning", "uploads", {
		"bucket": fx.ref("aws_s3_bucket.uploads", "id"),
		"versioning_configuration": [{"status": fx.c("Suspended")}],
	})
	has_msg(g4.deny, "aws_s3_bucket.uploads: versioning") with input as fx.hardened_with(v.address, v)
}

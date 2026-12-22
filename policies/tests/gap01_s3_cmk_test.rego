# Tests for policies/gap01_s3_cmk.rego
#   GAP-01 - S3 buckets encrypted with a customer-managed KMS key
# Passing fixture: fx.hardened (remediated config). Failing fixtures: fx.starter
# (main.tf as shipped) and inline variants of the hardened config below.
package compliance.soc2.gap01_s3_cmk_test

import data.compliance.fixtures as fx
import data.compliance.soc2.gap01_s3_cmk as g1
import rego.v1

has_msg(denies, s) if {
	some m in denies
	contains(m, s)
}

test_hardened_passes_gap01 if count(g1.deny) == 0 with input as fx.hardened

test_starter_fails_gap01 if has_msg(g1.deny, "[GAP-01] aws_s3_bucket.uploads") with input as fx.starter

test_reintroduce_gap01_remove_sse if {
	has_msg(g1.deny, "no aws_s3_bucket_server_side_encryption_configuration") with input as fx.hardened_without({"aws_s3_bucket_server_side_encryption_configuration.uploads"})
}

test_gap01_sse_s3_fails if {
	enc := fx.res("aws_s3_bucket_server_side_encryption_configuration", "uploads", {
		"bucket": fx.ref("aws_s3_bucket.uploads", "id"),
		"rule": [{"apply_server_side_encryption_by_default": [{"sse_algorithm": fx.c("AES256")}]}],
	})
	has_msg(g1.deny, "sse_algorithm is AES256") with input as fx.hardened_with(enc.address, enc)
}

test_gap01_aws_managed_key_fails if {
	enc := fx.res("aws_s3_bucket_server_side_encryption_configuration", "uploads", {
		"bucket": fx.ref("aws_s3_bucket.uploads", "id"),
		"rule": [{"apply_server_side_encryption_by_default": [{
			"sse_algorithm": fx.c("aws:kms"),
			"kms_master_key_id": fx.c("alias/aws/s3"),
		}]}],
	})
	has_msg(g1.deny, "without a customer-managed kms_master_key_id") with input as fx.hardened_with(enc.address, enc)
}

test_gap01_literal_cmk_arn_passes if {
	enc := fx.res("aws_s3_bucket_server_side_encryption_configuration", "uploads", {
		"bucket": fx.ref("aws_s3_bucket.uploads", "id"),
		"rule": [{"apply_server_side_encryption_by_default": [{
			"sse_algorithm": fx.c("aws:kms"),
			"kms_master_key_id": fx.c("arn:aws:kms:us-east-1:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab"),
		}]}],
	})
	count(g1.deny) == 0 with input as fx.hardened_with(enc.address, enc)
}

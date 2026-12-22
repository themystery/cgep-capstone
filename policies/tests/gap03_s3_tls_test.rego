# Tests for policies/gap03_s3_tls.rego
#   GAP-03 - S3 buckets deny non-TLS requests
# Passing fixture: fx.hardened (remediated config). Failing fixtures: fx.starter
# (main.tf as shipped) and inline variants of the hardened config below.
package compliance.soc2.gap03_s3_tls_test

import data.compliance.fixtures as fx
import data.compliance.soc2.gap03_s3_tls as g3
import rego.v1

has_msg(denies, s) if {
	some m in denies
	contains(m, s)
}

test_hardened_passes_gap03 if count(g3.deny) == 0 with input as fx.hardened

test_starter_fails_gap03 if has_msg(g3.deny, "[GAP-03] aws_s3_bucket.uploads") with input as fx.starter

test_reintroduce_gap03_remove_policy if {
	has_msg(g3.deny, "no aws_s3_bucket_policy") with input as fx.hardened_without({"aws_s3_bucket_policy.uploads"})
}

test_gap03_allow_only_policy_fails if {
	d := fx.doc("uploads_policy", [{"effect": fx.c("Allow"), "actions": fx.c(["s3:GetObject"])}])
	has_msg(g3.deny, "has no Deny statement on aws:SecureTransport") with input as fx.hardened_with(d.address, d)
}

test_gap03_unreadable_policy_fails_closed if {
	p := fx.res("aws_s3_bucket_policy", "uploads", {
		"bucket": fx.ref("aws_s3_bucket.uploads", "id"),
		"policy": {"references": ["aws_s3_bucket.uploads.arn", "aws_s3_bucket.uploads"]},
	})
	has_msg(g3.deny, "not readable at plan time") with input as fx.hardened_with(p.address, p)
}

test_gap03_known_json_policy_passes if {
	p := fx.res("aws_s3_bucket_policy", "uploads", {
		"bucket": fx.ref("aws_s3_bucket.uploads", "id"),
		"policy": {},
	})
	pol := `{"Statement":[{"Effect":"Deny","Principal":"*","Action":"s3:*","Condition":{"Bool":{"aws:SecureTransport":"false"}}}]}`
	inp := object.union(fx.hardened_with(p.address, p), {"planned_values": {"root_module": {"resources": [
		fx.planned_lambda_role,
		{"address": "aws_s3_bucket_policy.uploads", "values": {"policy": pol}},
	]}}})
	count(g3.deny) == 0 with input as inp
}

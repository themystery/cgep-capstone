# Tests for policies/gap07_lambda_least_privilege.rego
#   GAP-07 - Lambda execution roles follow least privilege
# Passing fixture: fx.hardened (remediated config). Failing fixtures: fx.starter
# (main.tf as shipped) and inline variants of the hardened config below.
package compliance.soc2.gap07_lambda_least_privilege_test

import data.compliance.fixtures as fx
import data.compliance.soc2.gap07_lambda_least_privilege as g7
import rego.v1

has_msg(denies, s) if {
	some m in denies
	contains(m, s)
}

test_hardened_passes_gap07 if count(g7.deny) == 0 with input as fx.hardened

# Starter policy is jsonencode over unknown ARNs: fails closed.
test_starter_fails_gap07_unverifiable if has_msg(g7.deny, "cannot be read at plan time") with input as fx.starter

test_gap07_wildcard_in_document_fails if {
	d := fx.doc("lambda_inline", [{"effect": fx.c("Allow"), "actions": fx.c(["dynamodb:*"])}])
	has_msg(g7.deny, `wildcard action "dynamodb:*"`) with input as fx.hardened_with(d.address, d)
}

test_gap07_wildcard_in_known_json_fails if {
	p := fx.res("aws_iam_role_policy", "lambda_inline", {"role": fx.ref("aws_iam_role.lambda", "id"), "policy": {}})
	pol := `{"Statement":[{"Effect":"Allow","Action":"s3:*","Resource":"*"}]}`
	inp := object.union(fx.hardened_with(p.address, p), {"planned_values": {"root_module": {"resources": [
		fx.planned_lambda_role,
		{"address": "aws_iam_role_policy.lambda_inline", "values": {"policy": pol}},
	]}}})
	has_msg(g7.deny, `wildcard action "s3:*"`) with input as inp
}

test_gap07_full_access_attachment_fails if {
	a := fx.res("aws_iam_role_policy_attachment", "lambda_vpc", {
		"role": fx.ref("aws_iam_role.lambda", "name"),
		"policy_arn": fx.c("arn:aws:iam::aws:policy/AmazonDynamoDBFullAccess"),
	})
	has_msg(g7.deny, "broad managed policy") with input as fx.hardened_with(a.address, a)
}

test_gap07_ignores_non_lambda_roles if {
	r := fx.res("aws_iam_role", "ci", {"assume_role_policy": {}})
	p := fx.res("aws_iam_role_policy", "ci", {
		"role": fx.ref("aws_iam_role.ci", "id"),
		"policy": fx.ref("data.aws_iam_policy_document.ci", "json"),
	})
	d := fx.doc("ci", [{"effect": fx.c("Allow"), "actions": fx.c(["lambda:*"])}])
	inp := fx.plan(array.concat(fx.hardened_resources, [r, p, d]), [fx.planned_lambda_role])
	count(g7.deny) == 0 with input as inp
}

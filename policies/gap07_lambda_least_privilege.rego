# METADATA
# title: GAP-07 - Lambda execution roles follow least privilege
# description: >-
#   For every aws_iam_role that Lambda can assume, no attached inline policy may
#   Allow a wildcard action ("*" or "<service>:*"), and no AWS-managed admin,
#   PowerUser or *FullAccess policy may be attached. Inline policies whose actions
#   cannot be read at plan time (jsonencode over not-yet-known ARNs) fail closed:
#   express them with data.aws_iam_policy_document.
# custom:
#   framework: soc2
#   controls:
#     - CC6.3
#   nist_800_53:
#     - ac-6
#   secondary:
#     hipaa: ["164.312(a)(1)"]
#     cmmc_l2: ["AC.L2-3.1.5"]
#   gap: GAP-07
#   suite: gaps
#   severity: high
#   remediation: >-
#     Replace dynamodb:* / s3:* with the specific actions the function performs
#     (e.g. dynamodb:PutItem, s3:PutObject) scoped to specific resource ARNs, built
#     with data.aws_iam_policy_document.
package compliance.soc2.gap07_lambda_least_privilege

import data.compliance.lib
import rego.v1

broad_managed_policy := `(?i)arn:aws[a-z-]*:iam::aws:policy/(AdministratorAccess|PowerUserAccess|.*FullAccess.*)$`

deny contains msg if {
	some role in lambda_roles
	some p in lib.attached("aws_iam_role_policy", "role", role)
	some s in lib.policy_statements(p, "policy")
	s.effect == "Allow"
	some a in s.actions
	wildcard(a)
	msg := sprintf(
		"[CC6.3][GAP-07] %s: Lambda execution role %s is allowed wildcard action %q. Grant only the specific actions the function needs.",
		[p.address, role, a],
	)
}

deny contains msg if {
	some role in lambda_roles
	some p in lib.attached("aws_iam_role_policy", "role", role)
	not lib.policy_verifiable(p, "policy")
	msg := sprintf(
		"[CC6.3][GAP-07] %s: actions on Lambda execution role %s cannot be read at plan time, so least privilege cannot be verified. Build the policy with data.aws_iam_policy_document.",
		[p.address, role],
	)
}

deny contains msg if {
	some role in lambda_roles
	some att in lib.attached("aws_iam_role_policy_attachment", "role", role)
	arn := lib.const(object.get(att.expressions, "policy_arn", {}))
	is_string(arn)
	regex.match(broad_managed_policy, arn)
	msg := sprintf(
		"[CC6.3][GAP-07] %s: broad managed policy %s attached to Lambda execution role %s.",
		[att.address, arn, role],
	)
}

lambda_roles contains r.address if {
	some r in lib.resources("aws_iam_role")
	trusts_lambda(r)
}

trusts_lambda(r) if contains(lib.planned(r.address).assume_role_policy, "lambda.amazonaws.com")

trusts_lambda(r) if {
	some ref in lib.refs(lib.expr(r, "assume_role_policy"))
	startswith(ref, "data.aws_iam_policy_document.")
	parts := split(ref, ".")
	doc := lib.config_by_address(concat(".", array.slice(parts, 0, 3)))
	some st in object.get(doc, ["expressions", "statement"], [])
	some p in object.get(st, "principals", [])
	"lambda.amazonaws.com" in lib.as_array(object.get(p, ["identifiers", "constant_value"], []))
}

wildcard("*")

wildcard(a) if endswith(a, ":*")

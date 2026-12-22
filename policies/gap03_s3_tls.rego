# METADATA
# title: GAP-03 - S3 buckets deny non-TLS requests
# description: >-
#   Every aws_s3_bucket must have an aws_s3_bucket_policy that references it and
#   contains a Deny statement conditioned on Bool aws:SecureTransport = false.
#   The policy may come from a data.aws_iam_policy_document (read from configuration)
#   or rendered JSON known at plan time. If the policy cannot be read, it fails closed.
# custom:
#   framework: soc2
#   controls:
#     - CC6.7
#   nist_800_53:
#     - sc-8
#   secondary:
#     hipaa: ["164.312(e)(1)"]
#     cmmc_l2: ["SC.L2-3.13.8"]
#   gap: GAP-03
#   suite: gaps
#   severity: high
#   remediation: >-
#     Attach aws_s3_bucket_policy with a statement: Effect Deny, Principal *, Action s3:*,
#     Resource [bucket, bucket/*], Condition Bool aws:SecureTransport = "false".
package compliance.soc2.gap03_s3_tls

import data.compliance.lib
import rego.v1

deny contains msg if {
	some b in lib.resources("aws_s3_bucket")
	count(lib.attached("aws_s3_bucket_policy", "bucket", b.address)) == 0
	msg := sprintf(
		"[CC6.7][GAP-03] %s: no aws_s3_bucket_policy references this bucket, so plain-HTTP requests are not denied.",
		[b.address],
	)
}

deny contains msg if {
	some b in lib.resources("aws_s3_bucket")
	some p in lib.attached("aws_s3_bucket_policy", "bucket", b.address)
	lib.policy_verifiable(p, "policy")
	not denies_insecure_transport(p)
	msg := sprintf(
		"[CC6.7][GAP-03] %s: bucket policy %s has no Deny statement on aws:SecureTransport = false.",
		[b.address, p.address],
	)
}

deny contains msg if {
	some b in lib.resources("aws_s3_bucket")
	some p in lib.attached("aws_s3_bucket_policy", "bucket", b.address)
	not lib.policy_verifiable(p, "policy")
	msg := sprintf(
		"[CC6.7][GAP-03] %s: bucket policy %s is not readable at plan time; cannot verify TLS enforcement. Build it with data.aws_iam_policy_document.",
		[b.address, p.address],
	)
}

denies_insecure_transport(p) if {
	some s in lib.policy_statements(p, "policy")
	s.effect == "Deny"
	some c in s.conditions
	c.test == "bool"
	c.variable == "aws:securetransport"
	"false" in c.values
}

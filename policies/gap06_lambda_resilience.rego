# METADATA
# title: GAP-06 - Lambda functions have reserved concurrency, a DLQ and X-Ray tracing
# description: >-
#   Every aws_lambda_function must set reserved_concurrent_executions (not -1),
#   declare dead_letter_config with a target_arn, and enable tracing_config
#   with mode Active.
# custom:
#   framework: soc2
#   controls:
#     - CC7.2
#     - A1.1
#   nist_800_53:
#     - si-4
#     - sc-5
#   secondary:
#     cmmc_l2: ["SI.L2-3.14.6"]
#   gap: GAP-06
#   suite: gaps
#   severity: medium
#   remediation: >-
#     Set reserved_concurrent_executions, add dead_letter_config { target_arn =
#     aws_sqs_queue.<dlq>.arn } and tracing_config { mode = "Active" }.
package compliance.soc2.gap06_lambda_resilience

import data.compliance.lib
import rego.v1

deny contains msg if {
	some f in lib.resources("aws_lambda_function")
	not reserved_concurrency(f)
	msg := sprintf(
		"[A1.1][GAP-06] %s: reserved_concurrent_executions is not set. A traffic spike can exhaust account concurrency or run up cost.",
		[f.address],
	)
}

deny contains msg if {
	some f in lib.resources("aws_lambda_function")
	not dead_letter(f)
	msg := sprintf(
		"[CC7.2][GAP-06] %s: no dead_letter_config target_arn. Failed asynchronous invocations are silently dropped.",
		[f.address],
	)
}

deny contains msg if {
	some f in lib.resources("aws_lambda_function")
	not active_tracing(f)
	msg := sprintf(
		"[CC7.2][GAP-06] %s: tracing_config mode is not Active. No X-Ray traces for anomaly investigation.",
		[f.address],
	)
}

reserved_concurrency(f) if {
	e := lib.expr(f, "reserved_concurrent_executions")
	lib.has_value(e)
	not lib.const(e) == -1
	not planned_unreserved(f)
}

planned_unreserved(f) if lib.planned(f.address).reserved_concurrent_executions == -1

dead_letter(f) if {
	some d in lib.blocks(f, "dead_letter_config")
	lib.has_value(object.get(d, "target_arn", {}))
}

active_tracing(f) if {
	some t in lib.blocks(f, "tracing_config")
	lib.const(t.mode) == "Active"
}

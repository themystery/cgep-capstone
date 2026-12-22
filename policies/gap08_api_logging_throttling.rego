# METADATA
# title: GAP-08 - API Gateway stages have access logging and throttling
# description: >-
#   Every aws_apigatewayv2_stage must declare access_log_settings with a
#   destination_arn and format, and default_route_settings with both
#   throttling_rate_limit and throttling_burst_limit set above zero.
#   WAF is out of scope here: WAFv2 cannot attach to HTTP APIs (see OSCAL sc-7).
# custom:
#   framework: soc2
#   controls:
#     - CC7.2
#     - A1.1
#   nist_800_53:
#     - au-12
#     - au-3
#     - sc-5
#   secondary:
#     hipaa: ["164.312(b)"]
#     cmmc_l2: ["AU.L2-3.3.1"]
#   gap: GAP-08
#   suite: gaps
#   severity: medium
#   remediation: >-
#     Add access_log_settings { destination_arn = aws_cloudwatch_log_group.<lg>.arn
#     format = jsonencode({...}) } and default_route_settings { throttling_rate_limit = N
#     throttling_burst_limit = N } to the stage.
package compliance.soc2.gap08_api_logging_throttling

import data.compliance.lib
import rego.v1

deny contains msg if {
	some s in lib.resources("aws_apigatewayv2_stage")
	not access_logging(s)
	msg := sprintf(
		"[CC7.2][GAP-08] %s: no access_log_settings with destination_arn and format. API requests are not recorded.",
		[s.address],
	)
}

deny contains msg if {
	some s in lib.resources("aws_apigatewayv2_stage")
	not throttled(s)
	msg := sprintf(
		"[A1.1][GAP-08] %s: default_route_settings does not set both throttling_rate_limit and throttling_burst_limit above 0.",
		[s.address],
	)
}

# `format` is usually jsonencode({...}) of literals, which plan JSON renders as
# an empty expression object, so require the argument to be declared.
access_logging(s) if {
	some a in lib.blocks(s, "access_log_settings")
	lib.has_value(object.get(a, "destination_arn", {}))
	"format" in object.keys(a)
}

throttled(s) if {
	some d in lib.blocks(s, "default_route_settings")
	positive(object.get(d, "throttling_rate_limit", {}))
	positive(object.get(d, "throttling_burst_limit", {}))
}

# A variable reference is accepted (value checked by variable validation);
# a literal must be > 0.
positive(e) if count(lib.refs(e)) > 0

positive(e) if lib.const(e) > 0

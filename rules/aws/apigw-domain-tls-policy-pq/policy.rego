package wiz

import future.keywords.if
import future.keywords.in

# field returns obj[pascal] if present and not null (false counts), else obj[camel]; undefined if neither.
field(obj, pascal, camel) := v if {
	v := obj[pascal]
	v != null
} else := v if {
	v := obj[camel]
}

# fieldd is field with a default when neither key exists or the value is null.
fieldd(obj, pascal, camel, d) := v if {
	v := field(obj, pascal, camel)
	v != null
} else := d

# API Gateway policies with PQ hybrid key exchange (supported security policies doc and SDK enum, 2026-12-05).
# Keep in sync with prowler-aws-template's PQ allow list.
pq_policies := {
	"SecurityPolicy_TLS13_1_2_PQ_2025_09",
	"SecurityPolicy_TLS13_1_2_PFS_PQ_2025_09",
	"SecurityPolicy_TLS13_1_2_FIPS_PQ_2025_09",
	"SecurityPolicy_TLS13_1_2_FIPS_PFS_PQ_2025_09",
	"SecurityPolicy_TLS13_1_2_Ext2_PQ_2025_09",
	"SecurityPolicy_TLS13_1_2_Ext2_FIPS_PQ_2025_09",
}

# A missing policy means the default, TLS_1_2, which has no PQ key exchange.
policy := fieldd(input, "SecurityPolicy", "securityPolicy", "")

default result := "pass"

result := "fail" if not policy in pq_policies

currentConfiguration := sprintf("Security policy %v has no post-quantum key exchange.", [policy]) if {
	result == "fail"
	policy != ""
} else := "No security policy is set, so the TLS_1_2 default applies." if {
	result == "fail"
}

expectedConfiguration := "Custom domain name uses an API Gateway security policy with PQ in its name, such as SecurityPolicy_TLS13_1_2_PQ_2025_09."

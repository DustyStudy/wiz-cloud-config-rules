package wiz

import future.keywords.contains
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

# Graded against NSA CSA PP-26-4956 (Dec 2026), section 2. Policy data: API Gateway supported
# security policies doc and SDK enum, 2026-12-05. Shared copy of the lists: docs/pqc-allow-list.yaml.
pq_policies := {
	"SecurityPolicy_TLS13_1_2_PQ_2025_09",
	"SecurityPolicy_TLS13_1_2_PFS_PQ_2025_09",
	"SecurityPolicy_TLS13_1_2_FIPS_PQ_2025_09",
	"SecurityPolicy_TLS13_1_2_FIPS_PFS_PQ_2025_09",
	"SecurityPolicy_TLS13_1_2_Ext2_PQ_2025_09",
	"SecurityPolicy_TLS13_1_2_Ext2_FIPS_PQ_2025_09",
}

# Classical TLS 1.3 only.
cnsa1_policies := {
	"SecurityPolicy_TLS13_1_3_2025_09",
	"SecurityPolicy_TLS13_1_3_FIPS_2025_09",
	"SecurityPolicy_TLS13_2025_EDGE",
}

# REST API (v1) domains carry SecurityPolicy on the resource; HTTP/WebSocket (v2) domains carry it
# in each DomainNameConfigurations entry. Grade every policy found; none found means the default,
# TLS_1_2, which allows classical TLS 1.2 suites outside CNSA 1.0.
configs := fieldd(input, "DomainNameConfigurations", "domainNameConfigurations", [])

# Anything but an array of objects is malformed and fails closed, whatever the top-level policy says.
malformed_configs if not is_array(configs)

malformed_configs if {
	some c in configs
	not is_object(c)
}

found contains p if {
	p := fieldd(input, "SecurityPolicy", "securityPolicy", "")
	p != ""
}

# A configuration with no policy gets the TLS_1_2 default, so it cannot hide behind a PQ one.
config_policy(c) := p if {
	p := fieldd(c, "SecurityPolicy", "securityPolicy", "")
	p != ""
} else := "TLS_1_2"

found contains config_policy(c) if some c in configs

policies := found if count(found) > 0

policies := {"TLS_1_2"} if count(found) == 0

failing := {p | some p in policies; not p in pq_policies; not p in cnsa1_policies}

interim := {p | some p in policies; p in cnsa1_policies}

tier := "fail" if {
	malformed_configs
} else := "fail" if {
	count(failing) > 0
} else := "interim" if {
	count(interim) > 0
} else := "pass"

default result := "pass"

result := "fail" if tier == "fail"

currentConfiguration := "DomainNameConfigurations is not an array of objects, so its security policies cannot be graded." if {
	result == "fail"
	malformed_configs
} else := sprintf("Security policy %v has no PQ key exchange and allows classical suites or TLS below 1.3 outside CNSA 1.0 (NSA CSA PP-26-4956, section 2).", [concat(", ", sort([sprintf("%v", [p]) | some p in failing]))]) if {
	result == "fail"
	count(found) > 0
} else := "No security policy is reported, so the TLS_1_2 default is assumed." if {
	result == "fail"
}

expectedConfiguration := "Custom domain uses a PQ security policy, such as SecurityPolicy_TLS13_1_2_PQ_2025_09."

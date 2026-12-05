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

# Listener policies with ML-KEM key exchange, from the ALB and NLB security policy docs (2026-12-05).
# Keep in sync with prowler-aws-template's PQ allow list.
pq_policies := {
	"ELBSecurityPolicy-TLS13-1-3-PQ-2025-09",
	"ELBSecurityPolicy-TLS13-1-2-PQ-2025-09",
	"ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09",
	"ELBSecurityPolicy-TLS13-1-2-Ext2-PQ-2025-09",
	"ELBSecurityPolicy-TLS13-1-2-Ext1-PQ-2025-09",
	"ELBSecurityPolicy-TLS13-1-0-PQ-2025-09",
	"ELBSecurityPolicy-TLS13-1-3-FIPS-PQ-2025-09",
	"ELBSecurityPolicy-TLS13-1-2-FIPS-PQ-2025-09",
	"ELBSecurityPolicy-TLS13-1-2-Res-FIPS-PQ-2025-09",
	"ELBSecurityPolicy-TLS13-1-2-Ext2-FIPS-PQ-2025-09",
	"ELBSecurityPolicy-TLS13-1-2-Ext1-FIPS-PQ-2025-09",
	"ELBSecurityPolicy-TLS13-1-2-Ext0-FIPS-PQ-2025-09",
	"ELBSecurityPolicy-TLS13-1-0-FIPS-PQ-2025-09",
	# CNSA 2.0 interop (ALB only): ML-KEM-1024 rather than a hybrid group.
	"ELBSecurityPolicy-TLS13-1-3-CNSA2-INTEROP1-FIPS-PQ-2026-07",
	"ELBSecurityPolicy-TLS13-1-2-CNSA2-INTEROP2-FIPS-PQ-2026-07",
}

protocol := fieldd(input, "Protocol", "protocol", "")

ssl_policy := fieldd(input, "SslPolicy", "sslPolicy", "")

default result := "pass"

result := "skip" if {
	not protocol in {"HTTPS", "TLS"}
} else := "fail" if {
	not ssl_policy in pq_policies
}

currentConfiguration := sprintf("Listener security policy %v has no ML-KEM key exchange.", [ssl_policy]) if {
	result == "fail"
	ssl_policy != ""
} else := "Listener has no security policy." if {
	result == "fail"
}

expectedConfiguration := "HTTPS or TLS listener uses an ELB security policy with ML-KEM key exchange, such as ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09."

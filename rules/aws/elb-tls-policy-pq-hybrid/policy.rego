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

# Graded against NSA CSA PP-26-4956 (Dec 2026), section 2. Policy data: ALB and NLB security
# policy docs, 2026-12-05. Shared copy of the lists: docs/pqc-allow-list.yaml.
# PQ key exchange and TLS 1.2 or later. The hybrid groups (X25519MLKEM768 and others) are
# commercial PQ, not CNSA 2.0; only CNSA2-INTEROP1 (TLS 1.3 only) offers ML-KEM-1024 alone; INTEROP2 also allows TLS 1.2.
pq_policies := {
	"ELBSecurityPolicy-TLS13-1-3-PQ-2025-09",
	"ELBSecurityPolicy-TLS13-1-2-PQ-2025-09",
	"ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09",
	"ELBSecurityPolicy-TLS13-1-2-Ext2-PQ-2025-09",
	"ELBSecurityPolicy-TLS13-1-2-Ext1-PQ-2025-09",
	"ELBSecurityPolicy-TLS13-1-3-FIPS-PQ-2025-09",
	"ELBSecurityPolicy-TLS13-1-2-FIPS-PQ-2025-09",
	"ELBSecurityPolicy-TLS13-1-2-Res-FIPS-PQ-2025-09",
	"ELBSecurityPolicy-TLS13-1-2-Ext2-FIPS-PQ-2025-09",
	"ELBSecurityPolicy-TLS13-1-2-Ext1-FIPS-PQ-2025-09",
	"ELBSecurityPolicy-TLS13-1-2-Ext0-FIPS-PQ-2025-09",
	"ELBSecurityPolicy-TLS13-1-3-CNSA2-INTEROP1-FIPS-PQ-2026-07",
	"ELBSecurityPolicy-TLS13-1-2-CNSA2-INTEROP2-FIPS-PQ-2026-07",
}

# Classical TLS 1.3 only, or TLS 1.2 with CNSA 1.0 suites only (strict RFC 9151).
# ELBSecurityPolicy-TLS13-1-0-PQ-2025-09 and -TLS13-1-0-FIPS-PQ-2025-09 allow TLS 1.0, so they fail.
cnsa1_policies := {
	"ELBSecurityPolicy-TLS13-1-3-2021-06",
	"ELBSecurityPolicy-TLS13-1-3-FIPS-2023-04",
	"ELBSecurityPolicy-TLS13-1-3-RFC9151-FIPS-2023-07",
	"ELBSecurityPolicy-TLS13-1-2-RFC9151-FIPS-2023-07",
}

# Classic ELB ListenerDescriptions items nest the protocol in Listener and carry PolicyNames, not SslPolicy.
nested := fieldd(input, "Listener", "listener", {})

# A string protocol is compared trimmed and upper-cased, so a blank one counts as missing.
norm(p) := trim_space(upper(p)) if {
	is_string(p)
} else := p

# A nested Listener object owns the protocol, with or without PolicyNames; a blank or missing nested
# protocol stays missing, so a merged top-level value can never stand in for it.
protocol := norm(fieldd(nested, "Protocol", "protocol", "")) if {
	is_object(field(input, "Listener", "listener"))
} else := p if {
	p := norm(fieldd(input, "Protocol", "protocol", ""))
	p != ""
} else := ""

# A nested Listener object is the Classic shape: graded by PolicyNames, never by a merged SslPolicy.
classic if is_array(fieldd(input, "PolicyNames", "policyNames", null))

classic if is_object(field(input, "Listener", "listener"))

# Plain ELB listener protocols (ALB, NLB, GWLB, Classic) that carry no ELB TLS policy.
plain_protocols := {"HTTP", "TCP", "UDP", "TCP_UDP", "GENEVE", "QUIC", "TCP_QUIC"}

ssl_policy := fieldd(input, "SslPolicy", "sslPolicy", "")

# Skip only a listener that is known to be plain, or that shows neither a protocol nor a policy.
# A missing or unrecognized protocol is still graded, so the policy decides. A Classic HTTPS or SSL
# listener has no ELB TLS security policy, so it always lands in the fail tier.
out_of_scope if protocol in plain_protocols

out_of_scope if {
	protocol == ""
	ssl_policy == ""
	not classic
}

tier := "skip" if {
	out_of_scope
} else := "fail" if {
	classic
} else := "pass" if {
	ssl_policy in pq_policies
} else := "interim" if {
	ssl_policy in cnsa1_policies
} else := "fail"

default result := "pass"

result := "skip" if {
	tier == "skip"
} else := "fail" if {
	tier == "fail"
}

currentConfiguration := sprintf("Classic ELB %v listener uses PolicyNames %v, not an ELB TLS security policy; Classic ELB offers no PQ or CNSA 1.0 policy (NSA CSA PP-26-4956, section 2).", [protocol, fieldd(input, "PolicyNames", "policyNames", [])]) if {
	result == "fail"
	classic
} else := sprintf("Listener security policy %v allows TLS below 1.2 or classical TLS outside CNSA 1.0 (NSA CSA PP-26-4956, section 2).", [ssl_policy]) if {
	result == "fail"
	ssl_policy != ""
} else := "Listener has no security policy." if {
	result == "fail"
}

expectedConfiguration := "Listener uses a TLS 1.2+ ELB policy with ML-KEM key exchange, such as ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09."

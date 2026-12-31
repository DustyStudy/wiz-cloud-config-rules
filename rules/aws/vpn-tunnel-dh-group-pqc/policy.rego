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

# Graded against NSA CSA PP-26-4956 (Dec 2026), section 2, and the US Government joint statement of
# 2026-12-30, which says to mitigate Diffie-Hellman groups 22, 23 and 24 immediately.
# Shared copy of the lists: docs/pqc-allow-list.yaml.
# Below 2048 bits, or named in the statement. These fail even when ML-KEM is required.
deprecated_groups := {
	"2",
	"5",
	"22",
	"23",
	"24",
}

# CNSA 1.0 classical: MODP 3072 or larger, P-384 and P-521.
cnsa1_groups := {
	"15",
	"16",
	"17",
	"18",
	"20",
	"21",
}

# IKEv2 key exchange methods ML-KEM-512, ML-KEM-768 and ML-KEM-1024.
ml_kem_methods := {
	"35",
	"36",
	"37",
}

options := fieldd(input, "Options", "options", {})

state := lower(sprintf("%v", [fieldd(input, "State", "state", "")]))

in_scope if not state in {"deleting", "deleted"}

# Tunnel options may be nested under Options (DescribeVpnConnections) or flat on the resource.
raw_tunnels := v if {
	is_object(options)
	v := fieldd(options, "TunnelOptions", "tunnelOptions", [])
	v != []
} else := fieldd(input, "TunnelOptions", "tunnelOptions", [])

tunnels := raw_tunnels if {
	is_array(raw_tunnels)
} else := []

# One list entry as text: {"Value": 20}, 20 and "20" all read as "20".
entry(x) := lower(trim_space(sprintf("%v", [fieldd(x, "Value", "value", "")]))) if {
	is_object(x)
} else := lower(trim_space(sprintf("%v", [x])))

# The names in a list. Missing or empty is the empty set; a value that is not a list is unreadable.
names(obj, pascal, camel) := {entry(x) | some x in raw} if {
	raw := fieldd(obj, pascal, camel, [])
	is_array(raw)
} else := {"unreadable"}

# A phase with no groups set has the AWS default: every group (phase 1 has no group 5).
groups(tunnel, pascal, camel, not_offered) := v if {
	v := names(tunnel, pascal, camel)
	count(v) > 0
} else := ((deprecated_groups | cnsa1_groups) | {"14", "19"}) - not_offered

tunnel_groups(tunnel) := groups(tunnel, "Phase1DHGroupNumbers", "phase1DHGroupNumbers", {"5"}) | groups(tunnel, "Phase2DHGroupNumbers", "phase2DHGroupNumbers", set())

# The phase's own group list holds only ML-KEM methods, which AWS accepts there too.
requires_ml_kem(tunnel, phase) if only_ml_kem(names(tunnel, sprintf("Phase%dDHGroupNumbers", [phase]), sprintf("phase%dDHGroupNumbers", [phase])))

# A required round that lists only ML-KEM methods. An optional round, or one that also lists a
# classical method, can come up without ML-KEM.
requires_ml_kem(tunnel, phase) if {
	some x in fieldd(tunnel, sprintf("Phase%dAdditionalKeyExchanges", [phase]), sprintf("phase%dAdditionalKeyExchanges", [phase]), [])
	lower(fieldd(x, "Requirement", "requirement", "")) == "required"
	only_ml_kem(names(x, "KeyExchangeMethods", "keyExchangeMethods"))
}

only_ml_kem(methods) if {
	count(methods) > 0
	count(methods - ml_kem_methods) == 0
}

# ML-KEM exists only in IKEv2; a missing list means AWS allows IKEv1 as well.
post_quantum(tunnel) if {
	names(tunnel, "IkeVersions", "ikeVersions") == {"ikev2"}
	requires_ml_kem(tunnel, 1)
	requires_ml_kem(tunnel, 2)
}

tunnel_tier(tunnel) := "fail" if {
	count(tunnel_groups(tunnel) & deprecated_groups) > 0
} else := "pass" if {
	post_quantum(tunnel)
} else := "interim" if {
	count((tunnel_groups(tunnel) - cnsa1_groups) - ml_kem_methods) == 0
} else := "fail"

tiers := {tunnel_tier(t) | some t in tunnels}

default result := "pass"

result := "skip" if {
	not in_scope
} else := "fail" if {
	count(tunnels) == 0
} else := "fail" if {
	"fail" in tiers
}

# Never print a tunnel: it can hold the pre-shared key.
failing_groups := {g | some t in tunnels; tunnel_tier(t) == "fail"; some g in (tunnel_groups(t) - cnsa1_groups)}

currentConfiguration := "VPN connection has no readable tunnel options, so the AWS defaults (every Diffie-Hellman group) may apply." if {
	result == "fail"
	count(tunnels) == 0
} else := sprintf("A VPN tunnel allows Diffie-Hellman groups below CNSA 1.0: %v (NSA CSA PP-26-4956, section 2).", [concat(", ", sort(failing_groups))]) if {
	result == "fail"
}

expectedConfiguration := "Every tunnel allows only IKEv2 with a required ML-KEM round in both phases, or as an interim step only groups 15-18, 20 and 21."

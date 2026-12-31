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

# A phase with no groups set has the AWS default: every group.
groups(tunnel, pascal, camel) := v if {
	v := names(tunnel, pascal, camel)
	count(v) > 0
} else := (deprecated_groups | cnsa1_groups) | {"14", "19"}

tunnel_groups(tunnel) := groups(tunnel, "Phase1DHGroupNumbers", "phase1DHGroupNumbers") | groups(tunnel, "Phase2DHGroupNumbers", "phase2DHGroupNumbers")

# A required round that lists only ML-KEM methods. An optional round, or one that also lists a
# classical method, can come up without ML-KEM.
requires_ml_kem(tunnel, pascal, camel) if {
	some x in fieldd(tunnel, pascal, camel, [])
	lower(fieldd(x, "Requirement", "requirement", "")) == "required"
	methods := names(x, "KeyExchangeMethods", "keyExchangeMethods")
	count(methods) > 0
	count(methods - ml_kem_methods) == 0
}

# ML-KEM rounds exist only in IKEv2; a missing list means AWS allows IKEv1 as well.
post_quantum(tunnel) if {
	names(tunnel, "IkeVersions", "ikeVersions") == {"ikev2"}
	requires_ml_kem(tunnel, "Phase1AdditionalKeyExchanges", "phase1AdditionalKeyExchanges")
	requires_ml_kem(tunnel, "Phase2AdditionalKeyExchanges", "phase2AdditionalKeyExchanges")
}

tunnel_tier(tunnel) := "fail" if {
	count(tunnel_groups(tunnel) & deprecated_groups) > 0
} else := "pass" if {
	post_quantum(tunnel)
} else := "interim" if {
	count(tunnel_groups(tunnel) - cnsa1_groups) == 0
} else := "fail"

tiers := {tunnel_tier(t) | some t in tunnels}

default result := "pass"

# Only the interim tier fails here; vpn-tunnel-dh-group-pqc reports weaker and unreadable tunnels.
result := "skip" if {
	not in_scope
} else := "fail" if {
	"interim" in tiers
}

currentConfiguration := "A VPN tunnel allows only CNSA 1.0 Diffie-Hellman groups and can come up without ML-KEM: interim only, not post-quantum (NSA CSA PP-26-4956)." if result == "fail"

expectedConfiguration := "Every tunnel allows only IKEv2 and has a required round that lists only ML-KEM methods in both phases."

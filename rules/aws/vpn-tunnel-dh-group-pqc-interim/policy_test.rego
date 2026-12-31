package wiz_test

import future.keywords.every
import future.keywords.if
import future.keywords.in

import data.wiz

vals(xs) := [{"Value": x} | some x in xs]

round(need, methods) := [{"AdditionalKeyExchangeRound": 1, "Requirement": need, "KeyExchangeMethods": vals(methods)}]

tunnel(g1, g2, ike, r1, r2) := {
	"PreSharedKey": "do-not-report",
	"Phase1DHGroupNumbers": vals(g1),
	"Phase2DHGroupNumbers": vals(g2),
	"IkeVersions": vals(ike),
	"Phase1AdditionalKeyExchanges": r1,
	"Phase2AdditionalKeyExchanges": r2,
}

vpn(tunnels) := {"VpnConnectionId": "vpn-1", "State": "available", "Options": {"TunnelOptions": tunnels}}

classical(g) := tunnel(g, g, ["ikev2"], [], [])

required := round("required", [36, 37])

pq := tunnel([20], [20], ["ikev2"], required, required)

test_weak_groups if {
	every g in [2, 5, 14, 19, 22, 23, 24, 99] {
		wiz.result == "pass" with input as vpn([classical([20, g])])
	}
}

test_weak_group_in_phase_2_only if {
	wiz.result == "pass" with input as vpn([tunnel([20], [20, 24], ["ikev2"], [], [])])
}

test_cnsa1_groups if {
	every g in [15, 16, 17, 18, 20, 21] {
		wiz.result == "fail" with input as vpn([classical([g])])
	}
}

test_unset_tunnel_has_aws_defaults if {
	every t in [{}, {"Phase1DHGroupNumbers": [], "Phase2DHGroupNumbers": null}, {"Phase1DHGroupNumbers": vals([20])}] {
		wiz.result == "pass" with input as vpn([t])
	}
}

test_required_ml_kem_passes if {
	wiz.result == "pass" with input as vpn([pq, pq])
	wiz.result == "pass" with input as vpn([tunnel([19], [14], ["ikev2"], required, required)])
}

test_deprecated_group_with_ml_kem if {
	wiz.result == "pass" with input as vpn([tunnel([20, 24], [20], ["ikev2"], required, required)])
}

test_tunnel_that_can_skip_ml_kem if {
	every t in [
		tunnel([20], [20], ["ikev2"], round("optional", [37]), required),
		tunnel([20], [20], ["ikev2"], required, []),
		tunnel([20], [20], ["ikev2"], round("required", [21, 37]), required),
		tunnel([20], [20], ["ikev2"], round("required", []), required),
		tunnel([20], [20], ["ikev1", "ikev2"], required, required),
		tunnel([20], [20], [], required, required),
	] {
		wiz.result == "fail" with input as vpn([t])
	}
}

test_weakest_tunnel_decides if {
	wiz.result == "pass" with input as vpn([pq, classical([22])])
	wiz.result == "fail" with input as vpn([pq, classical([20])])
}

test_no_or_unreadable_tunnel_options if {
	every i in [{}, {"State": "available"}, vpn([]), vpn("x"), {"Options": "x"}, {"Options": null}] {
		wiz.result == "pass" with input as i
	}
}

test_unreadable_groups if {
	every g in ["20", 20, {"Items": [20]}, [null], [{"Value": null}]] {
		wiz.result == "pass" with input as vpn([{"Phase1DHGroupNumbers": g, "Phase2DHGroupNumbers": vals([20])}])
	}
}

test_unreadable_rounds_are_not_ml_kem if {
	every r in ["x", [5], [{"Requirement": 5, "KeyExchangeMethods": vals([37])}], [{"Requirement": "required", "KeyExchangeMethods": 37}]] {
		wiz.result == "fail" with input as vpn([tunnel([20], [20], ["ikev2"], r, r)])
	}
}

test_flat_camel_case_and_plain_values if {
	wiz.result == "pass" with input as {"tunnelOptions": [{"phase1DHGroupNumbers": ["20", "22"], "phase2DHGroupNumbers": [20]}]}
	wiz.result == "fail" with input as {"options": {"tunnelOptions": [{"phase1DHGroupNumbers": [{"value": 20}], "phase2DHGroupNumbers": [21]}]}}
}

test_ml_kem_in_the_group_lists if {
	wiz.result == "pass" with input as vpn([tunnel([20], [37], ["ikev2"], required, [])])
	wiz.result == "fail" with input as vpn([tunnel([20], [20, 37], ["ikev2"], [], [])])
	wiz.result == "pass" with input as vpn([tunnel([14], [37], ["ikev2"], [], [])])
}

test_deleted_connection_skips if {
	every s in ["deleted", "deleting", "Deleted"] {
		wiz.result == "skip" with input as {"State": s}
	}
}

test_fail_message if {
	wiz.currentConfiguration == "A VPN tunnel allows only CNSA 1.0 Diffie-Hellman groups and can come up without ML-KEM: interim only, not post-quantum (NSA CSA PP-26-4956)." with input as vpn([classical([20])])
}

package wiz_test

import future.keywords.if

import data.wiz

listener(proto, policy) := {"Protocol": proto, "SslPolicy": policy, "Port": 443}

test_alb_res_pq_passes if {
	wiz.result == "pass" with input as listener("HTTPS", "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09")
}

test_nlb_fips_pq_passes if {
	wiz.result == "pass" with input as listener("TLS", "ELBSecurityPolicy-TLS13-1-2-Res-FIPS-PQ-2025-09")
}

test_ext0_fips_pq_passes if {
	wiz.result == "pass" with input as listener("TLS", "ELBSecurityPolicy-TLS13-1-2-Ext0-FIPS-PQ-2025-09")
}

test_cnsa2_passes if {
	wiz.result == "pass" with input as listener("HTTPS", "ELBSecurityPolicy-TLS13-1-3-CNSA2-INTEROP1-FIPS-PQ-2026-07")
}

test_cli_default_fails if {
	wiz.result == "fail" with input as listener("HTTPS", "ELBSecurityPolicy-2016-08")
}

test_tls13_non_pq_fails if {
	wiz.result == "fail" with input as listener("TLS", "ELBSecurityPolicy-TLS13-1-2-Res-2021-06")
}

test_fips_non_pq_fails if {
	wiz.result == "fail" with input as listener("HTTPS", "ELBSecurityPolicy-TLS13-1-2-FIPS-2023-04")
}

test_rfc9151_fails if {
	wiz.result == "fail" with input as listener("HTTPS", "ELBSecurityPolicy-TLS13-1-2-RFC9151-INTEROP4-FIPS-2023-07")
}

# Backend-only policy; a listener cannot select it, so it is not on the allow list.
test_backend_only_cnsa2_fails if {
	wiz.result == "fail" with input as listener("HTTPS", "ELBSecurityPolicy-TLS13-1-2-CNSA2-INTEROP3-FIPS-PQ-2026-07")
}

test_lookalike_name_fails if {
	wiz.result == "fail" with input as listener("HTTPS", "elbsecuritypolicy-tls13-1-2-res-pq-2025-09")
}

test_policy_missing_fails if {
	wiz.result == "fail" with input as {"Protocol": "HTTPS"}
}

test_http_skips if {
	wiz.result == "skip" with input as listener("HTTP", null)
}

test_tcp_skips if {
	wiz.result == "skip" with input as {"Protocol": "TCP"}
}

test_protocol_missing_skips if {
	wiz.result == "skip" with input as {"SslPolicy": "ELBSecurityPolicy-2016-08"}
}

test_camel_case_passes if {
	wiz.result == "pass" with input as {"protocol": "HTTPS", "sslPolicy": "ELBSecurityPolicy-TLS13-1-3-PQ-2025-09"}
}

test_null_pascal_falls_back_to_camel if {
	wiz.result == "fail" with input as {"Protocol": "HTTPS", "SslPolicy": null, "sslPolicy": "ELBSecurityPolicy-2016-08"}
}

test_fail_message_policy if {
	wiz.currentConfiguration == "Listener security policy ELBSecurityPolicy-2016-08 has no ML-KEM key exchange." with input as listener("HTTPS", "ELBSecurityPolicy-2016-08")
}

test_fail_message_missing if {
	wiz.currentConfiguration == "Listener has no security policy." with input as {"Protocol": "TLS"}
}

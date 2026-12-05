package wiz_test

import future.keywords.every
import future.keywords.if
import future.keywords.in

import data.wiz

test_pq_policies_pass if {
	every p in ["ELBSecurityPolicy-TLS13-1-3-PQ-2025-09", "ELBSecurityPolicy-TLS13-1-2-PQ-2025-09", "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09", "ELBSecurityPolicy-TLS13-1-2-Ext2-PQ-2025-09", "ELBSecurityPolicy-TLS13-1-2-Ext1-PQ-2025-09", "ELBSecurityPolicy-TLS13-1-3-FIPS-PQ-2025-09", "ELBSecurityPolicy-TLS13-1-2-FIPS-PQ-2025-09", "ELBSecurityPolicy-TLS13-1-2-Res-FIPS-PQ-2025-09", "ELBSecurityPolicy-TLS13-1-2-Ext2-FIPS-PQ-2025-09", "ELBSecurityPolicy-TLS13-1-2-Ext1-FIPS-PQ-2025-09", "ELBSecurityPolicy-TLS13-1-2-Ext0-FIPS-PQ-2025-09", "ELBSecurityPolicy-TLS13-1-3-CNSA2-INTEROP1-FIPS-PQ-2026-07", "ELBSecurityPolicy-TLS13-1-2-CNSA2-INTEROP2-FIPS-PQ-2026-07"] {
		wiz.result == "pass" with input as {"Protocol": "HTTPS", "SslPolicy": p}
	}
}

test_cnsa1_policies if {
	every p in ["ELBSecurityPolicy-TLS13-1-3-2021-06", "ELBSecurityPolicy-TLS13-1-3-FIPS-2023-04", "ELBSecurityPolicy-TLS13-1-3-RFC9151-FIPS-2023-07", "ELBSecurityPolicy-TLS13-1-2-RFC9151-FIPS-2023-07"] {
		wiz.result == "pass" with input as {"Protocol": "HTTPS", "SslPolicy": p}
	}
}

test_other_policies if {
	every p in ["ELBSecurityPolicy-TLS13-1-0-PQ-2025-09", "ELBSecurityPolicy-TLS13-1-0-FIPS-PQ-2025-09", "ELBSecurityPolicy-2016-08", "ELBSecurityPolicy-TLS13-1-2-Res-2021-06", "ELBSecurityPolicy-TLS13-1-2-FIPS-2023-04", "ELBSecurityPolicy-TLS13-1-2-Ext0-RFC9151-FIPS-2023-07", "ELBSecurityPolicy-TLS13-1-2-RFC9151-INTEROP4-FIPS-2023-07", "ELBSecurityPolicy-TLS13-1-2-CNSA2-INTEROP3-FIPS-PQ-2026-07", "elbsecuritypolicy-tls13-1-2-res-pq-2025-09"] {
		wiz.result == "fail" with input as {"Protocol": "HTTPS", "SslPolicy": p}
	}
}

test_nlb_tls_listener_graded if {
	wiz.result == "pass" with input as {"Protocol": "TLS", "SslPolicy": "ELBSecurityPolicy-TLS13-1-3-2021-06"}
}

test_mixed_case_protocol_graded if {
	wiz.result == "fail" with input as {"Protocol": "Https", "SslPolicy": "ELBSecurityPolicy-2016-08"}
}

test_missing_protocol_with_policy_graded if {
	wiz.result == "fail" with input as {"SslPolicy": "ELBSecurityPolicy-2016-08"}
}

test_non_string_protocol_graded if {
	wiz.result == "pass" with input as {"Protocol": 443, "SslPolicy": "ELBSecurityPolicy-TLS13-1-3-2021-06"}
}

test_policy_missing if {
	wiz.result == "fail" with input as {"Protocol": "HTTPS"}
}

test_padded_protocol_graded if {
	wiz.result == "fail" with input as {"Protocol": "TLS ", "SslPolicy": "ELBSecurityPolicy-2016-08"}
}

test_http_skips if {
	wiz.result == "skip" with input as {"Protocol": "HTTP", "SslPolicy": null}
}

test_tcp_skips if {
	wiz.result == "skip" with input as {"protocol": "tcp"}
}

test_empty_listener_skips if {
	wiz.result == "skip" with input as {}
}

test_camel_case if {
	wiz.result == "pass" with input as {"protocol": "HTTPS", "sslPolicy": "ELBSecurityPolicy-TLS13-1-2-RFC9151-FIPS-2023-07"}
}

test_null_pascal_falls_back_to_camel if {
	wiz.result == "fail" with input as {"Protocol": "HTTPS", "SslPolicy": null, "sslPolicy": "ELBSecurityPolicy-2016-08"}
}

test_fail_message_policy if {
	wiz.currentConfiguration == "Listener security policy ELBSecurityPolicy-2016-08 has no PQ key exchange and allows classical TLS below CNSA 1.0 (NSA CSA PP-26-4956, section 2)." with input as {"Protocol": "HTTPS", "SslPolicy": "ELBSecurityPolicy-2016-08"}
}

test_fail_message_missing if {
	wiz.currentConfiguration == "Listener has no security policy." with input as {"Protocol": "TLS"}
}

test_classic_ssl_listener_graded if {
	wiz.result == "fail" with input as {"Protocol": "SSL", "SslPolicy": "ELBSecurityPolicy-2016-08"}
}

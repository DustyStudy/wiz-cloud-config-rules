package wiz_test

import future.keywords.if

import data.wiz

domain(policy) := {"DomainName": "api.example.com", "SecurityPolicy": policy, "EndpointConfiguration": {"Types": ["REGIONAL"]}}

test_pq_passes if {
	wiz.result == "pass" with input as domain("SecurityPolicy_TLS13_1_2_PQ_2025_09")
}

test_fips_pfs_pq_passes if {
	wiz.result == "pass" with input as domain("SecurityPolicy_TLS13_1_2_FIPS_PFS_PQ_2025_09")
}

test_ext2_fips_pq_passes if {
	wiz.result == "pass" with input as domain("SecurityPolicy_TLS13_1_2_Ext2_FIPS_PQ_2025_09")
}

test_tls_1_2_fails if {
	wiz.result == "fail" with input as domain("TLS_1_2")
}

test_tls_1_0_fails if {
	wiz.result == "fail" with input as domain("TLS_1_0")
}

test_tls13_only_non_pq_fails if {
	wiz.result == "fail" with input as domain("SecurityPolicy_TLS13_1_3_2025_09")
}

test_edge_policy_fails if {
	wiz.result == "fail" with input as domain("SecurityPolicy_TLS13_2025_EDGE")
}

test_policy_missing_fails if {
	wiz.result == "fail" with input as {"DomainName": "api.example.com"}
}

test_camel_case_passes if {
	wiz.result == "pass" with input as {"domainName": "api.example.com", "securityPolicy": "SecurityPolicy_TLS13_1_2_PFS_PQ_2025_09"}
}

test_null_pascal_falls_back_to_camel if {
	wiz.result == "pass" with input as {"SecurityPolicy": null, "securityPolicy": "SecurityPolicy_TLS13_1_2_FIPS_PQ_2025_09"}
}

test_fail_message_policy if {
	wiz.currentConfiguration == "Security policy TLS_1_2 has no post-quantum key exchange." with input as domain("TLS_1_2")
}

test_fail_message_missing if {
	wiz.currentConfiguration == "No security policy is set, so the TLS_1_2 default applies." with input as {}
}

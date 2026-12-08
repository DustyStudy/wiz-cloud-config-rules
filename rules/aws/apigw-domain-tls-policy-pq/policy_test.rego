package wiz_test

import future.keywords.every
import future.keywords.if
import future.keywords.in

import data.wiz

test_pq_policies_pass if {
	every p in ["SecurityPolicy_TLS13_1_2_PQ_2025_09", "SecurityPolicy_TLS13_1_2_PFS_PQ_2025_09", "SecurityPolicy_TLS13_1_2_FIPS_PQ_2025_09", "SecurityPolicy_TLS13_1_2_FIPS_PFS_PQ_2025_09", "SecurityPolicy_TLS13_1_2_Ext2_PQ_2025_09", "SecurityPolicy_TLS13_1_2_Ext2_FIPS_PQ_2025_09"] {
		wiz.result == "pass" with input as {"DomainName": "api.example.com", "SecurityPolicy": p}
	}
}

test_tls13_only_policies if {
	every p in ["SecurityPolicy_TLS13_1_3_2025_09", "SecurityPolicy_TLS13_1_3_FIPS_2025_09", "SecurityPolicy_TLS13_2025_EDGE"] {
		wiz.result == "pass" with input as {"DomainName": "api.example.com", "SecurityPolicy": p}
	}
}

test_other_policies if {
	every p in ["TLS_1_0", "TLS_1_2", "SecurityPolicy_TLS13_1_2_2021_06", "SecurityPolicy_TLS12_PFS_2025_EDGE", "SecurityPolicy_TLS12_2018_EDGE"] {
		wiz.result == "fail" with input as {"DomainName": "api.example.com", "SecurityPolicy": p}
	}
}

test_policy_missing if {
	wiz.result == "fail" with input as {"DomainName": "api.example.com"}
}

test_camel_case if {
	wiz.result == "pass" with input as {"securityPolicy": "SecurityPolicy_TLS13_1_2_PFS_PQ_2025_09"}
}

test_null_pascal_falls_back_to_camel if {
	wiz.result == "pass" with input as {"SecurityPolicy": null, "securityPolicy": "SecurityPolicy_TLS13_1_3_2025_09"}
}

test_v2_configuration_graded if {
	wiz.result == "fail" with input as {"DomainNameConfigurations": [{"SecurityPolicy": "TLS_1_2"}]}
}

test_v2_empty_configuration_gets_default if {
	wiz.result == "fail" with input as {"DomainNameConfigurations": [{}, {"SecurityPolicy": "SecurityPolicy_TLS13_1_2_PQ_2025_09"}]}
}

test_non_string_policy if {
	wiz.result == "fail" with input as {"SecurityPolicy": 42}
}

test_v2_all_pq_passes if {
	wiz.result == "pass" with input as {"domainNameConfigurations": [{"securityPolicy": "SecurityPolicy_TLS13_1_2_PQ_2025_09"}]}
}

test_v2_worst_configuration_wins if {
	wiz.result == "fail" with input as {"DomainNameConfigurations": [{"SecurityPolicy": "SecurityPolicy_TLS13_1_2_PQ_2025_09"}, {"SecurityPolicy": "TLS_1_0"}]}
}

test_v2_interim_configuration if {
	wiz.result == "pass" with input as {"DomainNameConfigurations": [{"SecurityPolicy": "SecurityPolicy_TLS13_1_2_PQ_2025_09"}, {"SecurityPolicy": "SecurityPolicy_TLS13_1_3_2025_09"}]}
}

test_fail_message_policy if {
	wiz.currentConfiguration == "Security policy TLS_1_0 has no PQ key exchange and allows classical suites or TLS below 1.3 outside CNSA 1.0 (NSA CSA PP-26-4956, section 2)." with input as {"domainNameConfigurations": [{"securityPolicy": "TLS_1_0"}]}
}

test_fail_message_missing if {
	wiz.currentConfiguration == "No security policy is reported, so the TLS_1_2 default is assumed." with input as {}
}

test_fail_message_non_string if {
	wiz.currentConfiguration == "Security policy 42 has no PQ key exchange and allows classical suites or TLS below 1.3 outside CNSA 1.0 (NSA CSA PP-26-4956, section 2)." with input as {"SecurityPolicy": 42}
}

# A valid top-level policy must not mask malformed v2 configurations.
test_malformed_configurations_fail if {
	every c in ["SecurityPolicy_TLS13_1_2_PQ_2025_09", ["SecurityPolicy_TLS13_1_2_PQ_2025_09"], [{"SecurityPolicy": "SecurityPolicy_TLS13_1_2_PQ_2025_09"}, 7], {"SecurityPolicy": "SecurityPolicy_TLS13_1_2_PQ_2025_09"}] {
		wiz.result == "fail" with input as {"SecurityPolicy": "SecurityPolicy_TLS13_1_2_PQ_2025_09", "DomainNameConfigurations": c}
	}
}

test_fail_message_malformed if {
	wiz.currentConfiguration == "DomainNameConfigurations is not an array of objects, so its security policies cannot be graded." with input as {"SecurityPolicy": "SecurityPolicy_TLS13_1_2_PQ_2025_09", "domainNameConfigurations": "x"}
}

test_null_configurations_are_absent if {
	wiz.result == "pass" with input as {"SecurityPolicy": "SecurityPolicy_TLS13_1_2_PQ_2025_09", "DomainNameConfigurations": null}
}

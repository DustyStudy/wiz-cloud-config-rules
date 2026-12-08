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
		wiz.result == "fail" with input as {"DomainName": "api.example.com", "SecurityPolicy": p}
	}
}

test_other_policies if {
	every p in ["TLS_1_0", "TLS_1_2", "SecurityPolicy_TLS13_1_2_2021_06", "SecurityPolicy_TLS12_PFS_2025_EDGE", "SecurityPolicy_TLS12_2018_EDGE"] {
		wiz.result == "pass" with input as {"DomainName": "api.example.com", "SecurityPolicy": p}
	}
}

test_policy_missing if {
	wiz.result == "pass" with input as {"DomainName": "api.example.com"}
}

test_camel_case if {
	wiz.result == "pass" with input as {"securityPolicy": "SecurityPolicy_TLS13_1_2_PFS_PQ_2025_09"}
}

test_null_pascal_falls_back_to_camel if {
	wiz.result == "fail" with input as {"SecurityPolicy": null, "securityPolicy": "SecurityPolicy_TLS13_1_3_2025_09"}
}

test_v2_configuration_graded if {
	wiz.result == "pass" with input as {"DomainNameConfigurations": [{"SecurityPolicy": "TLS_1_2"}]}
}

test_v2_empty_configuration_gets_default if {
	wiz.result == "pass" with input as {"DomainNameConfigurations": [{}, {"SecurityPolicy": "SecurityPolicy_TLS13_1_2_PQ_2025_09"}]}
}

test_non_string_policy if {
	wiz.result == "pass" with input as {"SecurityPolicy": 42}
}

test_v2_all_pq_passes if {
	wiz.result == "pass" with input as {"domainNameConfigurations": [{"securityPolicy": "SecurityPolicy_TLS13_1_2_PQ_2025_09"}]}
}

test_v2_worst_configuration_wins if {
	wiz.result == "pass" with input as {"DomainNameConfigurations": [{"SecurityPolicy": "SecurityPolicy_TLS13_1_2_PQ_2025_09"}, {"SecurityPolicy": "TLS_1_0"}]}
}

test_v2_interim_configuration if {
	wiz.result == "fail" with input as {"DomainNameConfigurations": [{"SecurityPolicy": "SecurityPolicy_TLS13_1_2_PQ_2025_09"}, {"SecurityPolicy": "SecurityPolicy_TLS13_1_3_2025_09"}]}
}

test_fail_message if {
	wiz.currentConfiguration == "Security policy SecurityPolicy_TLS13_1_3_2025_09 is classical TLS 1.3: interim only, no PQ key exchange (NSA CSA PP-26-4956, section 2)." with input as {"SecurityPolicy": "SecurityPolicy_TLS13_1_3_2025_09"}
}

# Malformed v2 configurations land in the fail tier, which the base rule reports; a CNSA 1.0
# top-level policy does not make them interim.
test_malformed_configurations_not_interim if {
	every c in ["x", [{"SecurityPolicy": "SecurityPolicy_TLS13_1_3_2025_09"}, 7]] {
		wiz.result == "pass" with input as {"SecurityPolicy": "SecurityPolicy_TLS13_1_3_2025_09", "DomainNameConfigurations": c}
	}
}

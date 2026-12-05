package wiz_test

import future.keywords.if

import data.wiz

server(policy, protocols) := {"Server": {"SecurityPolicyName": policy, "Protocols": protocols}}

test_2025_03_passes if {
	wiz.result == "pass" with input as server("TransferSecurityPolicy-2025-03", ["SFTP"])
}

test_fips_2025_03_passes if {
	wiz.result == "pass" with input as server("TransferSecurityPolicy-FIPS-2025-03", ["SFTP", "FTPS"])
}

test_as2_restricted_passes if {
	wiz.result == "pass" with input as server("TransferSecurityPolicy-AS2Restricted-2025-07", ["SFTP", "AS2"])
}

test_2024_01_fails if {
	wiz.result == "fail" with input as server("TransferSecurityPolicy-2024-01", ["SFTP"])
}

test_ssh_audit_compliant_fails if {
	wiz.result == "fail" with input as server("TransferSecurityPolicy-SshAuditCompliant-2025-02", ["SFTP"])
}

test_deprecated_experimental_pq_fails if {
	wiz.result == "fail" with input as server("TransferSecurityPolicy-PQ-SSH-Experimental-2023-04", ["SFTP"])
}

test_policy_missing_fails if {
	wiz.result == "fail" with input as {"Server": {"Protocols": ["SFTP"]}}
}

test_protocols_missing_defaults_to_sftp if {
	wiz.result == "fail" with input as {"SecurityPolicyName": "TransferSecurityPolicy-2018-11"}
}

test_ftps_only_skips if {
	wiz.result == "skip" with input as server("TransferSecurityPolicy-2018-11", ["FTPS"])
}

test_as2_only_skips if {
	wiz.result == "skip" with input as server("TransferSecurityPolicy-2024-01", ["AS2"])
}

test_camel_case_passes if {
	wiz.result == "pass" with input as {"server": {"securityPolicyName": "TransferSecurityPolicy-2025-03", "protocols": ["SFTP"]}}
}

test_null_pascal_falls_back_to_camel if {
	wiz.result == "fail" with input as {"SecurityPolicyName": null, "securityPolicyName": "TransferSecurityPolicy-2020-06"}
}

test_fail_message_policy if {
	wiz.currentConfiguration == "SFTP server security policy TransferSecurityPolicy-2024-01 has no ML-KEM key exchange." with input as server("TransferSecurityPolicy-2024-01", ["SFTP"])
}

test_fail_message_missing if {
	wiz.currentConfiguration == "SFTP server has no security policy name, so a default without ML-KEM applies." with input as {}
}

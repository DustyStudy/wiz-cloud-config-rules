package wiz_test

import future.keywords.every
import future.keywords.if
import future.keywords.in

import data.wiz

test_pq_policies_pass if {
	every p in ["TransferSecurityPolicy-2025-03", "TransferSecurityPolicy-FIPS-2025-03", "TransferSecurityPolicy-AS2Restricted-2025-07"] {
		wiz.result == "pass" with input as {"Server": {"SecurityPolicyName": p, "Protocols": ["SFTP"]}}
	}
}

test_other_policies_fail if {
	every p in ["TransferSecurityPolicy-2024-01", "TransferSecurityPolicy-SshAuditCompliant-2025-02", "TransferSecurityPolicy-FIPS-2024-05", "TransferSecurityPolicy-2018-11", "TransferSecurityPolicy-PQ-SSH-Experimental-2023-04"] {
		wiz.result == "fail" with input as {"Server": {"SecurityPolicyName": p, "Protocols": ["SFTP"]}}
	}
}

test_policy_missing_fails if {
	wiz.result == "fail" with input as {"Server": {"Protocols": ["SFTP"]}}
}

test_protocols_missing_defaults_to_sftp if {
	wiz.result == "fail" with input as {"SecurityPolicyName": "TransferSecurityPolicy-2018-11"}
}

test_empty_protocols_defaults_to_sftp if {
	wiz.result == "fail" with input as {"Protocols": [], "SecurityPolicyName": "TransferSecurityPolicy-2024-01"}
}

test_string_protocol_graded if {
	wiz.result == "fail" with input as {"Protocols": "SFTP", "SecurityPolicyName": "TransferSecurityPolicy-2024-01"}
}

test_lowercase_protocol_graded if {
	wiz.result == "fail" with input as {"Protocols": ["sftp"], "SecurityPolicyName": "TransferSecurityPolicy-2024-01"}
}

test_empty_string_protocol_fails if {
	wiz.result == "fail" with input as {"Protocols": [""], "SecurityPolicyName": "TransferSecurityPolicy-2024-01"}
}

test_empty_nested_policy_reads_flat if {
	wiz.result == "pass" with input as {"Server": {"SecurityPolicyName": ""}, "SecurityPolicyName": "TransferSecurityPolicy-2025-03"}
}

test_non_list_protocols_fail if {
	wiz.result == "fail" with input as {"Protocols": 5, "SecurityPolicyName": "TransferSecurityPolicy-2024-01"}
}

test_mixed_protocols_fail if {
	wiz.result == "fail" with input as {"Server": {"SecurityPolicyName": "TransferSecurityPolicy-2025-03", "Protocols": ["FTPS", "SFTP"]}}
}

test_ftps_only_fails if {
	wiz.result == "fail" with input as {"Server": {"SecurityPolicyName": "TransferSecurityPolicy-2018-11", "Protocols": ["FTPS"]}}
}

test_as2_only_fails if {
	wiz.result == "fail" with input as {"Protocols": ["AS2"], "SecurityPolicyName": "TransferSecurityPolicy-2024-01"}
}

test_empty_wrapper_reads_flat_fields if {
	wiz.result == "fail" with input as {"Server": {}, "SecurityPolicyName": "TransferSecurityPolicy-2024-01"}
}

test_camel_case_passes if {
	wiz.result == "pass" with input as {"server": {"securityPolicyName": "TransferSecurityPolicy-2025-03", "protocols": ["SFTP"]}}
}

test_null_pascal_falls_back_to_camel if {
	wiz.result == "fail" with input as {"SecurityPolicyName": null, "securityPolicyName": "TransferSecurityPolicy-2020-06"}
}

test_fail_message_policy if {
	wiz.currentConfiguration == "SFTP server security policy TransferSecurityPolicy-2024-01 has no ML-KEM key exchange (NSA CSA PP-26-4956, section 2)." with input as {"SecurityPolicyName": "TransferSecurityPolicy-2024-01"}
}

test_fail_message_missing if {
	wiz.currentConfiguration == "SFTP server has no security policy name, so a default without ML-KEM applies." with input as {}
}

test_fail_message_other_protocols if {
	wiz.currentConfiguration == "Server also offers FTP, FTPS; only SFTP gets ML-KEM key exchange (NSA CSA PP-26-4956, section 2)." with input as {"Protocols": ["SFTP", "ftps", "FTP"], "SecurityPolicyName": "TransferSecurityPolicy-2025-03"}
}

test_unreadable_protocols_fail_on_pq_policy if {
	every p in [{"Items": ["FTP"]}, [{"Value": "FTP"}], 5, [""]] {
		wiz.result == "fail" with input as {"Protocols": p, "SecurityPolicyName": "TransferSecurityPolicy-2025-03"}
	}
}

test_null_protocols_default_to_sftp if {
	wiz.result == "pass" with input as {"Protocols": null, "SecurityPolicyName": "TransferSecurityPolicy-2025-03"}
}

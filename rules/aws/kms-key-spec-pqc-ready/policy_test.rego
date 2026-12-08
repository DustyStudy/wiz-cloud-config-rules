package wiz_test

import future.keywords.every
import future.keywords.if
import future.keywords.in

import data.wiz

test_pq_and_symmetric_pass if {
	every p in ["SYMMETRIC_DEFAULT", "HMAC_256", "ML_DSA_44", "ML_DSA_65", "ML_DSA_87", "ML_KEM_512", "ML_KEM_768", "ML_KEM_1024"] {
		wiz.result == "pass" with input as {"KeyMetadata": {"KeySpec": p}}
	}
}

test_cnsa1_specs if {
	every p in ["RSA_3072", "RSA_4096", "ECC_NIST_P384", "ECC_NIST_P521"] {
		wiz.result == "pass" with input as {"KeyMetadata": {"KeySpec": p}}
	}
}

test_below_cnsa1_specs if {
	every p in ["RSA_2048", "ECC_NIST_P256", "ECC_SECG_P256K1", "ECC_NIST_EDWARDS25519", "SM2"] {
		wiz.result == "fail" with input as {"KeyMetadata": {"KeySpec": p}}
	}
}

test_lowercase_spec_graded if {
	wiz.result == "fail" with input as {"KeyMetadata": {"KeySpec": "rsa_2048"}}
}

test_flat_camel_case if {
	wiz.result == "pass" with input as {"keySpec": "RSA_4096"}
}

test_legacy_customer_master_key_spec if {
	wiz.result == "fail" with input as {"KeyMetadata": {"CustomerMasterKeySpec": "ECC_NIST_P256"}}
}

test_empty_wrapper_reads_flat_spec if {
	wiz.result == "fail" with input as {"KeyMetadata": {}, "keySpec": "ECC_NIST_P256"}
}

test_null_pascal_falls_back_to_camel if {
	wiz.result == "pass" with input as {"KeyMetadata": {"KeySpec": null, "keySpec": "ECC_NIST_P384"}}
}

test_spec_missing_fails if {
	wiz.result == "fail" with input as {"KeyMetadata": {"KeyManager": "CUSTOMER"}}
}

test_spec_missing_message if {
	startswith(wiz.currentConfiguration, "No key spec reported") with input as {"KeyMetadata": {"KeyManager": "CUSTOMER"}}
}

test_non_string_spec if {
	wiz.result == "fail" with input as {"KeyMetadata": {"KeySpec": 5}}
}

test_padded_spec_graded if {
	wiz.result == "fail" with input as {"KeySpec": " RSA_2048"}
}

test_fail_message if {
	wiz.currentConfiguration == "Key spec RSA_2048 is not approved in CNSA 1.0 or CNSA 2.0 (NSA CSA PP-26-4956, section 1)." with input as {"KeySpec": "RSA_2048"}
}

test_unrecognized_spec_fails if {
	every s in ["RSA2048", "bogus", "  ", "ML_DSA_99"] {
		wiz.result == "fail" with input as {"KeyMetadata": {"KeySpec": s}}
	}
}

test_empty_key_spec_reads_legacy_field if {
	wiz.result == "fail" with input as {"KeySpec": "", "CustomerMasterKeySpec": "RSA_2048"}
}

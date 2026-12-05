package wiz_test

import future.keywords.if

import data.wiz

key(spec) := {"KeyMetadata": {"KeySpec": spec, "KeyManager": "CUSTOMER", "KeyState": "Enabled"}}

test_rsa_2048_fails if {
	wiz.result == "fail" with input as key("RSA_2048")
}

test_rsa_4096_fails if {
	wiz.result == "fail" with input as key("RSA_4096")
}

test_ecc_p256_fails if {
	wiz.result == "fail" with input as key("ECC_NIST_P256")
}

test_ecc_ed25519_fails if {
	wiz.result == "fail" with input as key("ECC_NIST_EDWARDS25519")
}

test_ecc_secg_fails if {
	wiz.result == "fail" with input as key("ECC_SECG_P256K1")
}

test_sm2_fails if {
	wiz.result == "fail" with input as key("SM2")
}

test_symmetric_passes if {
	wiz.result == "pass" with input as key("SYMMETRIC_DEFAULT")
}

test_hmac_passes if {
	wiz.result == "pass" with input as key("HMAC_256")
}

test_ml_dsa_passes if {
	wiz.result == "pass" with input as key("ML_DSA_65")
}

test_ml_kem_passes if {
	wiz.result == "pass" with input as key("ML_KEM_768")
}

test_flat_camel_case_fails if {
	wiz.result == "fail" with input as {"keySpec": "RSA_3072"}
}

test_legacy_customer_master_key_spec_fails if {
	wiz.result == "fail" with input as {"KeyMetadata": {"CustomerMasterKeySpec": "ECC_NIST_P384"}}
}

test_null_pascal_falls_back_to_camel if {
	wiz.result == "fail" with input as {"KeyMetadata": {"KeySpec": null, "keySpec": "RSA_2048"}}
}

test_spec_missing_skips if {
	wiz.result == "skip" with input as {"KeyMetadata": {"KeyManager": "CUSTOMER"}}
}

test_non_string_spec_passes if {
	wiz.result == "pass" with input as key(5)
}

test_fail_message if {
	wiz.currentConfiguration == "Key spec is RSA_2048, a classical public-key algorithm." with input as key("RSA_2048")
}

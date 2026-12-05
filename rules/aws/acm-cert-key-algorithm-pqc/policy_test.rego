package wiz_test

import future.keywords.if

import data.wiz

cert(alg) := {"Certificate": {"KeyAlgorithm": alg, "Type": "AMAZON_ISSUED"}}

test_describe_rsa_2048_fails if {
	wiz.result == "fail" with input as cert("RSA-2048")
}

test_describe_ec_p256_fails if {
	wiz.result == "fail" with input as cert("EC-prime256v1")
}

test_request_rsa_fails if {
	wiz.result == "fail" with input as cert("RSA_4096")
}

test_request_ec_fails if {
	wiz.result == "fail" with input as cert("EC_secp384r1")
}

test_flat_camel_case_fails if {
	wiz.result == "fail" with input as {"keyAlgorithm": "RSA-1024"}
}

test_non_classical_passes if {
	wiz.result == "pass" with input as cert("ML_DSA_65")
}

test_null_pascal_falls_back_to_camel if {
	wiz.result == "fail" with input as {"Certificate": {"KeyAlgorithm": null, "keyAlgorithm": "EC-secp521r1"}}
}

test_algorithm_missing_skips if {
	wiz.result == "skip" with input as {"Certificate": {"Type": "IMPORTED"}}
}

test_non_string_algorithm_passes if {
	wiz.result == "pass" with input as cert(2048)
}

test_fail_message if {
	wiz.currentConfiguration == "Certificate key algorithm is RSA-2048, a classical public-key algorithm." with input as cert("RSA-2048")
}

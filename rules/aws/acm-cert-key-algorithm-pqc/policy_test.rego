package wiz_test

import future.keywords.every
import future.keywords.if
import future.keywords.in

import data.wiz

test_cnsa1_algorithms if {
	every p in ["RSA-3072", "RSA-4096", "EC-secp384r1", "EC-secp521r1", "RSA_3072", "EC_secp384r1"] {
		wiz.result == "pass" with input as {"Certificate": {"KeyAlgorithm": p}}
	}
}

test_below_cnsa1_algorithms if {
	every p in ["RSA-1024", "RSA-2048", "EC-prime256v1", "RSA_2048", "EC_prime256v1"] {
		wiz.result == "fail" with input as {"Certificate": {"KeyAlgorithm": p}}
	}
}

test_unrecognized_algorithm_fails if {
	every a in ["ML_DSA_87", "RSA 2048", "ECDSA_P256", "bogus", "  "] {
		wiz.result == "fail" with input as {"Certificate": {"KeyAlgorithm": a}}
	}
}

test_lowercase_algorithm_graded if {
	wiz.result == "fail" with input as {"Certificate": {"KeyAlgorithm": "ec-prime256v1"}}
}

test_flat_camel_case if {
	wiz.result == "pass" with input as {"keyAlgorithm": "EC-secp384r1"}
}

test_empty_wrapper_reads_flat_algorithm if {
	wiz.result == "fail" with input as {"Certificate": {}, "KeyAlgorithm": "RSA-2048"}
}

test_null_pascal_falls_back_to_camel if {
	wiz.result == "fail" with input as {"Certificate": {"KeyAlgorithm": null, "keyAlgorithm": "RSA-2048"}}
}

test_algorithm_missing_fails if {
	wiz.result == "fail" with input as {"Certificate": {"Type": "IMPORTED"}}
}

test_algorithm_missing_message if {
	startswith(wiz.currentConfiguration, "No key algorithm reported") with input as {"Certificate": {"Type": "IMPORTED"}}
}

test_non_string_algorithm if {
	wiz.result == "fail" with input as {"Certificate": {"KeyAlgorithm": 2048}}
}

test_padded_algorithm_graded if {
	wiz.result == "fail" with input as {"KeyAlgorithm": " RSA-2048"}
}

test_fail_message if {
	wiz.currentConfiguration == "Certificate key algorithm RSA-2048 is below CNSA 1.0 (NSA CSA PP-26-4956, sections 3-4)." with input as {"KeyAlgorithm": "RSA-2048"}
}

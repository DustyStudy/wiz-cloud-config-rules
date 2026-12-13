package wiz_test

import future.keywords.if

import data.wiz

meta := {"KeyManager": "CUSTOMER", "KeyState": "Enabled", "KeySpec": "SYMMETRIC_DEFAULT", "Origin": "AWS_KMS"}

key(extra) := object.union({"KeyMetadata": meta}, extra)

test_rotation_on_default_period_passes if {
	wiz.result == "pass" with input as key({"KeyRotationEnabled": true})
}

test_period_365_passes if {
	wiz.result == "pass" with input as key({"KeyRotationEnabled": true, "RotationPeriodInDays": 365})
}

test_period_90_passes if {
	wiz.result == "pass" with input as key({"KeyRotationEnabled": true, "RotationPeriodInDays": 90})
}

test_period_366_fails if {
	wiz.result == "fail" with input as key({"KeyRotationEnabled": true, "RotationPeriodInDays": 366})
}

test_rotation_off_fails if {
	wiz.result == "fail" with input as key({"KeyRotationEnabled": false})
}

test_rotation_missing_fails if {
	wiz.result == "fail" with input as key({})
}

test_rotation_string_true_fails if {
	wiz.result == "fail" with input as key({"KeyRotationEnabled": "true"})
}

test_flat_camel_case_passes if {
	wiz.result == "pass" with input as {"keyManager": "CUSTOMER", "keyState": "Enabled", "keySpec": "SYMMETRIC_DEFAULT", "origin": "AWS_KMS", "keyRotationEnabled": true}
}

test_aws_managed_skips if {
	wiz.result == "skip" with input as {"KeyMetadata": object.union(meta, {"KeyManager": "AWS"})}
}

test_disabled_key_skips if {
	wiz.result == "skip" with input as {"KeyMetadata": object.union(meta, {"KeyState": "Disabled"})}
}

test_imported_material_skips if {
	wiz.result == "skip" with input as {"KeyMetadata": object.union(meta, {"Origin": "EXTERNAL"})}
}

test_custom_key_store_skips if {
	wiz.result == "skip" with input as {"KeyMetadata": object.union(meta, {"Origin": "AWS_CLOUDHSM"})}
}

test_hmac_skips if {
	wiz.result == "skip" with input as {"KeyMetadata": object.union(meta, {"KeySpec": "HMAC_256"})}
}

# Missing metadata no longer skips: the key is checked as in scope (fail closed).
test_metadata_missing_rotation_off_fails if {
	wiz.result == "fail" with input as {"KeyRotationEnabled": false}
}

test_metadata_missing_rotation_on_passes if {
	wiz.result == "pass" with input as {"KeyRotationEnabled": true}
}

test_key_manager_missing_fails if {
	wiz.result == "fail" with input as {"KeyMetadata": object.remove(meta, ["KeyManager"]), "KeyRotationEnabled": false}
}

test_key_manager_null_fails if {
	wiz.result == "fail" with input as {"KeyMetadata": object.union(meta, {"KeyManager": null})}
}

test_key_state_missing_fails if {
	wiz.result == "fail" with input as {"KeyMetadata": object.remove(meta, ["KeyState"])}
}

test_key_manager_missing_but_asymmetric_skips if {
	wiz.result == "skip" with input as {"KeyMetadata": {"KeySpec": "RSA_2048"}}
}

test_fail_message_disabled if {
	wiz.currentConfiguration == "Automatic key rotation is disabled." with input as key({"KeyRotationEnabled": false})
}

test_fail_message_period if {
	wiz.currentConfiguration == "Key rotation period is 366 days." with input as key({"KeyRotationEnabled": true, "RotationPeriodInDays": 366})
}

test_invalid_period_fails if {
	wiz.result == "fail" with input as key({"KeyRotationEnabled": true, "RotationPeriodInDays": "bad"})
}

test_null_period_uses_default if {
	wiz.result == "pass" with input as key({"KeyRotationEnabled": true, "RotationPeriodInDays": null})
}

# A null PascalCase key must not hide the lowerCamel value.
test_null_pascal_period_falls_back_to_camel_fails if {
	wiz.result == "fail" with input as key({"KeyRotationEnabled": true, "RotationPeriodInDays": null, "rotationPeriodInDays": 730})
}

test_null_pascal_metadata_falls_back_to_camel_fails if {
	m := {"keyManager": "CUSTOMER", "keyState": "Enabled", "keySpec": "SYMMETRIC_DEFAULT", "origin": "AWS_KMS"}
	wiz.result == "fail" with input as {"KeyMetadata": null, "keyMetadata": m, "keyRotationEnabled": false}
}

test_boolean_period_fails if {
	wiz.result == "fail" with input as key({"KeyRotationEnabled": true, "RotationPeriodInDays": true})
}

# Only a readable string can show a key out of scope.
test_key_manager_non_string_fails if {
	wiz.result == "fail" with input as {"KeyMetadata": object.union(meta, {"KeyManager": ["AWS"]}), "KeyRotationEnabled": false}
}

test_key_manager_lowercase_customer_fails if {
	wiz.result == "fail" with input as {"KeyMetadata": object.union(meta, {"KeyManager": "customer"}), "KeyRotationEnabled": false}
}

test_key_state_blank_fails if {
	wiz.result == "fail" with input as {"KeyMetadata": object.union(meta, {"KeyState": " "}), "KeyRotationEnabled": false}
}

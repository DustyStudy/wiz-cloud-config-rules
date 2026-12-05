package wiz

import future.keywords.if
import future.keywords.in

# field returns obj[pascal] if present and not null (false counts), else obj[camel]; undefined if neither.
field(obj, pascal, camel) := v if {
	v := obj[pascal]
	v != null
} else := v if {
	v := obj[camel]
}

# fieldd is field with a default when neither key exists or the value is null.
fieldd(obj, pascal, camel, d) := v if {
	v := field(obj, pascal, camel)
	v != null
} else := d

# Key metadata may be nested (DescribeKey response) or flat on the resource.
meta := fieldd(input, "KeyMetadata", "keyMetadata", input)

spec := fieldd(meta, "KeySpec", "keySpec", fieldd(meta, "CustomerMasterKeySpec", "customerMasterKeySpec", ""))

# Classical public-key specs (AWS KMS key spec reference): RSA_*, ECC_* and SM2.
classical if {
	is_string(spec)
	some prefix in {"RSA_", "ECC_"}
	startswith(spec, prefix)
}

classical if spec == "SM2"

default result := "pass"

result := "skip" if {
	spec == ""
} else := "fail" if {
	classical
}

currentConfiguration := sprintf("Key spec is %v, a classical public-key algorithm.", [spec]) if result == "fail"

expectedConfiguration := "Key spec is not RSA_*, ECC_* or SM2: use SYMMETRIC_DEFAULT, HMAC_*, ML_DSA_* or ML_KEM_*."

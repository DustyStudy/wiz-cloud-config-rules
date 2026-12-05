package wiz

import future.keywords.contains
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

# Graded against NSA CSA PP-26-4956 (Dec 2026), section 1 and the CNSA 1.0 / 2.0 appendix.
# Shared copy of the lists: docs/pqc-allow-list.yaml.
# Key metadata may be nested (DescribeKey response) or flat on the resource; read both.
meta := fieldd(input, "KeyMetadata", "keyMetadata", {})

spec_in(obj) := fieldd(obj, "KeySpec", "keySpec", fieldd(obj, "CustomerMasterKeySpec", "customerMasterKeySpec", ""))

raw := spec_in(meta) if {
	is_object(meta)
	spec_in(meta) != ""
} else := spec_in(input)

spec := trim_space(upper(raw)) if is_string(raw)

# CNSA 1.0 classical: RSA 3072+ and P-384/P-521. Interim until a post-quantum replacement.
cnsa1_specs := {"RSA_3072", "RSA_4096", "ECC_NIST_P384", "ECC_NIST_P521"}

classical if {
	some prefix in {"RSA_", "ECC_"}
	startswith(spec, prefix)
}

classical if spec == "SM2"

tier := "skip" if {
	raw == ""
} else := "fail" if {
	not is_string(raw)
} else := "interim" if {
	spec in cnsa1_specs
} else := "fail" if {
	classical
} else := "pass"

default result := "pass"

result := "skip" if {
	tier == "skip"
} else := "fail" if {
	tier == "fail"
}

currentConfiguration := sprintf("Key spec %v is not approved in CNSA 1.0 or CNSA 2.0 (NSA CSA PP-26-4956, section 1).", [raw]) if result == "fail"

expectedConfiguration := "Key spec is post-quantum (ML_DSA_*, ML_KEM_*), symmetric or HMAC, or at least CNSA 1.0 (RSA_3072, RSA_4096, ECC_NIST_P384, ECC_NIST_P521)."

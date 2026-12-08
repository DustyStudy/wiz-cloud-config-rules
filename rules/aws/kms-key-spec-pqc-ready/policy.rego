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

spec_in(obj) := v if {
	v := fieldd(obj, "KeySpec", "keySpec", "")
	v != ""
} else := fieldd(obj, "CustomerMasterKeySpec", "customerMasterKeySpec", "")

raw := spec_in(meta) if {
	is_object(meta)
	spec_in(meta) != ""
} else := spec_in(input)

spec := trim_space(upper(raw)) if is_string(raw)

# CNSA 1.0 classical: RSA 3072+ and P-384/P-521. Interim until a post-quantum replacement.
cnsa1_specs := {
	"RSA_3072",
	"RSA_4096",
	"ECC_NIST_P384",
	"ECC_NIST_P521",
}

# Post-quantum, symmetric and HMAC specs. Anything not listed fails, so an unknown spec never passes.
pass_specs := {
	"SYMMETRIC_DEFAULT",
	"HMAC_224",
	"HMAC_256",
	"HMAC_384",
	"HMAC_512",
	"ML_DSA_44",
	"ML_DSA_65",
	"ML_DSA_87",
	"ML_KEM_512",
	"ML_KEM_768",
	"ML_KEM_1024",
}

tier := "missing" if {
	raw == ""
} else := "fail" if {
	not is_string(raw)
} else := "interim" if {
	spec in cnsa1_specs
} else := "pass" if {
	spec in pass_specs
} else := "fail"

default result := "pass"

# Fail closed: a key with no reported spec cannot be shown to be approved.
result := "fail" if {
	tier in {"missing", "fail"}
}

currentConfiguration := "No key spec reported (KeySpec and CustomerMasterKeySpec are empty), so the key cannot be shown to be CNSA 1.0 or CNSA 2.0 (NSA CSA PP-26-4956, section 1)." if {
	tier == "missing"
} else := sprintf("Key spec %v is not approved in CNSA 1.0 or CNSA 2.0 (NSA CSA PP-26-4956, section 1).", [raw]) if {
	result == "fail"
}

expectedConfiguration := "Key spec is post-quantum (ML_DSA_*, ML_KEM_*), symmetric or HMAC, or at least CNSA 1.0 (RSA_3072, RSA_4096, ECC_NIST_P384, ECC_NIST_P521)."

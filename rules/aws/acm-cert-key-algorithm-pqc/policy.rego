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

# Graded against NSA CSA PP-26-4956 (Dec 2026), sections 3-4 and the CNSA 1.0 appendix.
# Shared copy of the lists: docs/pqc-allow-list.yaml.
# Certificate details may be nested (DescribeCertificate response) or flat on the resource; read both.
cert := fieldd(input, "Certificate", "certificate", {})

alg_in(obj) := fieldd(obj, "KeyAlgorithm", "keyAlgorithm", "")

algorithm := alg_in(cert) if {
	is_object(cert)
	alg_in(cert) != ""
} else := alg_in(input)

# RequestCertificate spells RSA_2048 / EC_prime256v1; DescribeCertificate returns RSA-2048 / EC-prime256v1.
normalized := trim_space(upper(replace(algorithm, "-", "_"))) if is_string(algorithm)

# ACM has no post-quantum key algorithm, so anything outside CNSA 1.0 fails, including unknown values.
cnsa1_algorithms := {
	"RSA_3072",
	"RSA_4096",
	"EC_SECP384R1",
	"EC_SECP521R1",
}

tier := "missing" if {
	algorithm == ""
} else := "fail" if {
	not is_string(algorithm)
} else := "interim" if {
	normalized in cnsa1_algorithms
} else := "fail"

default result := "pass"

# Fail closed: a certificate with no reported key algorithm cannot be shown to meet CNSA 1.0.
result := "fail" if {
	tier in {"missing", "fail"}
}

currentConfiguration := "No key algorithm reported (KeyAlgorithm is empty), so the certificate cannot be shown to meet CNSA 1.0 (NSA CSA PP-26-4956, sections 3-4)." if {
	tier == "missing"
} else := sprintf("Certificate key algorithm %v is below CNSA 1.0 (NSA CSA PP-26-4956, sections 3-4).", [algorithm]) if {
	result == "fail"
}

expectedConfiguration := "Certificate key is at least CNSA 1.0: RSA 3072 or 4096, or EC secp384r1 or secp521r1."

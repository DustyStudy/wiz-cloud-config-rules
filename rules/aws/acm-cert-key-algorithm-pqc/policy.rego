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

# Certificate details may be nested (DescribeCertificate response) or flat on the resource.
cert := fieldd(input, "Certificate", "certificate", input)

algorithm := fieldd(cert, "KeyAlgorithm", "keyAlgorithm", "")

# RequestCertificate spells key algorithms RSA_2048 / EC_prime256v1; DescribeCertificate returns RSA-2048 / EC-prime256v1.
classical if {
	is_string(algorithm)
	some prefix in {"RSA_", "EC_", "RSA-", "EC-"}
	startswith(algorithm, prefix)
}

default result := "pass"

result := "skip" if {
	algorithm == ""
} else := "fail" if {
	classical
}

currentConfiguration := sprintf("Certificate key algorithm is %v, a classical public-key algorithm.", [algorithm]) if result == "fail"

expectedConfiguration := "Certificate uses a post-quantum key algorithm, or the RSA/EC certificate is on a recorded PQC migration plan."

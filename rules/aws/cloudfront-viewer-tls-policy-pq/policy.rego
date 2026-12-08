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

# Graded against NSA CSA PP-26-4956 (Dec 2026), section 2. Every CloudFront viewer policy offers
# X25519MLKEM768 and SecP256r1MLKEM768 on TLS 1.3 (commercial PQ, not CNSA 2.0), so the minimum
# protocol decides: TLS 1.2 or later passes. No interim tier. Shared copy: docs/pqc-allow-list.yaml.
pq_policies := {
	"TLSv1.2_2018",
	"TLSv1.2_2019",
	"TLSv1.2_2021",
	"TLSv1.2_2025",
	"TLSv1.3_2025",
}

# The config may be nested (GetDistribution, GetDistributionConfig) or flat on the resource.
distribution := fieldd(input, "Distribution", "distribution", input)

config := fieldd(distribution, "DistributionConfig", "distributionConfig", distribution)

viewer := fieldd(config, "ViewerCertificate", "viewerCertificate", {})

# The default *.cloudfront.net certificate always uses TLSv1, whatever the field says.
default_flag := fieldd(viewer, "CloudFrontDefaultCertificate", "cloudFrontDefaultCertificate", false)

default_certificate if default_flag == true

# A present flag that is not a boolean (such as the string "true") cannot rule out the default certificate.
bad_default_flag if not is_boolean(default_flag)

minimum := fieldd(viewer, "MinimumProtocolVersion", "minimumProtocolVersion", "")

default result := "pass"

result := "fail" if {
	bad_default_flag
} else := "fail" if {
	default_certificate
} else := "fail" if {
	not minimum in pq_policies
}

currentConfiguration := sprintf("ViewerCertificate CloudFrontDefaultCertificate %v is not a boolean, so the default certificate cannot be ruled out.", [default_flag]) if {
	result == "fail"
	bad_default_flag
} else := "Distribution uses the default CloudFront certificate, which allows TLS 1.0 (NSA CSA PP-26-4956, section 2)." if {
	result == "fail"
	default_certificate
} else := sprintf("Viewer security policy %v allows TLS below 1.2 (NSA CSA PP-26-4956, section 2).", [minimum]) if {
	result == "fail"
	minimum != ""
} else := "Distribution has no viewer security policy." if {
	result == "fail"
}

expectedConfiguration := "Distribution uses a custom certificate with a TLS 1.2+ viewer security policy: TLSv1.2_2018, TLSv1.2_2019, TLSv1.2_2021, TLSv1.2_2025 or TLSv1.3_2025."

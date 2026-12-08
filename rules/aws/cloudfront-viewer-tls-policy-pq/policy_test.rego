package wiz_test

import future.keywords.every
import future.keywords.if
import future.keywords.in

import data.wiz

dist(min) := {"DistributionConfig": {"ViewerCertificate": {"CloudFrontDefaultCertificate": false, "ACMCertificateArn": "arn:aws-us-gov:acm:us-gov-west-1:111122223333:certificate/x", "MinimumProtocolVersion": min}}}

test_tls12_plus_policies_pass if {
	every p in ["TLSv1.2_2018", "TLSv1.2_2019", "TLSv1.2_2021", "TLSv1.2_2025", "TLSv1.3_2025"] {
		wiz.result == "pass" with input as dist(p)
	}
}

test_older_policies_fail if {
	every p in ["SSLv3", "TLSv1", "TLSv1_2016", "TLSv1.1_2016", "tlsv1.2_2021"] {
		wiz.result == "fail" with input as dist(p)
	}
}

test_default_certificate_fails if {
	wiz.result == "fail" with input as {"DistributionConfig": {"ViewerCertificate": {"CloudFrontDefaultCertificate": true, "MinimumProtocolVersion": "TLSv1.2_2021"}}}
}

test_viewer_certificate_missing_fails if {
	wiz.result == "fail" with input as {"DistributionConfig": {"Enabled": true}}
}

test_get_distribution_shape_passes if {
	wiz.result == "pass" with input as {"Distribution": {"DistributionConfig": {"ViewerCertificate": {"MinimumProtocolVersion": "TLSv1.2_2025"}}}}
}

test_flat_camel_case_passes if {
	wiz.result == "pass" with input as {"viewerCertificate": {"minimumProtocolVersion": "TLSv1.3_2025"}}
}

test_null_pascal_falls_back_to_camel if {
	wiz.result == "fail" with input as {"ViewerCertificate": {"MinimumProtocolVersion": null, "minimumProtocolVersion": "TLSv1"}}
}

test_non_boolean_default_certificate_fails if {
	every f in ["true", "false", 1, {}] {
		wiz.result == "fail" with input as {"ViewerCertificate": {"CloudFrontDefaultCertificate": f, "MinimumProtocolVersion": "TLSv1.2_2021"}}
	}
}

test_fail_message_non_boolean_default_certificate if {
	wiz.currentConfiguration == "ViewerCertificate CloudFrontDefaultCertificate true is not a boolean, so the default certificate cannot be ruled out." with input as {"ViewerCertificate": {"CloudFrontDefaultCertificate": "true", "MinimumProtocolVersion": "TLSv1.2_2021"}}
}

test_null_default_certificate_is_absent if {
	wiz.result == "pass" with input as {"ViewerCertificate": {"CloudFrontDefaultCertificate": null, "MinimumProtocolVersion": "TLSv1.2_2021"}}
}

test_fail_message_default_certificate if {
	wiz.currentConfiguration == "Distribution uses the default CloudFront certificate, which allows TLS 1.0 (NSA CSA PP-26-4956, section 2)." with input as {"ViewerCertificate": {"CloudFrontDefaultCertificate": true}}
}

test_fail_message_policy if {
	wiz.currentConfiguration == "Viewer security policy TLSv1 allows TLS below 1.2 (NSA CSA PP-26-4956, section 2)." with input as dist("TLSv1")
}

test_fail_message_missing if {
	wiz.currentConfiguration == "Distribution has no viewer security policy." with input as {}
}

# Dropping an accepted policy from the expected-configuration message must fail.
test_expected_message_names_every_pq_policy if {
	every p in wiz.pq_policies {
		contains(wiz.expectedConfiguration, p)
	}
}

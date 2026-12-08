package wiz_test

import future.keywords.every
import future.keywords.if
import future.keywords.in

import data.wiz

test_pq_policies_pass if {
	every p in ["ELBSecurityPolicy-TLS13-1-3-PQ-2025-09", "ELBSecurityPolicy-TLS13-1-2-PQ-2025-09", "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09", "ELBSecurityPolicy-TLS13-1-2-Ext2-PQ-2025-09", "ELBSecurityPolicy-TLS13-1-2-Ext1-PQ-2025-09", "ELBSecurityPolicy-TLS13-1-3-FIPS-PQ-2025-09", "ELBSecurityPolicy-TLS13-1-2-FIPS-PQ-2025-09", "ELBSecurityPolicy-TLS13-1-2-Res-FIPS-PQ-2025-09", "ELBSecurityPolicy-TLS13-1-2-Ext2-FIPS-PQ-2025-09", "ELBSecurityPolicy-TLS13-1-2-Ext1-FIPS-PQ-2025-09", "ELBSecurityPolicy-TLS13-1-2-Ext0-FIPS-PQ-2025-09", "ELBSecurityPolicy-TLS13-1-3-CNSA2-INTEROP1-FIPS-PQ-2026-07", "ELBSecurityPolicy-TLS13-1-2-CNSA2-INTEROP2-FIPS-PQ-2026-07"] {
		wiz.result == "pass" with input as {"Protocol": "HTTPS", "SslPolicy": p}
	}
}

test_cnsa1_policies if {
	every p in ["ELBSecurityPolicy-TLS13-1-3-2021-06", "ELBSecurityPolicy-TLS13-1-3-FIPS-2023-04", "ELBSecurityPolicy-TLS13-1-3-RFC9151-FIPS-2023-07", "ELBSecurityPolicy-TLS13-1-2-RFC9151-FIPS-2023-07"] {
		wiz.result == "pass" with input as {"Protocol": "HTTPS", "SslPolicy": p}
	}
}

test_other_policies if {
	every p in ["ELBSecurityPolicy-TLS13-1-0-PQ-2025-09", "ELBSecurityPolicy-TLS13-1-0-FIPS-PQ-2025-09", "ELBSecurityPolicy-2016-08", "ELBSecurityPolicy-TLS13-1-2-Res-2021-06", "ELBSecurityPolicy-TLS13-1-2-FIPS-2023-04", "ELBSecurityPolicy-TLS13-1-2-Ext0-RFC9151-FIPS-2023-07", "ELBSecurityPolicy-TLS13-1-2-RFC9151-INTEROP4-FIPS-2023-07", "ELBSecurityPolicy-TLS13-1-2-CNSA2-INTEROP3-FIPS-PQ-2026-07", "elbsecuritypolicy-tls13-1-2-res-pq-2025-09"] {
		wiz.result == "fail" with input as {"Protocol": "HTTPS", "SslPolicy": p}
	}
}

test_nlb_tls_listener_graded if {
	wiz.result == "pass" with input as {"Protocol": "TLS", "SslPolicy": "ELBSecurityPolicy-TLS13-1-3-2021-06"}
}

test_mixed_case_protocol_graded if {
	wiz.result == "fail" with input as {"Protocol": "Https", "SslPolicy": "ELBSecurityPolicy-2016-08"}
}

test_missing_protocol_with_policy_graded if {
	wiz.result == "fail" with input as {"SslPolicy": "ELBSecurityPolicy-2016-08"}
}

test_non_string_protocol_graded if {
	wiz.result == "pass" with input as {"Protocol": 443, "SslPolicy": "ELBSecurityPolicy-TLS13-1-3-2021-06"}
}

test_policy_missing if {
	wiz.result == "fail" with input as {"Protocol": "HTTPS"}
}

test_padded_protocol_graded if {
	wiz.result == "fail" with input as {"Protocol": "TLS ", "SslPolicy": "ELBSecurityPolicy-2016-08"}
}

test_http_skips if {
	wiz.result == "skip" with input as {"Protocol": "HTTP", "SslPolicy": null}
}

test_tcp_skips if {
	wiz.result == "skip" with input as {"protocol": "tcp"}
}

test_empty_listener_skips if {
	wiz.result == "skip" with input as {}
}

test_camel_case if {
	wiz.result == "pass" with input as {"protocol": "HTTPS", "sslPolicy": "ELBSecurityPolicy-TLS13-1-2-RFC9151-FIPS-2023-07"}
}

test_null_pascal_falls_back_to_camel if {
	wiz.result == "fail" with input as {"Protocol": "HTTPS", "SslPolicy": null, "sslPolicy": "ELBSecurityPolicy-2016-08"}
}

test_fail_message_policy if {
	wiz.currentConfiguration == "Listener security policy ELBSecurityPolicy-2016-08 allows TLS below 1.2 or classical TLS outside CNSA 1.0 (NSA CSA PP-26-4956, section 2)." with input as {"Protocol": "HTTPS", "SslPolicy": "ELBSecurityPolicy-2016-08"}
}

test_fail_message_missing if {
	wiz.currentConfiguration == "Listener has no security policy." with input as {"Protocol": "TLS"}
}

test_classic_ssl_listener_graded if {
	wiz.result == "fail" with input as {"Protocol": "SSL", "SslPolicy": "ELBSecurityPolicy-2016-08"}
}

# Classic ELB: the real elb describe-load-balancers ListenerDescriptions[] item shape.
classic(proto) := {"Listener": {"Protocol": proto, "LoadBalancerPort": 443, "InstanceProtocol": "HTTP", "InstancePort": 80, "SSLCertificateId": "arn:aws-us-gov:acm:us-gov-west-1:111122223333:certificate/abc"}, "PolicyNames": ["ELBSecurityPolicy-2016-08"]}

classic_camel(proto) := {"listener": {"protocol": proto, "loadBalancerPort": 443, "instanceProtocol": "HTTP", "instancePort": 80}, "policyNames": ["ELBSecurityPolicy-2016-08"]}

test_classic_nested_https_ssl_fail if {
	every p in ["HTTPS", "SSL"] {
		wiz.result == "fail" with input as classic(p)
		wiz.result == "fail" with input as classic_camel(p)
	}
}

test_classic_nested_http_tcp_skip if {
	every p in ["HTTP", "TCP"] {
		wiz.result == "skip" with input as classic(p)
		wiz.result == "skip" with input as classic_camel(p)
	}
}

test_classic_empty_policy_names_fails if {
	wiz.result == "fail" with input as {"Listener": {"Protocol": "HTTPS"}, "PolicyNames": []}
}

test_classic_fail_message if {
	wiz.currentConfiguration == "Classic ELB HTTPS listener uses PolicyNames [\"ELBSecurityPolicy-2016-08\"], not an ELB TLS security policy; Classic ELB offers no PQ or CNSA 1.0 policy (NSA CSA PP-26-4956, section 2)." with input as classic("HTTPS")
}

test_classic_no_protocol_fails if {
	wiz.result == "fail" with input as {"Listener": {}, "PolicyNames": ["x"]}
}

# A merged object whose top-level protocol says HTTP must not hide the Classic HTTPS listener.
test_classic_nested_protocol_wins if {
	wiz.result == "fail" with input as {"Protocol": "HTTP", "Listener": {"Protocol": "HTTPS"}, "PolicyNames": ["ELBSecurityPolicy-2016-08"]}
}

# The nested protocol wins without PolicyNames too, so a merged HTTPS listener is graded, not skipped.
test_nested_https_without_policy_names_graded if {
	wiz.result == "fail" with input as {"Protocol": "HTTP", "Listener": {"Protocol": "HTTPS"}}
}

# An unrecognized protocol is graded, so a weak or missing policy cannot skip by a bad protocol value.
test_unknown_protocol_graded if {
	wiz.result == "fail" with input as {"Protocol": "FOO", "SslPolicy": "ELBSecurityPolicy-2016-08"}
	wiz.result == "fail" with input as {"Protocol": "FOO"}
	wiz.result == "pass" with input as {"Protocol": "FOO", "SslPolicy": "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09"}
}

# A blank protocol counts as missing: skipped without a policy, graded with one.
test_blank_protocol_is_missing if {
	wiz.result == "skip" with input as {"Protocol": " "}
	wiz.result == "fail" with input as {"Protocol": " ", "SslPolicy": "ELBSecurityPolicy-2016-08"}
}

test_plain_protocols_skip if {
	every p in ["UDP", "TCP_UDP", "GENEVE", "QUIC", "TCP_QUIC", " http "] {
		wiz.result == "skip" with input as {"Protocol": p, "SslPolicy": "ELBSecurityPolicy-2016-08"}
	}
}

# A nested Listener is Classic: a merged top-level PQ SslPolicy does not grade it.
test_nested_listener_ignores_merged_ssl_policy if {
	wiz.result == "fail" with input as {"Listener": {"Protocol": "HTTPS", "LoadBalancerPort": 443}, "SslPolicy": "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09"}
	wiz.result == "fail" with input as {"listener": {"protocol": "SSL", "instancePort": 80}, "sslPolicy": "ELBSecurityPolicy-TLS13-1-3-2021-06"}
}

# A blank nested protocol stays missing; the merged top-level HTTP must not skip the Classic listener.
test_classic_blank_nested_protocol_ignores_top_level if {
	wiz.result == "fail" with input as {"Protocol": "HTTP", "Listener": {"Protocol": " "}, "PolicyNames": ["ELBSecurityPolicy-2016-08"]}
}

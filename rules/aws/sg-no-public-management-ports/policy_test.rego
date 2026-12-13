package wiz_test

import future.keywords.if
import future.keywords.in

import data.wiz

perm(proto, from, to, cidr4, cidr6) := {
	"IpProtocol": proto, "FromPort": from, "ToPort": to,
	"IpRanges": [{"CidrIp": c} | some c in cidr4],
	"Ipv6Ranges": [{"CidrIpv6": c} | some c in cidr6],
}

sg(perms) := {"GroupId": "sg-1", "IpPermissions": perms}

test_ssh_from_office_passes if {
	wiz.result == "pass" with input as sg([perm("tcp", 22, 22, ["203.0.113.0/24"], [])])
}

test_https_public_passes if {
	wiz.result == "pass" with input as sg([perm("tcp", 443, 443, ["0.0.0.0/0"], ["::/0"])])
}

test_no_rules_passes if {
	wiz.result == "pass" with input as sg([])
}

test_permissions_absent_fails if {
	wiz.result == "fail" with input as {"GroupId": "sg-1"}
}

test_ssh_public_v4_fails if {
	wiz.result == "fail" with input as sg([perm("tcp", 22, 22, ["0.0.0.0/0"], [])])
}

test_rdp_public_v6_only_fails if {
	wiz.result == "fail" with input as sg([perm("tcp", 3389, 3389, [], ["::/0"])])
}

test_rdp_udp_fails if {
	wiz.result == "fail" with input as sg([perm("udp", 3389, 3389, ["0.0.0.0/0"], [])])
}

test_protocol_number_fails if {
	wiz.result == "fail" with input as sg([perm("6", 22, 22, ["0.0.0.0/0"], [])])
}

test_range_spanning_22_fails if {
	wiz.result == "fail" with input as sg([perm("tcp", 20, 25, ["0.0.0.0/0"], [])])
}

test_range_below_22_passes if {
	wiz.result == "pass" with input as sg([perm("tcp", 20, 21, ["0.0.0.0/0"], [])])
}

test_all_traffic_fails if {
	wiz.result == "fail" with input as sg([{"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}])
}

test_icmp_ignored_passes if {
	wiz.result == "pass" with input as sg([perm("icmp", 3, 22, ["0.0.0.0/0"], [])])
}

test_tcp_missing_ports_fails if {
	wiz.result == "fail" with input as sg([{"IpProtocol": "tcp", "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}])
}

test_camel_case_fails if {
	wiz.result == "fail" with input as {"ipPermissions": [{"ipProtocol": "tcp", "fromPort": 22, "toPort": 22, "ipRanges": [{"cidrIp": "0.0.0.0/0"}]}]}
}

test_fail_message if {
	wiz.currentConfiguration == "Ingress from the internet or a range wider than /8 (IPv4) or /7 (IPv6) reaches management port(s): 22." with input as sg([perm("tcp", 22, 22, ["0.0.0.0/0"], [])])
}

test_fail_message_both_ports if {
	wiz.currentConfiguration == "Ingress from the internet or a range wider than /8 (IPv4) or /7 (IPv6) reaches management port(s): 22, 3389." with input as sg([{"IpProtocol": "-1", "Ipv6Ranges": [{"CidrIpv6": "::/0"}]}])
}

test_permissions_null_fails if {
	wiz.result == "fail" with input as {"IpPermissions": null}
}

test_invalid_port_string_treated_as_open_fails if {
	wiz.result == "fail" with input as sg([{"IpProtocol": "TCP", "FromPort": "bad", "ToPort": "3389", "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}])
}

test_string_ports_parse if {
	wiz.result == "pass" with input as sg([perm("tcp", "443", "443", ["0.0.0.0/0"], [])])
}

test_unavailable_message if {
	wiz.currentConfiguration == "Security group ingress rules are not available." with input as {"GroupId": "sg-1"}
}

test_missing_protocol_fails if {
	wiz.result == "fail" with input as sg([{"FromPort": 443, "ToPort": 443, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}])
}

test_null_protocol_fails if {
	wiz.result == "fail" with input as sg([{"IpProtocol": null, "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}])
}

# Two halves of the address space are the whole internet.
test_split_v4_halves_fail if {
	wiz.result == "fail" with input as sg([perm("tcp", 22, 22, ["0.0.0.0/1", "128.0.0.0/1"], [])])
}

test_split_v6_halves_fail if {
	wiz.result == "fail" with input as sg([perm("tcp", 3389, 3389, [], ["::/1", "8000::/1"])])
}

test_v4_slash_7_fails if {
	wiz.result == "fail" with input as sg([perm("tcp", 22, 22, ["8.0.0.0/7"], [])])
}

test_v6_slash_6_fails if {
	wiz.result == "fail" with input as sg([perm("tcp", 22, 22, [], ["2000::/6"])])
}

# The largest private blocks are not wider than themselves.
test_v4_slash_8_passes if {
	wiz.result == "pass" with input as sg([perm("tcp", 22, 22, ["10.0.0.0/8"], [])])
}

test_v6_slash_7_passes if {
	wiz.result == "pass" with input as sg([perm("tcp", 22, 22, [], ["fc00::/7"])])
}

test_prefix_whitespace_trimmed_fails if {
	wiz.result == "fail" with input as sg([perm("tcp", 22, 22, ["0.0.0.0/ 0 "], [])])
}

test_prefix_read_after_last_slash_fails if {
	wiz.result == "fail" with input as sg([perm("tcp", 22, 22, ["0.0.0.0/24/1"], [])])
}

# A "/" with no readable prefix has an unknown width, so it is treated as /0 (fail closed).
test_unreadable_prefix_fails if {
	wiz.result == "fail" with input as sg([perm("tcp", 22, 22, ["203.0.113.0/x"], [])])
}

test_empty_prefix_fails if {
	wiz.result == "fail" with input as sg([perm("tcp", 22, 22, [], ["2001:db8::/"])])
}

# No "/" is a single host address, except the all-zero address, which names no host.
test_bare_host_v4_passes if {
	wiz.result == "pass" with input as sg([perm("tcp", 22, 22, ["203.0.113.5"], [])])
}

test_bare_host_v6_passes if {
	wiz.result == "pass" with input as sg([perm("tcp", 22, 22, [], ["2001:db8::5"])])
}

test_bare_zero_v4_fails if {
	wiz.result == "fail" with input as sg([perm("tcp", 22, 22, [" 0.0.0.0 "], [])])
}

test_bare_zero_v6_fails if {
	wiz.result == "fail" with input as sg([perm("tcp", 22, 22, [], ["::"])])
}

test_split_range_message if {
	wiz.currentConfiguration == "Ingress from the internet or a range wider than /8 (IPv4) or /7 (IPv6) reaches management port(s): 22." with input as sg([perm("tcp", 22, 22, ["0.0.0.0/1"], [])])
}

test_broad_range_other_port_passes if {
	wiz.result == "pass" with input as sg([perm("tcp", 443, 443, ["0.0.0.0/1"], ["::/1"])])
}

# A null PascalCase key must not hide the lowerCamel value.
test_null_pascal_ranges_fall_back_to_camel_fails if {
	p := {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": null, "ipRanges": [{"cidrIp": "0.0.0.0/0"}]}
	wiz.result == "fail" with input as sg([p])
}

test_null_pascal_ipv6_ranges_fall_back_to_camel_fails if {
	p := {"IpProtocol": "-1", "Ipv6Ranges": null, "ipv6Ranges": [{"cidrIpv6": "::/0"}]}
	wiz.result == "fail" with input as sg([p])
}

test_protocol_with_spaces_fails if {
	p := {"IpProtocol": " tcp ", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}
	wiz.result == "fail" with input as sg([p])
}

# An unreadable upper bound is the full range: to_number(false) is 0, not unreadable.
test_boolean_to_port_fails if {
	p := {"IpProtocol": "tcp", "FromPort": 22, "ToPort": null, "toPort": false, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}
	wiz.result == "fail" with input as sg([p])
}

test_boolean_pascal_to_port_fails if {
	p := {"IpProtocol": "tcp", "FromPort": 22, "ToPort": false, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}
	wiz.result == "fail" with input as sg([p])
}

pl(proto, from, to) := {"IpProtocol": proto, "FromPort": from, "ToPort": to, "PrefixListIds": [{"PrefixListId": "pl-1"}]}

# Prefix list entries cannot be read from the security group, so a prefix list source fails closed.
test_prefix_list_ssh_fails if {
	wiz.result == "fail" with input as sg([pl("tcp", 22, 22)])
}

test_prefix_list_all_traffic_fails if {
	wiz.result == "fail" with input as sg([pl("-1", -1, -1)])
}

test_prefix_list_camel_case_fails if {
	p := {"ipProtocol": "tcp", "fromPort": 3389, "toPort": 3389, "prefixListIds": [{"prefixListId": "pl-1"}]}
	wiz.result == "fail" with input as sg([p])
}

test_prefix_list_other_port_passes if {
	wiz.result == "pass" with input as sg([pl("tcp", 443, 443)])
}

test_empty_prefix_list_passes if {
	wiz.result == "pass" with input as sg([object.union(pl("tcp", 22, 22), {"PrefixListIds": []})])
}

test_prefix_list_message if {
	wiz.currentConfiguration == "Ingress from a managed prefix list, whose entries this rule cannot read, reaches management port(s): 22, 3389." with input as sg([pl("tcp", 0, 65535)])
}

test_cidr_message_wins_over_prefix_list if {
	wiz.currentConfiguration == "Ingress from the internet or a range wider than /8 (IPv4) or /7 (IPv6) reaches management port(s): 22." with input as sg([perm("tcp", 22, 22, ["0.0.0.0/0"], []), pl("tcp", 3389, 3389)])
}

test_malformed_prefix_list_fails if {
	wiz.result == "fail" with input as sg([object.union(pl("tcp", 22, 22), {"PrefixListIds": 5})])
}

test_boolean_prefix_list_fails if {
	wiz.result == "fail" with input as sg([object.union(pl("tcp", 22, 22), {"PrefixListIds": true})])
}

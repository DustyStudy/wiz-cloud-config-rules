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

management_ports := [22, 3389]

# num converts to a number, or returns d when the value cannot be parsed (fail closed: d widens the range).
num(x, d) := n if {
	not is_boolean(x) # to_number(false) is 0
	n := to_number(x)
} else := d

# Absent or null ingress data is unknown, not "no rules".
permissions := field(input, "IpPermissions", "ipPermissions")

permissions_known if is_array(permissions)

# TCP and UDP (RDP also listens on UDP 3389), by name or protocol number.
port_protocols := {"tcp", "6", "udp", "17"}

# A missing protocol is unknown, so it is treated as all traffic (fail closed).
all_protocols := {"-1", "all", ""}

# prefix_len is the number after the last "/", or 0 when it cannot be read (fail closed).
# Undefined when there is no "/": that is a single host address.
prefix_len(cidr) := num(trim_space(parts[count(parts) - 1]), 0) if {
	parts := split(cidr, "/")
	count(parts) > 1
}

# A range wider than the largest private block (10.0.0.0/8, fc00::/7) must include public space.
# shortcut: ranges of /8 (IPv6 /7) or longer are not added up, so 256 /8 rules pass; upgrade to summing ranges if that evasion is seen.
broad(cidr, min_private, _) if prefix_len(cidr) < min_private

# The all-zero address with no prefix names no host, so it is read as the whole space.
broad(cidr, _, zero) if trim_space(cidr) == zero

public(p) if {
	some r in fieldd(p, "IpRanges", "ipRanges", [])
	broad(fieldd(r, "CidrIp", "cidrIp", ""), 8, "0.0.0.0")
}

public(p) if {
	some r in fieldd(p, "Ipv6Ranges", "ipv6Ranges", [])
	broad(fieldd(r, "CidrIpv6", "cidrIpv6", ""), 7, "::")
}

protocol(p) := lower(trim_space(sprintf("%v", [fieldd(p, "IpProtocol", "ipProtocol", "")])))

reaches(p, _) if protocol(p) in all_protocols

# Missing port fields on a TCP/UDP rule are treated as the full port range.
reaches(p, port) if {
	protocol(p) in port_protocols
	from := num(fieldd(p, "FromPort", "fromPort", 0), 0)
	to := num(fieldd(p, "ToPort", "toPort", 65535), 65535)
	from <= port
	port <= to
}

cidr_exposed := {port |
	some p in permissions
	public(p)
	some port in management_ports
	reaches(p, port)
}

# A managed prefix list's entries are not on the security group, so any one is treated as public (fail closed).
prefix_list_exposed := {port |
	some p in permissions
	not fieldd(p, "PrefixListIds", "prefixListIds", []) in {[], {}, ""} # malformed values count as present
	some port in management_ports
	reaches(p, port)
}

exposed := cidr_exposed | prefix_list_exposed

default result := "pass"

result := "fail" if {
	not permissions_known
} else := "fail" if {
	count(exposed) > 0
}

currentConfiguration := "Security group ingress rules are not available." if {
	result == "fail"
	not permissions_known
} else := sprintf("Ingress from the internet or a range wider than /8 (IPv4) or /7 (IPv6) reaches management port(s): %s.", [ports_text(cidr_exposed)]) if {
	result == "fail"
	count(cidr_exposed) > 0
} else := sprintf("Ingress from a managed prefix list, whose entries this rule cannot read, reaches management port(s): %s.", [ports_text(prefix_list_exposed)]) if {
	result == "fail"
}

ports_text(ports) := concat(", ", [sprintf("%v", [x]) | some x in sort(ports)])

expectedConfiguration := "No ingress rule allows 0.0.0.0/0, ::/0, any range wider than /8 (IPv4) or /7 (IPv6), or a managed prefix list to reach port 22 or 3389 (TCP or UDP) or all traffic."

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

# Transfer Family policies whose SshKexs include ML-KEM hybrids (security policies doc, 2026-12-05).
# Keep in sync with prowler-aws-template's PQ allow list.
pq_policies := {
	"TransferSecurityPolicy-2025-03",
	"TransferSecurityPolicy-FIPS-2025-03",
	"TransferSecurityPolicy-AS2Restricted-2025-07",
}

server := fieldd(input, "Server", "server", input)

# AWS defaults Protocols to SFTP when none are given.
protocols := fieldd(server, "Protocols", "protocols", ["SFTP"])

policy := fieldd(server, "SecurityPolicyName", "securityPolicyName", "")

sftp if "SFTP" in protocols

default result := "pass"

result := "skip" if {
	not sftp
} else := "fail" if {
	not policy in pq_policies
}

currentConfiguration := sprintf("SFTP server security policy %v has no ML-KEM key exchange.", [policy]) if {
	result == "fail"
	policy != ""
} else := "SFTP server has no security policy name, so a default without ML-KEM applies." if {
	result == "fail"
}

expectedConfiguration := "SFTP server uses TransferSecurityPolicy-2025-03, TransferSecurityPolicy-FIPS-2025-03 or TransferSecurityPolicy-AS2Restricted-2025-07."

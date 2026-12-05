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

# Graded against NSA CSA PP-26-4956 (Dec 2026), section 2. No interim tier: every non-ML-KEM policy
# offers curve25519, nistp256 or DH group exchange. Policies whose SshKexs include ML-KEM hybrids
# (security policies doc, 2026-12-05); shared copy of the list: docs/pqc-allow-list.yaml.
pq_policies := {
	"TransferSecurityPolicy-2025-03",
	"TransferSecurityPolicy-FIPS-2025-03",
	"TransferSecurityPolicy-AS2Restricted-2025-07",
}

server := fieldd(input, "Server", "server", {})

prop(pascal, camel, d) := fieldd(server, pascal, camel, d) if {
	is_object(server)
	not fieldd(server, pascal, camel, null) in {null, ""}
} else := fieldd(input, pascal, camel, d)

raw_protocols := prop("Protocols", "protocols", [])

# AWS defaults Protocols to SFTP when none are given; a lone string counts as one protocol.
clean(p) := trim_space(upper(p)) if is_string(p)

protocols := {clean(p) | some p in raw_protocols; clean(p) != ""} if {
	is_array(raw_protocols)
} else := {clean(raw_protocols)} if {
	clean(raw_protocols) != ""
} else := set()

listed := protocols if count(protocols) > 0

# AWS default: only a missing, null or empty list means SFTP. A list with no readable names fails.
listed := {"SFTP"} if {
	count(protocols) == 0
	raw_protocols in {[], ""}
}

listed := {"an unreadable protocol list"} if {
	count(protocols) == 0
	not raw_protocols in {[], ""}
}

policy := prop("SecurityPolicyName", "securityPolicyName", "")

# The policies' ML-KEM covers SSH key exchange only: FTPS and AS2 use classical TLS, FTP is cleartext.
other_protocols := listed - {"SFTP"}

default result := "pass"

result := "fail" if {
	count(other_protocols) > 0
} else := "fail" if {
	not policy in pq_policies
}

currentConfiguration := sprintf("Server also offers %v; only SFTP gets ML-KEM key exchange (NSA CSA PP-26-4956, section 2).", [concat(", ", sort(other_protocols))]) if {
	count(other_protocols) > 0
} else := sprintf("SFTP server security policy %v has no ML-KEM key exchange (NSA CSA PP-26-4956, section 2).", [policy]) if {
	result == "fail"
	policy != ""
} else := "SFTP server has no security policy name, so a default without ML-KEM applies." if {
	result == "fail"
}

expectedConfiguration := "Server offers only SFTP and uses TransferSecurityPolicy-2025-03, TransferSecurityPolicy-FIPS-2025-03 or TransferSecurityPolicy-AS2Restricted-2025-07."

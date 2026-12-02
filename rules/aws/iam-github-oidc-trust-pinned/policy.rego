package wiz

import future.keywords.contains
import future.keywords.every
import future.keywords.if
import future.keywords.in

# field returns obj[pascal] if present (even false/null), else obj[camel]; undefined if neither.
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

# as_list normalizes a single value or a list to a list.
as_list(x) := x if is_array(x)

else := [x]

# policy_raw is the raw document (string or object); undefined when absent, null or empty.
policy_raw := p if {
	p := input.AssumeRolePolicyDocument
	p != null
	p != ""
} else := p if {
	p := input.assumeRolePolicyDocument
	p != null
	p != ""
}

# IAM-style APIs return URL-encoded documents. Valid JSON is never decoded: "%XX" in it is literal to AWS.
decoded_text(s) := s if json.is_valid(s)

else := urlquery.decode(s)

policy_doc := d if {
	is_object(policy_raw)
	d := policy_raw
} else := d if {
	is_string(policy_raw)
	t := decoded_text(policy_raw)
	json.is_valid(t)
	d := json.unmarshal(t)
	is_object(d)
}

# Any present value that is not a document object fails, including false and 0.
policy_unparseable if {
	_ = policy_raw
	not policy_doc
}

statements := [s | some s in as_list(object.get(policy_doc, "Statement", []))]

gh := "token.actions.githubusercontent.com"

aud_key := sprintf("%s:aud", [gh])

sub_key := sprintf("%s:sub", [gh])

assume_action(a) if {
	some v in as_list(a)

	# IAM action names are case-insensitive and may use * and ? wildcards.
	glob.match(lower(v), [], "sts:assumerolewithwebidentity")
}

# Matches the GitHub OIDC provider ARN in any partition.
github_principal(p) if {
	is_object(p)
	some f in as_list(object.get(p, "Federated", []))
	endswith(f, sprintf(":oidc-provider/%s", [gh]))
}

allows_assume(s) if assume_action(object.get(s, "Action", []))

# NotAction allows every action it does not list; an empty or malformed one excludes nothing (fail closed).
allows_assume(s) if {
	na := s.NotAction
	not assume_action(na)
}

relevant contains s if {
	some s in statements
	object.get(s, "Effect", "") == "Allow"
	allows_assume(s)
	github_principal(object.get(s, "Principal", {}))
}

# base_op strips the ForAnyValue: prefix. ForAllValues: is kept, so it never counts as pinning:
# it matches when the claim is absent.
base_op(op) := trim_prefix(op, "ForAnyValue:")

# pairs lists [operator, value] for every value of key k in a condition block.
# Condition key names are case-insensitive; k is lower case.
pairs(cond, k) := [[op, v] |
	some op, kv in cond
	is_object(kv)
	some key, vals in kv
	lower(key) == k
	some v in as_list(vals)
]

# values_for lists the values of key k under one operator.
values_for(cond, k, op) := [p[1] | some p in pairs(cond, k); p[0] == op]

pin_ops := {"StringEquals", "StringLike", "ForAnyValue:StringEquals", "ForAnyValue:StringLike"}

# Different operators are AND'd, so one operator whose values all pin the claim is enough.
# sts.amazonaws.com has no wildcard, so StringLike matches it exactly too.
aud_ok(cond) if {
	some op in pin_ops
	vals := values_for(cond, aud_key, op)
	count(vals) > 0
	every v in vals {
		v == "sts.amazonaws.com"
	}
}

# repo_part returns "<owner>/<repo>" from "repo:<owner>/<repo>[:...]".
repo_part(v) := split(trim_prefix(v, "repo:"), ":")[0] if startswith(v, "repo:")

concrete_repo(r) if {
	parts := split(r, "/")
	count(parts) == 2
	parts[0] != ""
	parts[1] != ""
}

# Under StringEquals, * and ? are literal and cannot widen access.
safe_sub(op, v) if {
	op == "StringEquals"
	concrete_repo(repo_part(v))
}

safe_sub(op, v) if {
	op == "StringLike"
	r := repo_part(v)
	concrete_repo(r)
	not contains(r, "*")
	not contains(r, "?")
}

# Values of one key are OR'd, so every sub value under the operator must be safe.
sub_ok(cond) if {
	some op in pin_ops
	subs := values_for(cond, sub_key, op)
	count(subs) > 0
	every v in subs {
		safe_sub(base_op(op), v)
	}
}

pinned(s) if {
	cond := object.get(s, "Condition", {})
	aud_ok(cond)
	sub_ok(cond)
}

loose contains s if {
	some s in relevant
	not pinned(s)
}

default result := "pass"

result := "fail" if {
	policy_unparseable
} else := "skip" if {
	count(relevant) == 0
} else := "fail" if {
	count(loose) > 0
}

currentConfiguration := "Trust policy could not be parsed." if {
	result == "fail"
	policy_unparseable
} else := "A GitHub OIDC trust statement is not pinned to a specific repository with aud sts.amazonaws.com." if {
	result == "fail"
}

expectedConfiguration := "Every statement trusting token.actions.githubusercontent.com requires aud sts.amazonaws.com and a sub naming a concrete owner/repository (wildcards only after the repository)."

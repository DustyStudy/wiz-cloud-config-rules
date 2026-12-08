package wiz_test

import future.keywords.if

import data.wiz

provider := "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com"

stmt(cond) := {
	"Effect": "Allow",
	"Principal": {"Federated": provider},
	"Action": "sts:AssumeRoleWithWebIdentity",
	"Condition": cond,
}

aud := {"token.actions.githubusercontent.com:aud": "sts.amazonaws.com"}

role(stmts) := {"RoleName": "deploy", "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": stmts}}

# object.union deep-merges, so a StringEquals sub joins the StringEquals aud instead of replacing it.
pinned(op, sub) := stmt(object.union({"StringEquals": aud}, {op: {"token.actions.githubusercontent.com:sub": sub}}))

test_branch_pinned_passes if {
	wiz.result == "pass" with input as role([pinned("StringEquals", "repo:org/app:ref:refs/heads/main")])
}

test_aud_and_sub_in_one_stringequals_passes if {
	s := stmt({"StringEquals": {"token.actions.githubusercontent.com:aud": "sts.amazonaws.com", "token.actions.githubusercontent.com:sub": "repo:org/app:environment:prod"}})
	wiz.result == "pass" with input as role([s])
}

test_stringlike_branch_wildcard_passes if {
	wiz.result == "pass" with input as role([pinned("StringLike", "repo:org/app:*")])
}

test_environment_list_passes if {
	wiz.result == "pass" with input as role([pinned("StringLike", ["repo:org/app:environment:prod", "repo:org/app:ref:refs/tags/v*"])])
}

test_single_item_list_same_as_string if {
	wiz.result == "pass" with input as role([pinned("StringEquals", ["repo:org/app:ref:refs/heads/main"])])
}

test_literal_star_under_stringequals_passes if {
	wiz.result == "pass" with input as role([pinned("StringEquals", "repo:org/app:*")])
}

test_govcloud_provider_passes if {
	s := object.union(pinned("StringEquals", "repo:org/app:ref:refs/heads/main"), {"Principal": {"Federated": "arn:aws-us-gov:iam::111122223333:oidc-provider/token.actions.githubusercontent.com"}})
	wiz.result == "pass" with input as role([s])
}

test_url_encoded_passes if {
	doc := {"Version": "2012-10-17", "Statement": [pinned("StringEquals", "repo:org/app:ref:refs/heads/main")]}
	wiz.result == "pass" with input as {"assumeRolePolicyDocument": urlquery.encode(json.marshal(doc))}
}

test_json_string_passes if {
	doc := {"Version": "2012-10-17", "Statement": pinned("StringEquals", "repo:org/app:ref:refs/heads/main")}
	wiz.result == "pass" with input as {"AssumeRolePolicyDocument": json.marshal(doc)}
}

test_foranyvalue_stringlike_passes if {
	wiz.result == "pass" with input as role([pinned("ForAnyValue:StringLike", "repo:org/app:*")])
}

test_org_wildcard_fails if {
	wiz.result == "fail" with input as role([pinned("StringLike", "repo:org/*")])
}

test_org_wildcard_any_ref_fails if {
	wiz.result == "fail" with input as role([pinned("StringLike", "repo:org/*:*")])
}

test_owner_wildcard_fails if {
	wiz.result == "fail" with input as role([pinned("StringLike", "repo:*/app:*")])
}

test_question_mark_in_repo_fails if {
	wiz.result == "fail" with input as role([pinned("StringLike", "repo:org/ap?:*")])
}

test_one_loose_value_fails if {
	wiz.result == "fail" with input as role([pinned("StringLike", ["repo:org/app:*", "repo:org/*"])])
}

test_one_loose_statement_fails if {
	wiz.result == "fail" with input as role([pinned("StringEquals", "repo:org/app:ref:refs/heads/main"), pinned("StringLike", "repo:org/*")])
}

test_sub_missing_fails if {
	wiz.result == "fail" with input as role([stmt({"StringEquals": aud})])
}

test_aud_missing_fails if {
	wiz.result == "fail" with input as role([stmt({"StringEquals": {"token.actions.githubusercontent.com:sub": "repo:org/app:ref:refs/heads/main"}})])
}

test_aud_wrong_fails if {
	wiz.result == "fail" with input as role([stmt({"StringEquals": {"token.actions.githubusercontent.com:aud": "*", "token.actions.githubusercontent.com:sub": "repo:org/app:ref:refs/heads/main"}})])
}

test_aud_stringlike_wildcard_fails if {
	s := stmt({"StringLike": {"token.actions.githubusercontent.com:aud": "*", "token.actions.githubusercontent.com:sub": "repo:org/app:*"}})
	wiz.result == "fail" with input as role([s])
}

test_no_condition_fails if {
	wiz.result == "fail" with input as role([object.remove(stmt({}), ["Condition"])])
}

test_sub_without_repo_prefix_fails if {
	wiz.result == "fail" with input as role([pinned("StringLike", "*")])
}

test_federated_list_relevant if {
	s := object.union(stmt({"StringEquals": aud}), {"Principal": {"Federated": ["arn:aws:iam::1:saml-provider/x", provider]}})
	wiz.result == "fail" with input as role([s])
}

test_action_list_relevant if {
	s := object.union(stmt({"StringEquals": aud}), {"Action": ["sts:TagSession", "sts:AssumeRoleWithWebIdentity"]})
	wiz.result == "fail" with input as role([s])
}

test_non_github_role_skips if {
	wiz.result == "skip" with input as role([{"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole"}])
}

test_deny_statement_ignored_skips if {
	s := object.union(stmt({}), {"Effect": "Deny"})
	wiz.result == "skip" with input as role([s])
}

test_empty_statements_skips if {
	wiz.result == "skip" with input as role([])
}

test_document_absent_skips if {
	wiz.result == "skip" with input as {"RoleName": "deploy"}
}

test_unparseable_fails if {
	wiz.result == "fail" with input as {"AssumeRolePolicyDocument": "%7Bbroken"}
}

test_unparseable_message if {
	wiz.currentConfiguration == "Trust policy could not be parsed." with input as {"AssumeRolePolicyDocument": "%7Bbroken"}
}

test_fail_message if {
	wiz.currentConfiguration == "A GitHub OIDC trust statement is not pinned to a specific repository with aud sts.amazonaws.com." with input as role([pinned("StringLike", "repo:org/*")])
}

test_lowercase_action_is_relevant if {
	s := object.union(pinned("StringLike", "repo:org/*"), {"Action": "sts:assumerolewithwebidentity"})
	wiz.result == "fail" with input as role([s])
}

test_wildcard_action_is_relevant if {
	s := object.union(pinned("StringLike", "repo:org/*"), {"Action": "sts:AssumeRole*"})
	wiz.result == "fail" with input as role([s])
}

test_unrelated_sts_action_skips if {
	s := object.union(pinned("StringLike", "repo:org/*"), {"Action": "sts:TagSession"})
	wiz.result == "skip" with input as role([s])
}

# ForAllValues matches when the claim is absent, so it cannot pin a role.
test_forallvalues_sub_fails if {
	wiz.result == "fail" with input as role([pinned("ForAllValues:StringLike", "repo:org/app:*")])
}

# Operators are AND'd: an exact StringEquals pin holds even beside a loose StringLike.
test_exact_pin_beside_loose_stringlike_passes if {
	s := stmt({
		"StringEquals": object.union(aud, {"token.actions.githubusercontent.com:sub": "repo:org/app:ref:refs/heads/main"}),
		"StringLike": {"token.actions.githubusercontent.com:sub": "repo:org/*"},
	})
	wiz.result == "pass" with input as role([s])
}

test_aud_exact_under_stringlike_passes if {
	s := stmt({"StringLike": {"token.actions.githubusercontent.com:aud": "sts.amazonaws.com", "token.actions.githubusercontent.com:sub": "repo:org/app:*"}})
	wiz.result == "pass" with input as role([s])
}

test_condition_keys_case_insensitive_pass if {
	s := stmt({"StringEquals": {"token.actions.githubusercontent.com:AUD": "sts.amazonaws.com", "Token.Actions.GitHubUserContent.com:Sub": "repo:org/app:ref:refs/heads/main"}})
	wiz.result == "pass" with input as role([s])
}

test_safe_stringlike_beside_loose_foranyvalue_passes if {
	s := stmt({
		"StringEquals": aud,
		"StringLike": {"token.actions.githubusercontent.com:sub": "repo:org/app:*"},
		"ForAnyValue:StringLike": {"token.actions.githubusercontent.com:sub": "repo:org/*"},
	})
	wiz.result == "pass" with input as role([s])
}

# The IAM grammar allows NotAction in place of Action in a trust policy.
not_action(s, na) := object.union(object.remove(s, ["Action"]), {"NotAction": na})

test_notaction_unpinned_fails if {
	wiz.result == "fail" with input as role([not_action(stmt({}), "sts:AssumeRole")])
}

test_notaction_list_unpinned_fails if {
	wiz.result == "fail" with input as role([not_action(stmt({}), ["sts:AssumeRole", "sts:TagSession"])])
}

test_notaction_pinned_passes if {
	wiz.result == "pass" with input as role([not_action(pinned("StringEquals", "repo:org/app:ref:refs/heads/main"), "sts:AssumeRole")])
}

test_notaction_excluding_web_identity_skips if {
	wiz.result == "skip" with input as role([not_action(stmt({}), "sts:AssumeRoleWithWebIdentity")])
}

test_notaction_list_excluding_web_identity_skips if {
	wiz.result == "skip" with input as role([not_action(stmt({}), ["sts:TagSession", "sts:AssumeRoleWithWebIdentity"])])
}

test_notaction_lowercase_excluding_web_identity_skips if {
	wiz.result == "skip" with input as role([not_action(stmt({}), "sts:assumerolewithwebidentity")])
}

test_notaction_wildcard_excluding_web_identity_skips if {
	wiz.result == "skip" with input as role([not_action(stmt({}), "STS:*")])
}

# Fail closed: a NotAction that excludes nothing readable still allows the web identity call.
test_notaction_empty_list_fails if {
	wiz.result == "fail" with input as role([not_action(stmt({}), [])])
}

test_notaction_malformed_fails if {
	wiz.result == "fail" with input as role([not_action(stmt({}), 5)])
}

test_notaction_null_fails if {
	wiz.result == "fail" with input as role([not_action(stmt({}), null)])
}

# A present value that is not a policy document is unreadable, not "no trust policy".
test_document_false_fails if {
	wiz.result == "fail" with input as {"AssumeRolePolicyDocument": false}
}

test_document_zero_fails if {
	wiz.result == "fail" with input as {"AssumeRolePolicyDocument": 0}
}

test_document_list_fails if {
	wiz.result == "fail" with input as {"AssumeRolePolicyDocument": [stmt({})]}
}

test_document_string_of_list_fails if {
	wiz.result == "fail" with input as {"AssumeRolePolicyDocument": json.marshal([stmt({})])}
}

test_document_string_of_number_fails if {
	wiz.result == "fail" with input as {"AssumeRolePolicyDocument": "5"}
}

test_document_url_encoded_list_fails if {
	wiz.result == "fail" with input as {"assumeRolePolicyDocument": urlquery.encode("[1]")}
}

test_document_false_message if {
	wiz.currentConfiguration == "Trust policy could not be parsed." with input as {"AssumeRolePolicyDocument": false}
}

test_document_null_skips if {
	wiz.result == "skip" with input as {"AssumeRolePolicyDocument": null}
}

test_document_empty_string_skips if {
	wiz.result == "skip" with input as {"AssumeRolePolicyDocument": ""}
}

# Plain JSON with leading whitespace is parsed as JSON, not URL-decoded.
test_json_leading_space_with_percent_passes if {
	s := object.union(pinned("StringEquals", "repo:org/app:ref:refs/heads/main"), {"Sid": "100%"})
	doc := {"Version": "2012-10-17", "Statement": [s]}
	wiz.result == "pass" with input as {"AssumeRolePolicyDocument": concat("", ["\n ", json.marshal(doc)])}
}

# A null or empty PascalCase document must not hide the lowerCamel one.
unpinned_doc := {"Statement": [stmt({"StringEquals": aud})]}

test_null_pascal_document_falls_back_to_camel_fails if {
	wiz.result == "fail" with input as {"AssumeRolePolicyDocument": null, "assumeRolePolicyDocument": unpinned_doc}
}

test_empty_pascal_document_falls_back_to_camel_fails if {
	wiz.result == "fail" with input as {"AssumeRolePolicyDocument": "", "assumeRolePolicyDocument": unpinned_doc}
}

test_malformed_escape_document_fails if {
	wiz.result == "fail" with input as {"AssumeRolePolicyDocument": "{%"}
}

# F10: GitHub Enterprise Cloud issuers are checked like the public one, with keys named after the issuer.
ghe := "token.actions.githubusercontent.com/acme"

ghe_provider := sprintf("arn:aws-us-gov:iam::111122223333:oidc-provider/%s", [ghe])

ghe_stmt(cond) := object.union(stmt(cond), {"Principal": {"Federated": ghe_provider}})

ghe_pinned(op, sub) := ghe_stmt(object.union({"StringEquals": {sprintf("%s:aud", [ghe]): "sts.amazonaws.com"}}, {op: {sprintf("%s:sub", [ghe]): sub}}))

test_ghe_pinned_passes if {
	wiz.result == "pass" with input as role([ghe_pinned("StringEquals", "repo:org/app:ref:refs/heads/main")])
}

test_ghe_wildcard_sub_fails if {
	wiz.result == "fail" with input as role([ghe_pinned("StringLike", "repo:org/*")])
}

test_ghe_sub_missing_fails if {
	wiz.result == "fail" with input as role([ghe_stmt({"StringEquals": {sprintf("%s:aud", [ghe]): "sts.amazonaws.com"}})])
}

test_ghe_with_public_keys_only_fails if {
	wiz.result == "fail" with input as role([ghe_stmt(pinned("StringEquals", "repo:org/app:ref:refs/heads/main").Condition)])
}

test_ghe_key_case_insensitive_passes if {
	s := ghe_stmt({"StringEquals": {"Token.Actions.GitHubUserContent.com/ACME:aud": "sts.amazonaws.com", "token.actions.githubusercontent.com/acme:SUB": "repo:org/app:environment:prod"}})
	wiz.result == "pass" with input as role([s])
}

mixed(cond) := object.union(stmt(cond), {"Principal": {"Federated": [provider, ghe_provider]}})

test_mixed_both_pinned_passes if {
	c := object.union(pinned("StringEquals", "repo:org/app:ref:refs/heads/main").Condition, ghe_pinned("StringEquals", "repo:org/app:ref:refs/heads/main").Condition)
	wiz.result == "pass" with input as role([mixed(c)])
}

test_mixed_only_public_pinned_fails if {
	wiz.result == "fail" with input as role([mixed(pinned("StringEquals", "repo:org/app:ref:refs/heads/main").Condition)])
}

test_mixed_ghe_loose_fails if {
	c := object.union(pinned("StringEquals", "repo:org/app:ref:refs/heads/main").Condition, ghe_pinned("StringLike", "repo:*/app:*").Condition)
	wiz.result == "fail" with input as role([mixed(c)])
}

test_ghe_and_public_in_separate_statements if {
	wiz.result == "fail" with input as role([pinned("StringEquals", "repo:org/app:ref:refs/heads/main"), ghe_pinned("StringLike", "repo:org/*")])
}

test_lookalike_issuer_skips if {
	s := object.union(stmt({}), {"Principal": {"Federated": "arn:aws:iam::1:oidc-provider/token.actions.githubusercontent.com.evil.example"}})
	wiz.result == "skip" with input as role([s])
}

# GitHub's immutable-id sub form (OWNER@ID/REPO@ID), as seen on live GovCloud roles.
test_immutable_id_sub_stringequals_passes if {
	wiz.result == "pass" with input as role([pinned("StringEquals", "repo:DustyStudy@42273218/govcloud-org@1485974803:environment:production")])
}

test_immutable_id_sub_stringlike_passes if {
	wiz.result == "pass" with input as role([pinned("StringLike", "repo:DustyStudy@42273218/govcloud-org@1485974803:environment:production")])
}

test_immutable_id_sub_branch_passes if {
	wiz.result == "pass" with input as role([pinned("StringEquals", "repo:DustyStudy@42273218/govcloud-org@1485974803:ref:refs/heads/main")])
}

test_immutable_id_wildcard_repo_id_fails if {
	wiz.result == "fail" with input as role([pinned("StringLike", "repo:DustyStudy@42273218/govcloud-org@*:environment:production")])
}

package wiz_test

import future.keywords.if

import data.wiz

enc(alg, key) := {"Name": "b", "ServerSideEncryptionConfiguration": {"Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": alg, "KMSMasterKeyID": key}}]}}

test_cmk_arn_passes if {
	wiz.result == "pass" with input as enc("aws:kms", "arn:aws:kms:us-east-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab")
}

test_govcloud_cmk_passes if {
	wiz.result == "pass" with input as enc("aws:kms", "arn:aws-us-gov:kms:us-gov-west-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab")
}

test_dsse_with_cmk_passes if {
	wiz.result == "pass" with input as enc("aws:kms:dsse", "1234abcd-12ab-34cd-56ef-1234567890ab")
}

test_sse_s3_fails if {
	wiz.result == "fail" with input as enc("AES256", "")
}

test_kms_without_key_fails if {
	wiz.result == "fail" with input as {"Name": "b", "ServerSideEncryptionConfiguration": {"Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "aws:kms"}}]}}
}

test_aws_managed_alias_fails if {
	wiz.result == "fail" with input as enc("aws:kms", "alias/aws/s3")
}

test_aws_managed_alias_arn_govcloud_fails if {
	wiz.result == "fail" with input as enc("aws:kms", "arn:aws-us-gov:kms:us-gov-west-1:111122223333:alias/aws/s3")
}

test_encryption_absent_fails if {
	wiz.result == "fail" with input as {"Name": "b"}
}

test_empty_rules_fails if {
	wiz.result == "fail" with input as {"Name": "b", "ServerSideEncryptionConfiguration": {"Rules": []}}
}

test_camel_case_passes if {
	wiz.result == "pass" with input as {"name": "b", "serverSideEncryptionConfiguration": {"rules": [{"applyServerSideEncryptionByDefault": {"sseAlgorithm": "aws:kms", "kmsMasterKeyID": "1234abcd-12ab-34cd-56ef-1234567890ab"}}]}}
}

test_fail_message_not_configured if {
	wiz.currentConfiguration == "Default encryption is not configured." with input as {"Name": "b"}
}

test_fail_message_sse_s3 if {
	wiz.currentConfiguration == "Default encryption is AES256, not SSE-KMS with a customer managed key." with input as enc("AES256", "")
}

test_fail_message_no_key if {
	wiz.currentConfiguration == "Default encryption uses SSE-KMS without a key ID (AWS managed key)." with input as enc("aws:kms", "")
}

test_fail_message_aws_managed if {
	wiz.currentConfiguration == "Default encryption uses the AWS managed key aws/s3." with input as enc("aws:kms", "alias/aws/s3")
}

test_directory_bucket_skips if {
	wiz.result == "skip" with input as object.union(enc("AES256", ""), {"Name": "b--use1-az4--x-s3"})
}

log_statement := {"Effect": "Allow", "Principal": {"Service": "logging.s3.amazonaws.com"}, "Action": "s3:PutObject", "Resource": "arn:aws:s3:::b/*", "Condition": {"StringEquals": {"aws:SourceAccount": "111122223333"}}}

log_policy := {"Statement": [log_statement]}

test_access_log_destination_skips if {
	wiz.result == "skip" with input as object.union(enc("AES256", ""), {"Policy": log_policy})
}

test_access_log_destination_json_string_skips if {
	wiz.result == "skip" with input as object.union(enc("AES256", ""), {"Policy": json.marshal(log_policy)})
}

test_other_service_principal_still_fails if {
	other := {"Statement": [{"Effect": "Allow", "Principal": {"Service": "cloudtrail.amazonaws.com"}, "Action": "s3:PutObject", "Resource": "arn:aws:s3:::b/*"}]}
	wiz.result == "fail" with input as object.union(enc("AES256", ""), {"Policy": other})
}

test_logging_service_without_put_object_fails if {
	p := {"Statement": [{"Effect": "Allow", "Principal": {"Service": "logging.s3.amazonaws.com"}, "Action": "s3:GetBucketLocation", "Resource": "arn:aws:s3:::b"}]}
	wiz.result == "fail" with input as object.union(enc("AES256", ""), {"Policy": p})
}

test_logging_service_on_other_bucket_fails if {
	p := {"Statement": [{"Effect": "Allow", "Principal": {"Service": "logging.s3.amazonaws.com"}, "Action": "s3:PutObject", "Resource": "arn:aws:s3:::other/*"}]}
	wiz.result == "fail" with input as object.union(enc("AES256", ""), {"Policy": p})
}

test_access_log_destination_json_leading_space_with_percent_skips if {
	p := {"Statement": [object.union(log_policy.Statement[0], {"Sid": "100%"})]}
	wiz.result == "skip" with input as object.union(enc("AES256", ""), {"Policy": concat("", [" ", json.marshal(p)])})
}

test_blank_key_id_fails if {
	wiz.result == "fail" with input as enc("aws:kms", " ")
}

test_null_pascal_key_id_blank_camel_fails if {
	i := enc("aws:kms", "")
	r := i.ServerSideEncryptionConfiguration.Rules[0]
	d := {"SSEAlgorithm": "aws:kms", "KMSMasterKeyID": null, "kmsMasterKeyID": " "}
	wiz.result == "fail" with input as {"Name": "b", "ServerSideEncryptionConfiguration": {"Rules": [object.union(r, {"ApplyServerSideEncryptionByDefault": d})]}}
}

test_non_string_key_id_fails if {
	wiz.result == "fail" with input as enc("aws:kms", {"id": "k"})
}

test_access_log_destination_url_encoded_skips if {
	wiz.result == "skip" with input as object.union(enc("AES256", ""), {"Policy": urlquery.encode(json.marshal(log_policy))})
}

# A malformed escape is unparseable, not a built-in error, so the bucket is still checked.
test_malformed_escape_policy_still_checked_fails if {
	wiz.result == "fail" with input as object.union(enc("AES256", ""), {"Policy": "%zz"})
}

test_access_log_destination_source_arn_skips if {
	st := object.union(object.remove(log_statement, ["Condition"]), {"Condition": {"ArnLike": {"AWS:SourceArn": "arn:aws:s3:::src"}}})
	wiz.result == "skip" with input as object.union(enc("AES256", ""), {"Policy": {"Statement": [st]}})
}

# One unconditioned grant must not turn an SSE-S3 data bucket from fail into skip.
test_logging_grant_without_source_condition_fails if {
	st := object.remove(log_statement, ["Condition"])
	wiz.result == "fail" with input as object.union(enc("AES256", ""), {"Policy": {"Statement": [st]}})
}

test_logging_grant_unrelated_condition_fails if {
	st := object.union(object.remove(log_statement, ["Condition"]), {"Condition": {"Bool": {"aws:SecureTransport": "true"}}})
	wiz.result == "fail" with input as object.union(enc("AES256", ""), {"Policy": {"Statement": [st]}})
}

# Log destinations are always SSE-S3, so a KMS bucket with the grant is still checked.
test_logging_grant_on_aws_managed_kms_bucket_fails if {
	wiz.result == "fail" with input as object.union(enc("aws:kms", "alias/aws/s3"), {"Policy": log_policy})
}

test_logging_grant_on_unencrypted_bucket_fails if {
	wiz.result == "fail" with input as {"Name": "b", "Policy": log_policy}
}

# Null and negated operators name the key without scoping the grant.
test_logging_grant_null_condition_fails if {
	st := object.union(object.remove(log_statement, ["Condition"]), {"Condition": {"Null": {"aws:SourceArn": "true"}}})
	wiz.result == "fail" with input as object.union(enc("AES256", ""), {"Policy": {"Statement": [st]}})
}

test_logging_grant_negated_condition_fails if {
	st := object.union(object.remove(log_statement, ["Condition"]), {"Condition": {"StringNotEquals": {"aws:SourceAccount": "111122223333"}}})
	wiz.result == "fail" with input as object.union(enc("AES256", ""), {"Policy": {"Statement": [st]}})
}

test_logging_grant_array_condition_fails if {
	st := object.union(object.remove(log_statement, ["Condition"]), {"Condition": [{"aws:SourceArn": "x"}]})
	wiz.result == "fail" with input as object.union(enc("AES256", ""), {"Policy": {"Statement": [st]}})
}

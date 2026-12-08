"""Self-check for live_eval.py shape builders, with canned API responses. No AWS or OPA needed."""

import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import live_eval  # noqa: E402

RULES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "rules", "aws")


class ApiError(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.response = {"Error": {"Code": code}}


class FakeClient:
    """Answers each operation from a canned dict; a value that is an ApiError is raised."""

    def __init__(self, answers):
        self.answers = answers

    def can_paginate(self, _op):
        return False

    def __getattr__(self, op):
        def call(**_kwargs):
            a = self.answers[op]
            if isinstance(a, Exception):
                raise a
            return a

        return call


def fake(services):
    return lambda service, _region: FakeClient(services[service])


class ShapeTests(unittest.TestCase):
    def test_bucket_merges_get_responses(self):
        s3 = {
            "list_buckets": {"Buckets": [{"Name": "b", "BucketRegion": "us-gov-west-1"}, {"Name": "o", "BucketRegion": "us-east-1"}]},
            "get_bucket_policy": {"Policy": '{"Statement":[]}'},
            "get_bucket_encryption": ApiError("ServerSideEncryptionConfigurationNotFoundError"),
            "get_bucket_logging": {"ResponseMetadata": {}},
            "get_bucket_versioning": {"Status": "Enabled", "ResponseMetadata": {}},
            "get_public_access_block": {"PublicAccessBlockConfiguration": {"BlockPublicAcls": True}},
        }
        got = list(live_eval.capture_buckets(fake({"s3": s3}), ["us-gov-west-1"]))
        self.assertEqual(
            got,
            [("us-gov-west-1", "bucket", "b", {
                "Name": "b",
                "Policy": '{"Statement":[]}',
                "VersioningConfiguration": {"Status": "Enabled"},
                "PublicAccessBlockConfiguration": {"BlockPublicAcls": True},
            })],
        )  # fmt: skip

    def test_unexpected_s3_error_is_raised(self):
        s3 = {"get_bucket_policy": ApiError("AccessDenied")}
        with self.assertRaises(ApiError):
            live_eval.optional(FakeClient(s3).get_bucket_policy, {"NoSuchBucketPolicy"}, Bucket="b")

    def test_kms_rotation_only_for_rotatable_keys(self):
        sym = {"Arn": "arn:k1", "KeyManager": "CUSTOMER", "KeySpec": "SYMMETRIC_DEFAULT", "Origin": "AWS_KMS", "KeyState": "Enabled"}
        rot = {"KeyRotationEnabled": True, "RotationPeriodInDays": 365, "KeyId": "k1"}
        kms = {"list_keys": {"Keys": [{"KeyId": "k1"}]}, "describe_key": {"KeyMetadata": sym}, "get_key_rotation_status": rot}
        [(_, _, rid, item)] = live_eval.capture_keys(fake({"kms": kms}), "r")
        self.assertEqual((rid, item), ("arn:k1", {"KeyMetadata": sym, "KeyRotationEnabled": True, "RotationPeriodInDays": 365}))
        kms["describe_key"] = {"KeyMetadata": dict(sym, KeySpec="RSA_2048")}
        kms["get_key_rotation_status"] = ApiError("UnsupportedOperationException")
        [(_, _, _, item)] = live_eval.capture_keys(fake({"kms": kms}), "r")
        self.assertNotIn("KeyRotationEnabled", item)

    def test_classic_elb_listener_keeps_real_shape(self):
        ld = {"Listener": {"Protocol": "HTTPS", "LoadBalancerPort": 443}, "PolicyNames": ["ELBSecurityPolicy-2016-08"]}
        elb = {"describe_load_balancers": {"LoadBalancerDescriptions": [{"LoadBalancerName": "clb", "ListenerDescriptions": [ld]}]}}
        v2 = {"describe_load_balancers": {"LoadBalancers": []}}
        got = list(live_eval.capture_listeners(fake({"elb": elb, "elbv2": v2}), "r"))
        self.assertEqual(got, [("r", "listener", "clb:443", ld)])

    def test_alb_listener_instance_and_db_pass_through(self):
        li = {"ListenerArn": "l1", "Protocol": "HTTPS", "SslPolicy": "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09"}
        v2 = {"describe_load_balancers": {"LoadBalancers": [{"LoadBalancerArn": "lb1"}]}, "describe_listeners": {"Listeners": [li]}}
        elb = {"describe_load_balancers": {"LoadBalancerDescriptions": []}}
        self.assertEqual(list(live_eval.capture_listeners(fake({"elb": elb, "elbv2": v2}), "r")), [("r", "listener", "l1", li)])
        inst = {"InstanceId": "i-1", "MetadataOptions": {"HttpTokens": "optional", "HttpEndpoint": "enabled"}}
        ec2 = {"describe_volumes": {}, "describe_instances": {"Reservations": [{"Instances": [inst]}]}, "describe_security_groups": {}}
        self.assertEqual(list(live_eval.capture_ec2(fake({"ec2": ec2}), "r")), [("r", "instance", "i-1", inst)])
        db = {"DBInstanceArn": "arn:db", "StorageEncrypted": False, "PubliclyAccessible": False}
        rds = {"describe_db_instances": {"DBInstances": [db]}}
        self.assertEqual(list(live_eval.capture_rds(fake({"rds": rds}), "r")), [("r", "DBInstance", "arn:db", db)])

    def test_certificate_and_server_are_nested(self):
        acm = {"list_certificates": {"CertificateSummaryList": [{"CertificateArn": "c"}]}, "describe_certificate": {"Certificate": {"KeyAlgorithm": "RSA-2048"}}}
        self.assertEqual(list(live_eval.capture_certificates(fake({"acm": acm}), "r")), [("r", "certificate", "c", {"Certificate": {"KeyAlgorithm": "RSA-2048"}})])
        srv = {"Arn": "s", "SecurityPolicyName": "TransferSecurityPolicy-2025-03"}
        t = {"list_servers": {"Servers": [{"ServerId": "s-1"}]}, "describe_server": {"Server": srv}}
        self.assertEqual(list(live_eval.capture_servers(fake({"transfer": t}), "r")), [("r", "server", "s", {"Server": srv})])

    def test_bucket_location_eu_means_eu_west_1(self):
        s3 = {
            "list_buckets": {"Buckets": [{"Name": "old"}]},
            "get_bucket_location": {"LocationConstraint": "EU"},
            "get_bucket_policy": ApiError("NoSuchBucketPolicy"),
            "get_bucket_encryption": ApiError("ServerSideEncryptionConfigurationNotFoundError"),
            "get_bucket_logging": {},
            "get_bucket_versioning": {},
            "get_public_access_block": ApiError("NoSuchPublicAccessBlockConfiguration"),
        }
        got = list(live_eval.capture_buckets(fake({"s3": s3}), ["eu-west-1"]))
        self.assertEqual([(x[0], x[2]) for x in got], [("eu-west-1", "old")])

    def test_distribution_drops_origin_secrets(self):
        summary = {
            "Id": "E1", "ARN": "d1",
            "ViewerCertificate": {"MinimumProtocolVersion": "TLSv1.2_2021"},
            "Origins": {"Items": [{"CustomHeaders": {"Items": [{"HeaderName": "X-Origin-Verify", "HeaderValue": "s3cr3t"}]}}]},
        }

        class Cf(FakeClient):
            def list_distributions(self, **_kwargs):
                return {"DistributionList": {"Items": [summary], "IsTruncated": False}}

        got = list(live_eval.capture_distributions(lambda _s, _r: Cf({}), "us-east-1"))
        self.assertNotIn("s3cr3t", json.dumps(got))
        self.assertEqual(got[0][3], {"Id": "E1", "ARN": "d1", "ViewerCertificate": {"MinimumProtocolVersion": "TLSv1.2_2021"}})

    def test_domains_from_both_apis(self):
        v1 = {"get_domain_names": {"items": [{"domainName": "a", "securityPolicy": "TLS_1_2"}]}}
        v2 = {"get_domain_names": {"Items": [{"DomainName": "b", "DomainNameConfigurations": [{"SecurityPolicy": "TLS_1_2"}]}]}}
        ids = [x[2] for x in live_eval.capture_domains(fake({"apigateway": v1, "apigatewayv2": v2}), "r")]
        self.assertEqual(ids, ["a", "b"])

    def test_distributions_paginate_once_per_account(self):
        page1 = {"DistributionList": {"Items": [{"ARN": "d1", "ViewerCertificate": {"CloudFrontDefaultCertificate": True}}], "IsTruncated": True, "NextMarker": "m"}}
        page2 = {"DistributionList": {"Items": [{"ARN": "d2", "ViewerCertificate": {"MinimumProtocolVersion": "TLSv1.2_2025"}}], "IsTruncated": False}}

        class Cf(FakeClient):
            def list_distributions(self, **kwargs):
                return page2 if kwargs.get("Marker") == "m" else page1

        got = list(live_eval.capture_distributions(lambda _s, _r: Cf({}), "us-east-1"))
        self.assertEqual([(x[0], x[1], x[2]) for x in got], [("global", "distribution", "d1"), ("global", "distribution", "d2")])
        self.assertEqual(got[1][3]["ViewerCertificate"], {"MinimumProtocolVersion": "TLSv1.2_2025"})
        self.assertEqual(list(live_eval.capture_distributions(None, "us-gov-west-1")), [])  # no GovCloud endpoint
        items, _ = live_eval.capture_account(lambda s, _r: Cf({}) if s == "cloudfront" else FakeClient(EMPTY[s]), "1", ["us-east-1", "us-west-2"])
        self.assertEqual([i["id"] for i in items], ["d1", "d2"])  # global: not repeated per region

    def test_failing_service_is_recorded_not_fatal(self):
        def client(service, _region):
            if service == "kms":
                raise ApiError("AccessDenied")
            return FakeClient(EMPTY[service])

        items, errors = live_eval.capture_account(client, "111122223333", ["r"])
        self.assertEqual(items, [])
        self.assertEqual([e["where"] for e in errors], ["capture_keys(r)"])

    def test_denied_bucket_or_key_skips_only_that_resource(self):
        class S3(FakeClient):
            def get_bucket_logging(self, Bucket):
                if Bucket == "denied":
                    raise ApiError("AccessDenied")
                return {}

        s3 = S3({
            "list_buckets": {"Buckets": [{"Name": "denied", "BucketRegion": "r"}, {"Name": "ok", "BucketRegion": "r"}]},
            "get_bucket_policy": ApiError("NoSuchBucketPolicy"),
            "get_bucket_encryption": ApiError("ServerSideEncryptionConfigurationNotFoundError"),
            "get_bucket_versioning": {},
            "get_public_access_block": ApiError("NoSuchPublicAccessBlockConfiguration"),
        })  # fmt: skip

        class Kms(FakeClient):
            def describe_key(self, KeyId):
                if KeyId == "k1":
                    raise ApiError("AccessDeniedException")
                return {"KeyMetadata": {"Arn": "arn:k2", "KeySpec": "RSA_2048"}}

        kms = Kms({"list_keys": {"Keys": [{"KeyId": "k1"}, {"KeyId": "k2"}]}})
        services = dict(EMPTY, s3=s3, kms=kms)

        def client(service, _region):
            return services[service] if service in ("s3", "kms") else FakeClient(services[service])

        items, errors = live_eval.capture_account(client, "111122223333", ["r"])
        self.assertEqual([i["id"] for i in items], ["ok", "arn:k2"])
        self.assertEqual([e["where"] for e in errors], ["capture_buckets:denied(r)", "capture_keys:k1(r)"])
        self.assertIn("AccessDenied", errors[0]["error"])

    def test_rule_types_read_from_rule_yaml(self):
        types = live_eval.rule_types(RULES)
        self.assertEqual(types["ebs-volume-encrypted"], ["volume"])
        self.assertEqual(types["elb-tls-policy-pq-hybrid"], ["listener"])

    def test_markdown_escapes_pipes(self):
        r = {"id": "a|b", "account": "1", "region": "r", "rule": "x", "result": "fail", "currentConfiguration": "c"}
        self.assertIn("a\\|b", live_eval.markdown([r], []))


EMPTY = {
    "s3": {"list_buckets": {"Buckets": []}},
    "iam": {"list_roles": {"Roles": []}},
    "elbv2": {"describe_load_balancers": {"LoadBalancers": []}},
    "elb": {"describe_load_balancers": {"LoadBalancerDescriptions": []}},
    "acm": {"list_certificates": {"CertificateSummaryList": []}},
    "apigateway": {"get_domain_names": {"items": []}},
    "apigatewayv2": {"get_domain_names": {"Items": []}},
    "transfer": {"list_servers": {"Servers": []}},
    "ec2": {"describe_volumes": {}, "describe_instances": {}, "describe_security_groups": {}},
    "logs": {"describe_log_groups": {}},
    "cloudtrail": {"describe_trails": {}},
    "rds": {"describe_db_instances": {}},
    "cloudfront": {"list_distributions": {}},
}

if __name__ == "__main__":
    unittest.main()

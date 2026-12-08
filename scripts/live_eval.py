#!/usr/bin/env python3
"""Grade live AWS config against the rules in rules/aws, read-only.

Two steps, because the AWS credentials and OPA usually live on different hosts:

  capture   (needs boto3 and AWS credentials; read-only Describe/Get/List calls only)
      python scripts/live_eval.py capture --profiles p1,p2 --regions us-gov-west-1,us-gov-east-1 --out DIR
      python scripts/live_eval.py capture --profiles p3 --regions us-east-1 --out DIR   (commercial)
  evaluate  (needs opa; stdlib only)
      python3 scripts/live_eval.py evaluate --in DIR [--opa ~/bin/opa] [--rules rules/aws]

capture writes DIR/inputs.json: one item per resource, {account, region, nativeType, id, input}, where
input is the AWS API shape the rules read. evaluate runs every rule whose target_native_types holds
the item's nativeType and writes DIR/results.json and DIR/results.md.

API Gateway domains are listed by both apigateway (REST shape) and apigatewayv2 (HTTP shape). A
regional domain that both list appears twice in inputs.json and results.md, under different ids
(the v1 ARN and the domain name). That grades both input shapes. Count a domain once.

--out DIR may hold sensitive configuration (bucket policies, role trust policies, resource ARNs). Keep
it outside the repository, or at least do not commit it.
"""

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile

# --- capture -------------------------------------------------------------------------------------


def pages(client, op, key, **kwargs):
    """All items under key for op, following pagination when the client offers it."""
    if client.can_paginate(op):
        for page in client.get_paginator(op).paginate(**kwargs):
            yield from page.get(key, [])
    else:
        yield from getattr(client, op)(**kwargs).get(key, [])


def error_code(exc):
    return getattr(exc, "response", {}).get("Error", {}).get("Code", "")


def optional(call, missing, **kwargs):
    """call(**kwargs), or None when AWS answers with one of the 'not configured' codes in missing."""
    try:
        return call(**kwargs)
    except Exception as exc:  # botocore ClientError; boto3 is not imported here so tests run without it
        if error_code(exc) in missing:
            return None
        raise


def s3_input(name, policy, encryption, logging, versioning, pab):
    """Merge the per-bucket S3 Get* responses into one object, as the rule fixtures do."""
    item = {"Name": name}
    if policy is not None:
        item["Policy"] = policy["Policy"]
    if encryption is not None:
        item["ServerSideEncryptionConfiguration"] = encryption["ServerSideEncryptionConfiguration"]
    if logging is not None and "LoggingEnabled" in logging:
        item["LoggingEnabled"] = logging["LoggingEnabled"]
    if versioning is not None:
        item["VersioningConfiguration"] = {k: v for k, v in versioning.items() if k in ("Status", "MFADelete")}
    if pab is not None:
        item["PublicAccessBlockConfiguration"] = pab["PublicAccessBlockConfiguration"]
    return item


# nativeType of a per-resource failure: capture_account records it as an error and goes on.
ITEM_ERROR = "error"


def capture_buckets(client, regions):
    s3 = client("s3", None)
    for b in pages(s3, "list_buckets", "Buckets"):
        name = b["Name"]
        try:
            region = b.get("BucketRegion") or (
                s3.get_bucket_location(Bucket=name).get("LocationConstraint") or "us-east-1"
            )
            region = {"EU": "eu-west-1"}.get(region, region)  # legacy GetBucketLocation value
            if region not in regions:
                continue
            c = client("s3", region)
            item = s3_input(
                name,
                optional(c.get_bucket_policy, {"NoSuchBucketPolicy"}, Bucket=name),
                optional(c.get_bucket_encryption, {"ServerSideEncryptionConfigurationNotFoundError"}, Bucket=name),
                c.get_bucket_logging(Bucket=name),
                c.get_bucket_versioning(Bucket=name),
                optional(c.get_public_access_block, {"NoSuchPublicAccessBlockConfiguration"}, Bucket=name),
            )
        except Exception as exc:  # e.g. a bucket policy that denies the reader; skip this bucket only
            yield b.get("BucketRegion", "unknown"), ITEM_ERROR, f"capture_buckets:{name}", exc
            continue
        yield region, "bucket", name, item


def kms_input(describe, rotation):
    item = {"KeyMetadata": describe["KeyMetadata"]}
    if rotation is not None:
        item.update({k: v for k, v in rotation.items() if k in ("KeyRotationEnabled", "RotationPeriodInDays")})
    return item


def rotatable(meta):
    return (
        meta.get("KeyManager") == "CUSTOMER"
        and meta.get("KeySpec") == "SYMMETRIC_DEFAULT"
        and meta.get("Origin") == "AWS_KMS"
        and meta.get("KeyState") == "Enabled"
    )


def capture_keys(client, region):
    kms = client("kms", region)
    for k in pages(kms, "list_keys", "Keys"):
        try:
            d = kms.describe_key(KeyId=k["KeyId"])
            rot = kms.get_key_rotation_status(KeyId=k["KeyId"]) if rotatable(d["KeyMetadata"]) else None
        except Exception as exc:  # e.g. a key policy that denies kms:DescribeKey; skip this key only
            yield region, ITEM_ERROR, f"capture_keys:{k['KeyId']}", exc
            continue
        yield region, "key", d["KeyMetadata"]["Arn"], kms_input(d, rot)


def classic_listener_inputs(lb):
    """Classic ELB: one input per ListenerDescriptions item, in its real shape (Listener nested)."""
    for i, ld in enumerate(lb.get("ListenerDescriptions", [])):
        port = ld.get("Listener", {}).get("LoadBalancerPort", i)
        yield f"{lb['LoadBalancerName']}:{port}", ld


def capture_listeners(client, region):
    v2 = client("elbv2", region)
    for lb in pages(v2, "describe_load_balancers", "LoadBalancers"):
        for li in pages(v2, "describe_listeners", "Listeners", LoadBalancerArn=lb["LoadBalancerArn"]):
            yield region, "listener", li["ListenerArn"], li
    elb = client("elb", region)
    for lb in pages(elb, "describe_load_balancers", "LoadBalancerDescriptions"):
        for lid, ld in classic_listener_inputs(lb):
            yield region, "listener", lid, ld


# ACM lists only RSA_1024, RSA_2048 and EC_prime256v1 unless asked for the other key types.
ACM_KEY_TYPES = [
    "RSA_1024", "RSA_2048", "RSA_3072", "RSA_4096",
    "EC_prime256v1", "EC_secp384r1", "EC_secp521r1",
]  # fmt: skip


def capture_certificates(client, region):
    acm = client("acm", region)
    for s in pages(acm, "list_certificates", "CertificateSummaryList", Includes={"keyTypes": ACM_KEY_TYPES}):
        d = acm.describe_certificate(CertificateArn=s["CertificateArn"])
        yield region, "certificate", s["CertificateArn"], {"Certificate": d["Certificate"]}


def capture_domains(client, region):
    for d in pages(client("apigateway", region), "get_domain_names", "items"):
        yield region, "domainName", d.get("domainNameArn") or d["domainName"], d
    for d in pages(client("apigatewayv2", region), "get_domain_names", "Items"):
        yield region, "domainName", d["DomainName"], d


def capture_servers(client, region):
    t = client("transfer", region)
    for s in pages(t, "list_servers", "Servers"):
        d = t.describe_server(ServerId=s["ServerId"])
        yield region, "server", d["Server"]["Arn"], {"Server": d["Server"]}


def capture_ec2(client, region):
    ec2 = client("ec2", region)
    for v in pages(ec2, "describe_volumes", "Volumes"):
        yield region, "volume", v["VolumeId"], v
    for r in pages(ec2, "describe_instances", "Reservations"):
        for i in r.get("Instances", []):
            yield region, "instance", i["InstanceId"], i
    for g in pages(ec2, "describe_security_groups", "SecurityGroups"):
        yield region, "securityGroup", g["GroupId"], g


def capture_logs(client, region):
    for g in pages(client("logs", region), "describe_log_groups", "logGroups"):
        yield region, "logGroup", g["arn"], g


def capture_trails(client, region):
    for t in client("cloudtrail", region).describe_trails(includeShadowTrails=False).get("trailList", []):
        yield region, "trail", t["TrailARN"], t


def capture_rds(client, region):
    for db in pages(client("rds", region), "describe_db_instances", "DBInstances"):
        yield region, "DBInstance", db["DBInstanceArn"], db


def capture_roles(client, _region):
    for r in pages(client("iam", None), "list_roles", "Roles"):
        yield "global", "role", r["Arn"], r


def capture_distributions(client, region):
    """CloudFront is global: one call per account. Summaries carry ViewerCertificate flat, as the rule reads."""
    if region.startswith("us-gov-"):  # CloudFront has no GovCloud endpoint
        return
    cf, kwargs = client("cloudfront", None), {}
    while True:  # ListDistributions nests Items and NextMarker under DistributionList
        dl = cf.list_distributions(**kwargs).get("DistributionList", {})
        for d in dl.get("Items", []):
            # Only what cloudfront-viewer-tls-policy-pq reads: Origins can carry CustomHeaders values
            # (often an origin-verify shared secret) that must not reach inputs.json.
            keep = {k: d[k] for k in ("Id", "ARN", "ViewerCertificate") if k in d}
            yield "global", "distribution", d["ARN"], keep
        if not dl.get("IsTruncated"):
            return
        kwargs = {"Marker": dl["NextMarker"]}


REGIONAL = [
    capture_keys, capture_listeners, capture_certificates, capture_domains, capture_servers,
    capture_ec2, capture_logs, capture_trails, capture_rds,
]  # fmt: skip


def capture_account(client, account, regions):
    """Items and errors for one account. A failing service is recorded and the rest continue."""
    items, errors = [], []
    jobs = [(capture_buckets, regions), (capture_roles, regions[0]), (capture_distributions, regions[0])]
    jobs += [(fn, r) for r in regions for fn in REGIONAL]
    for fn, arg in jobs:
        try:
            for region, ntype, rid, data in fn(client, arg):
                if ntype == ITEM_ERROR:
                    errors.append({"account": account, "where": f"{rid}({region})", "error": f"{type(data).__name__}: {data}"})
                    continue
                items.append({"account": account, "region": region, "nativeType": ntype, "id": rid, "input": data})
        except Exception as exc:
            errors.append({"account": account, "where": f"{fn.__name__}({arg})", "error": f"{type(exc).__name__}: {exc}"})
    return items, errors


def cmd_capture(args):
    import boto3
    from botocore.config import Config

    regions = args.regions.split(",")
    # botocore 1.43 builds FIPS hosts that do not exist for S3 and CloudFront in us-east-1
    # (s3-fips.aws-global, cloudfront-fips.aws-global): regional S3, and CloudFront's real FIPS host.
    cfg = Config(use_fips_endpoint=not args.no_fips, retries={"mode": "standard"}, s3={"us_east_1_regional_endpoint": "regional"})
    overrides = {} if args.no_fips else {"cloudfront": "https://cloudfront-fips.amazonaws.com"}
    out = {"profiles": [], "items": [], "errors": []}
    for profile in args.profiles.split(","):
        session = boto3.Session(profile_name=profile, region_name=regions[0])
        account = session.client("sts", config=cfg).get_caller_identity()["Account"]
        cache = {}

        def client(service, region, session=session, cache=cache):
            key = (service, region or regions[0])
            if key not in cache:
                cache[key] = session.client(service, region_name=key[1], config=cfg, endpoint_url=overrides.get(service))
            return cache[key]

        items, errors = capture_account(client, account, regions)
        out["profiles"].append({"profile": profile, "account": account, "items": len(items)})
        out["items"] += items
        out["errors"] += errors
        print(f"{profile} ({account}): {len(items)} resources, {len(errors)} errors", file=sys.stderr)
    os.makedirs(args.out, exist_ok=True)
    with open(os.path.join(args.out, "inputs.json"), "w", encoding="utf-8") as f:
        json.dump(out, f, indent=1, default=str)  # datetimes become strings, as in the CLI's JSON


# --- evaluate ------------------------------------------------------------------------------------


def rule_types(rules_dir):
    """{rule id: [native types]} from each rule.yaml's one-line target_native_types list."""
    out = {}
    for rule in sorted(os.listdir(rules_dir)):
        path = os.path.join(rules_dir, rule, "rule.yaml")
        if not os.path.isfile(path):
            continue
        with open(path, encoding="utf-8") as f:
            m = re.search(r"^target_native_types:\s*\[([^\]]*)\]", f.read(), re.M)
        if m:
            out[rule] = [t.strip().strip("'\"") for t in m.group(1).split(",") if t.strip()]
    return out


QUERY = "[{\"i\": i, \"wiz\": w} | some i; x := data.live_eval_items[i]; w := data.wiz with input as x]"


def run_rule(opa, rule_dir, inputs):
    """[(index, result, currentConfiguration)] for every input, from one opa process."""
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as f:
        json.dump({"live_eval_items": inputs}, f)
    try:
        proc = subprocess.run(
            [opa, "eval", "--format", "json", "-d", os.path.join(rule_dir, "policy.rego"), "-d", f.name, QUERY],
            capture_output=True, text=True, check=False,
        )  # fmt: skip
    finally:
        os.unlink(f.name)
    if proc.returncode != 0:
        raise RuntimeError(f"opa failed for {rule_dir}: {proc.stderr.strip()}")
    rows = json.loads(proc.stdout)["result"][0]["expressions"][0]["value"]
    return [(r["i"], r["wiz"].get("result", "undefined"), r["wiz"].get("currentConfiguration", "")) for r in rows]


def evaluate(items, rules_dir, opa):
    types = rule_types(rules_dir)
    results = []
    for rule, ntypes in types.items():
        subset = [it for it in items if it["nativeType"] in ntypes]
        if not subset:
            continue
        for i, result, current in run_rule(opa, os.path.join(rules_dir, rule), [it["input"] for it in subset]):
            it = subset[i]
            results.append({
                "id": it["id"], "account": it["account"], "region": it["region"],
                "nativeType": it["nativeType"], "rule": rule, "result": result, "currentConfiguration": current,
            })  # fmt: skip
    return sorted(results, key=lambda r: (r["rule"], r["account"], r["region"], r["id"]))


def md_cell(v):
    return str(v).replace("|", "\\|").replace("\n", " ")


def markdown(results, errors):
    lines = ["| Resource | Account | Region | Rule | Result | currentConfiguration |", "|---|---|---|---|---|---|"]
    lines += [
        "| " + " | ".join(md_cell(r[k]) for k in ("id", "account", "region", "rule", "result", "currentConfiguration")) + " |"
        for r in results
    ]
    if errors:
        lines += ["", "Capture errors:", ""] + [f"- {e['account']} {e['where']}: {md_cell(e['error'])}" for e in errors]
    return "\n".join(lines) + "\n"


def cmd_evaluate(args):
    with open(os.path.join(args.inp, "inputs.json"), encoding="utf-8") as f:
        captured = json.load(f)
    results = evaluate(captured["items"], args.rules, os.path.expanduser(args.opa))
    out = args.out or args.inp
    os.makedirs(out, exist_ok=True)
    with open(os.path.join(out, "results.json"), "w", encoding="utf-8") as f:
        json.dump({"results": results, "errors": captured.get("errors", [])}, f, indent=1)
    with open(os.path.join(out, "results.md"), "w", encoding="utf-8") as f:
        f.write(markdown(results, captured.get("errors", [])))
    counts = {}
    for r in results:
        counts[(r["rule"], r["result"])] = counts.get((r["rule"], r["result"]), 0) + 1
    for (rule, result), n in sorted(counts.items()):
        print(f"{rule:40} {result:10} {n}")


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("capture", help="read live config (read-only) into DIR/inputs.json")
    c.add_argument("--profiles", required=True, help="comma-separated AWS profiles")
    c.add_argument("--regions", required=True, help="comma-separated regions; the first is used for global services")
    c.add_argument("--out", required=True)
    c.add_argument("--no-fips", action="store_true", help="use standard endpoints instead of FIPS")
    c.set_defaults(fn=cmd_capture)
    e = sub.add_parser("evaluate", help="run OPA over DIR/inputs.json")
    e.add_argument("--in", dest="inp", required=True)
    e.add_argument("--out", help="defaults to --in")
    e.add_argument("--opa", default="opa")
    e.add_argument("--rules", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "rules", "aws"))
    e.set_defaults(fn=cmd_evaluate)
    args = p.parse_args(argv)
    args.fn(args)


if __name__ == "__main__":
    main()

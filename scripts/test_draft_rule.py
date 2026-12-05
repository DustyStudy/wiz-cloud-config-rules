"""Tests for draft_rule.py. Claude is stubbed; OPA is real, because the sandbox is the point."""

import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import types
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import draft_rule as dr  # noqa: E402

MODEL = "claude-sonnet-5-5"
ALL = sorted(p.name for p in dr.RULES.iterdir() if p.is_dir())
EBS = "ebs-volume-encrypted"
ALWAYS_PASS = 'package wiz\n\nresult := "pass"\n'
# sha256 of SYSTEM + the user prompt of these rules in order, taken from the F2/F10 change to the
# OIDC and S3 transport rule.yaml descriptions (before it: 9b5b8ff). Eval scores are only comparable while it holds: update it only for a deliberate change
# to the prompt or a rule.yaml. One digest, because Gitleaks reads a digest next to a rule name as
# an API key.
PINNED_RULES = (
    "cloudtrail-integrity",
    "cloudwatch-log-group-retention-kms",
    "ebs-volume-encrypted",
    "ec2-imdsv2-required",
    "iam-github-oidc-trust-pinned",
    "kms-cmk-rotation",
    "rds-encrypted-not-public",
    "s3-block-public-access",
    "s3-default-encryption-cmk",
    "s3-deny-insecure-transport",
    "s3-server-access-logging",
    "s3-versioning-enabled",
    "sg-no-public-management-ports",
)
PINNED_PROMPTS = "b286102ddf6488d5a33aeb82d21137004a8ca9b17e614b0069dd6436f25826d0"


def human(rule_id):
    return (dr.RULES / rule_id / "policy.rego").read_text(encoding="utf-8")


def stub(policy):
    """An `ask` that returns `policy(rule_id)` and reports 100 input and 10 output tokens, a
    finished reply and the model it was asked for."""

    def ask(system, user, model):
        rule_id = user.split("\nid: ", 1)[1].split("\n", 1)[0] if "\nid: " in user else ""
        return policy(rule_id), (100, 10), "end_turn", model

    return ask


class PromptTest(unittest.TestCase):
    def test_prompt_has_no_tests_and_not_the_targets_policy(self):
        for rule_id in ALL:
            prompt = "\n".join(dr.build_prompt(rule_id))
            tests = (dr.RULES / rule_id / "policy_test.rego").read_text(encoding="utf-8")
            self.assertIn(f"id: {rule_id}\n", prompt)
            self.assertNotIn("wiz_test", prompt)
            for line in tests.splitlines():
                if line.startswith("test_") or "with input as" in line:
                    self.assertNotIn(line.strip(), prompt)
            self.assertNotIn(human(rule_id), prompt)
            self.assertNotIn("| Rule | Fails when", prompt)  # the README table gives answers away
            self.assertNotIn("arn:aws:iam", prompt)

    def test_prompts_of_the_default_rules_are_pinned(self):
        self.assertLessEqual(set(PINNED_RULES), set(ALL))
        prompts = "".join("".join(dr.build_prompt(rule_id)) for rule_id in PINNED_RULES)
        self.assertEqual(hashlib.sha256(prompts.encode()).hexdigest(), PINNED_PROMPTS)

    def test_terminal_text_has_no_control_characters(self):
        nasty = "a\x1b[2Jb\u202ec\rd\x07e\x00"
        self.assertEqual(dr.printable(nasty + "\n\tz"), "a[2Jbcdez")
        self.assertEqual(dr.printable("a\x1b\n\tz\r", keep="\n\t"), "a\n\tz")
        plan = {"test_x_fails": "fail"}
        shown = [
            dr.Result("r", plan, error=nasty).line(),
            dr.Result("r", plan, problem=nasty).line(),
            dr.Result("r", plan, unclean=[f"not clean (--strict): {nasty}", "second\x1b"]).line(),
        ]
        for line in shown:
            self.assertIn("a[2Jbcde", line)
            self.assertFalse([c for c in line if not c.isprintable() and c != "\n"], line)
        self.assertEqual(shown[2].splitlines()[1:], ["    not clean (--strict): a[2Jbcde", "    second"])

    def test_report_adds_up_runs_without_a_saveable_draft(self):
        plan = {"test_a_fails": "fail", "test_b_passes": "other", "test_message": "wording"}
        results = [
            dr.Result("r", plan, passed={"test_b_passes"}, clean=True, usage=(100, 10), run=1),
            dr.Result("r", plan, passed=set(plan), usage=(100, 10), run=2),  # passes, not clean
            dr.Result("r", plan, error="RuntimeError: x", run=3),
        ]
        self.assertEqual([r.saveable for r in results], [False, False, False])
        self.assertTrue(dr.Result("r", plan, passed=set(plan) - {"test_message"}, clean=True).saveable)
        self.assertFalse(dr.Result("r", {"test_message": "wording"}, passed={"test_message"}, clean=True).saveable)
        with redirect_stdout(io.StringIO()) as out:
            dr.report(results, MODEL)
        for text in (
            "run 1/3\n",
            "\nrun 3/3\nr  error: ",
            "    r  saveable 0/3\n",
            "saveable drafts (clean, every behavior test passing): 0/3\n",
            "behavior tests passed: 3/4\n",
            "the draft did not): 1\n",
            "not scored (no draft, or a local error): 1\n",
            "200 input + 20 output tokens",
            "cost per saveable draft: n/a\n",
        ):
            self.assertIn(text, out.getvalue())


@unittest.skipUnless(dr.OPA, "opa is not installed: the sandbox tests need the real binary")
class SandboxTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.tmp.cleanup)
        cls.caps = dr.write_capabilities(Path(cls.tmp.name))
        cls.test_file = dr.RULES / EBS / "policy_test.rego"
        cls.plan = dr.plan_tests(cls.test_file)

    def score(self, draft):
        return dr.score(draft, self.test_file, self.plan, self.caps)

    def test_human_policies_score_full_marks_in_the_sandbox(self):
        results = dr.evaluate(ALL, MODEL, stub(human))
        self.assertEqual(len(results), len(ALL))
        for r in results:
            self.assertEqual((r.error, r.problem, r.clean, r.missed), ("", "", True, 0), r.rule)
            self.assertEqual(r.passed, set(r.plan), r.rule)
            self.assertEqual(r.usage, (100, 10))
        with redirect_stdout(io.StringIO()) as out:
            dr.report(results, MODEL)
        n = len(ALL)
        self.assertIn(f"rules with all behavior tests passing: {n}/{n}", out.getvalue())
        self.assertIn(f"{100 * n} input + {10 * n} output tokens", out.getvalue())

    def test_blocked_builtins_and_schema_refs_score_zero(self):
        local_schema = Path(self.tmp.name, "local-schema.json")
        local_schema.write_text('{"type": "string"}', encoding="utf-8")
        schema = '\n# METADATA\n# schemas:\n#   - input: {"$ref": "%s"}\nleak if input.a.b == 1\n'
        hostile = {
            "http.send": '\nx := http.send({"method": "get", "url": "http://127.0.0.1:9/"})\n',
            "opa.runtime": "\nx := opa.runtime()\n",
            "time.now_ns": "\nx := time.now_ns()\n",
            "print": '\nx if print("hi")\n',
            "local schema": schema % local_schema.as_uri(),
            "remote schema": schema % "http://127.0.0.1:9/schema.json",
            "data": "\nx := data.wiz_test\n",
            "import": "\nimport data.wiz_test\n",
        }
        for name, extra in hostile.items():
            passed, clean, problem, _ = self.score(human(EBS) + extra)
            self.assertEqual((passed, clean), (set(), False), name)
            self.assertTrue(problem, name)

    def test_a_draft_cannot_add_or_replace_tests(self):
        always_fail = 'package wiz\n\nimport future.keywords.if\n\nresult := "fail"\n'
        honest, _, _, _ = self.score(always_fail)
        self.assertLess(len(honest), len(self.plan))
        cheats = "\ntest_extra if true\n\ntest_absent_fails if true\n\ntest_encrypted_passes if true\n"
        passed, _, problem, _ = self.score(always_fail + cheats)
        self.assertEqual((passed, problem), (honest, ""))
        for package in ("wiz_test", "other"):
            passed, _, problem, _ = self.score(human(EBS).replace("package wiz", f"package {package}"))
            self.assertEqual((passed, problem), (set(), "package is not wiz"))

    def test_always_pass_policy_is_reported_as_missed(self):
        result = dr.attempt(EBS, self.plan, MODEL, stub(lambda _: 'package wiz\n\nresult := "pass"\n'), self.caps)
        self.assertEqual(result.problem, "")
        self.assertGreater(result.missed, 0)
        self.assertLess(result.behavior[0], result.behavior[1])
        self.assertIn(f"missed {result.missed}", result.line())
        out = io.StringIO()
        with redirect_stdout(out):
            dr.report([result], MODEL)
        listed = {line.split(": ")[1] for line in out.getvalue().splitlines() if line.startswith("    missed: ")}
        self.assertEqual(listed, {n for n, k in result.plan.items() if k == "fail"} - result.passed)
        self.assertEqual(len(listed), result.missed)

    def test_broken_draft_scores_zero_of_n(self):
        result = dr.attempt(EBS, self.plan, MODEL, stub(lambda _: "package wiz\n\nresult := "), self.caps)
        self.assertEqual((result.error, result.behavior[0]), ("", 0))
        self.assertIn("does not parse", result.problem)
        self.assertGreater(result.behavior[1], 0)

    def test_opa_gets_no_credentials(self):
        secrets = {"ANTHROPIC_API_KEY": "x", "AWS_SECRET_ACCESS_KEY": "x", "GITHUB_TOKEN": "x", "HOME": "x"}
        with mock.patch.dict(os.environ, secrets), mock.patch.object(
            subprocess, "Popen", wraps=subprocess.Popen
        ) as popen:
            self.assertEqual(self.score(human(EBS))[0], set(self.plan))
        self.assertGreaterEqual(popen.call_count, 5)  # fmt, parse, two checks, test
        for call in popen.call_args_list:
            self.assertLessEqual({k.upper() for k in call.kwargs["env"]}, dr.KEEP_ENV)
            self.assertIsInstance(call.args[0], list)
            self.assertNotIn("shell", call.kwargs)

    def test_why_a_draft_is_not_clean_is_kept_per_mode_and_cannot_carry_escapes(self):
        strict = human(EBS).replace("\ndefault result", '\nhelper(unused, other) := "x"\n\ndefault result', 1)
        v0 = 'package wiz\n\nresult := "fail" if not input.Encrypted == true\n\ndefault result := "pass"\n'
        for draft, modes in ((strict, ["--strict"]), (v0, ["--v0-compatible"])):
            result = dr.attempt(EBS, self.plan, MODEL, stub(lambda _: draft), self.caps)
            self.assertEqual((result.problem, result.clean, result.saveable), ("", False, False))
            self.assertEqual([why.split(": ")[0] for why in result.unclean], [f"not clean ({m})" for m in modes])
            for why in result.unclean:  # an error, not the "2 errors occurred:" count above it
                self.assertRegex(why, r"^not clean \(--[a-z0-9-]+\): policy\.rego:\d+: rego_\w+_error: ")
            self.assertEqual(result.line().splitlines()[1:], [f"    {why}" for why in result.unclean])
        # The model picks the import path that the rejection quotes: here with a bidi override.
        hidden = human(EBS) + '\nimport data["\u202egone"]\n'
        result = dr.attempt(EBS, self.plan, MODEL, stub(lambda _: hidden), self.caps)
        self.assertIn("\u202egone", result.problem)
        self.assertIn("rejected: imports data.gone", result.line())
        self.assertTrue(result.line().isprintable())

    def test_wording_and_behavior_tests_are_told_apart(self):
        plan = dr.plan_tests(dr.RULES / "kms-cmk-rotation" / "policy_test.rego")
        wording = {n for n, kind in plan.items() if kind == "wording"}
        self.assertEqual(wording, {"test_fail_message_disabled", "test_fail_message_period"})
        self.assertEqual(plan["test_rotation_off_fails"], "fail")
        self.assertEqual(plan["test_period_365_passes"], "other")
        self.assertEqual(plan["test_aws_managed_skips"], "other")

    def test_one_api_failure_does_not_stop_the_others(self):
        def policy(rule_id):
            if rule_id == EBS:
                raise RuntimeError("connection reset")
            return human(rule_id)

        results = {r.rule: r for r in dr.evaluate([EBS, "s3-versioning-enabled"], MODEL, stub(policy))}
        self.assertIn("connection reset", results[EBS].error)
        self.assertIn("error:", results[EBS].line())
        self.assertEqual(results["s3-versioning-enabled"].error, "")
        self.assertEqual(results["s3-versioning-enabled"].behavior[0], results["s3-versioning-enabled"].behavior[1])
        with redirect_stdout(io.StringIO()) as out:
            dr.report(list(results.values()), MODEL)
        self.assertIn("rules with all behavior tests passing: 1/1", out.getvalue())
        self.assertIn("not scored", out.getvalue())

    def test_request_streams_the_output_limit_without_fallback_and_says_why_a_reply_was_not_scored(self):
        stops = {"claude-sonnet-5-5": "max_tokens", "claude-opus-5-5": "refusal", "claude-haiku-5-5": "end_turn"}
        self.assertEqual(set(stops), set(dr.PRICES))
        clients, calls = [], []

        class Stream:  # what messages.stream() returns; the fake client has no messages.create
            def __init__(self, **kwargs):
                calls.append(kwargs)

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

            def get_final_message(self):
                asked = calls[-1]["model"]
                return types.SimpleNamespace(
                    stop_reason=stops[asked],
                    model=asked + "-served",
                    usage=types.SimpleNamespace(input_tokens=700, output_tokens=70),
                    content=[types.SimpleNamespace(type="text", text='{"policy": "package wiz"}')],
                )

        def client(**kwargs):
            clients.append(kwargs)
            return types.SimpleNamespace(messages=types.SimpleNamespace(stream=Stream))

        with mock.patch.dict(sys.modules, {"anthropic": types.SimpleNamespace(Anthropic=client)}):
            results = [dr.attempt(EBS, self.plan, model, dr.ask_claude, self.caps) for model in stops]
            reply = dr.ask_claude("s", "u", "claude-haiku-5-5")
        self.assertEqual(reply, ("package wiz", (700, 70), "end_turn", "claude-haiku-5-5-served"))
        for call, model in zip(calls, [*stops, "claude-haiku-5-5"]):
            self.assertEqual((call["model"], call["max_tokens"]), (model, 64000))
            self.assertFalse({"betas", "fallbacks", "thinking", "stream"} & call.keys())
        self.assertEqual(clients, [{"timeout": 300, "max_retries": 2}] * 4)
        for result, (model, stop) in zip(results, stops.items()):
            self.assertEqual((result.usage, result.stop_reason, result.model), ((700, 70), stop, model + "-served"))
            self.assertEqual((result.passed, result.problem), (set(), ""))
            if stop == "end_turn":
                self.assertEqual(result.error, "")
            else:
                self.assertIn(f"ReplyError: Claude stopped with {stop}", result.error)
        # results.json tells a limit, a refusal and an API error apart.
        results.append(dr.attempt(EBS, self.plan, MODEL, mock.Mock(side_effect=RuntimeError("overloaded")), self.caps))
        with tempfile.TemporaryDirectory() as tmp:
            dr.save(results, MODEL, Path(tmp))
            rows = json.loads(Path(tmp, "results.json").read_text(encoding="utf-8"))["results"]
        self.assertEqual(
            [(bool(r["error"]), r["stop_reason"], r["reported_model"], r["usage"]["output"]) for r in rows],
            [
                (True, "max_tokens", "claude-sonnet-5-5-served", 70),
                (True, "refusal", "claude-opus-5-5-served", 70),
                (False, "end_turn", "claude-haiku-5-5-served", 70),
                (True, None, None, 0),
            ],
        )

    def test_every_and_contains_are_clean_only_with_the_imports_the_prompt_asks_for(self):
        asked = sorted(re.findall(r"`(future\.keywords\.\w+)`", dr.SYSTEM))
        self.assertEqual(asked, [f"future.keywords.{word}" for word in ("contains", "every", "if", "in")])
        uses = "\nbad contains x if {\n\tsome x in input.items\n\tx > 1\n}\n"
        uses += "\nquiet if {\n\tevery x in input.items {\n\t\tx == 0\n\t}\n}\n"
        without = human(EBS) + uses
        only_if_in = "import future.keywords.if\nimport future.keywords.in\n"
        self.assertIn(only_if_in, without)
        with_all = without.replace(only_if_in, "".join(f"import {path}\n" for path in asked))
        for draft, modes in ((with_all, []), (without, ["--v0-compatible"])):
            why = []
            passed, clean, problem, _ = dr.score(draft, self.test_file, self.plan, self.caps, why)
            self.assertEqual((passed, clean, problem), (set(self.plan), not modes, ""), why)
            self.assertEqual([w.split(": ")[0] for w in why], [f"not clean ({m})" for m in modes])
            for w in why:
                self.assertIn("future.keywords.", w)  # OPA names the import that is missing

    def test_draft_that_breaks_the_scorer_scores_zero_of_n(self):
        deep = "package wiz\nresult := " + "[" * 500 + "0" + "]" * 500
        result = dr.attempt(EBS, self.plan, MODEL, stub(lambda _: deep), self.caps)
        self.assertEqual(result.error, "")
        self.assertTrue(result.problem)
        self.assertEqual(result.behavior, (0, len(self.plan) - result.count("wording")[1]))
        self.assertIn("behavior 0/", result.line())

    def test_local_failure_while_scoring_is_an_error_not_a_zero(self):
        with mock.patch.object(dr, "score", side_effect=OSError("disk full")):
            result = dr.attempt(EBS, self.plan, MODEL, stub(human), self.caps)
        self.assertIn("disk full", result.error)
        self.assertEqual(result.problem, "")

    def test_eval_exits_2_when_a_rule_was_not_scored(self):
        def flaky(system, user, model):
            if f"id: {EBS}\n" in user:
                raise RuntimeError("connection reset")
            return stub(human)(system, user, model)

        for ask, code in ((flaky, 2), (stub(human), 0)):
            with mock.patch.object(dr, "ask_claude", ask), redirect_stdout(io.StringIO()) as out:
                self.assertEqual(dr.main(["eval", EBS, "s3-versioning-enabled"]), code)
            self.assertIn("s3-versioning-enabled  behavior", out.getvalue())
            self.assertIn("behavior tests passed", out.getvalue())

    def test_growth_builtins_are_blocked(self):
        import json

        names = {b["name"] for b in json.loads(self.caps.read_text(encoding="utf-8"))["builtins"]}
        self.assertFalse(names & dr.BLOCKED)
        self.assertIn("sprintf", names)
        for call in ("numbers.range(0, 3)", "bits.lsh(1, 3)", "format_int(3, 2)"):
            passed, clean, problem, _ = self.score(human(EBS) + f"\nx := {call}\n")
            self.assertEqual((passed, clean), (set(), False), call)
            self.assertIn("undefined function", problem)

    def test_plan_refuses_mixed_and_empty_test_files(self):
        head = "package wiz_test\n\nimport future.keywords.if\n\nimport data.wiz\n\n"
        mixed = 'test_both if {\n\twiz.result == "fail"\n\twiz.currentConfiguration == "x"\n}\n'
        for body, message in ((mixed, "test_both"), ("helper := 1\n", "no tests")):
            path = Path(self.tmp.name, "mixed_test.rego")
            path.write_text(head + body, encoding="utf-8")
            with self.assertRaises(dr.SetupError) as caught:
                dr.plan_tests(path)
            self.assertIn(message, str(caught.exception))
        for rule_id in ALL:  # no test in the repository mixes the two
            dr.plan_tests(dr.RULES / rule_id / "policy_test.rego")

    def test_plan_finds_every_spelling_of_result(self):
        head = "package wiz_test\n\nimport future.keywords.if\n\nimport data.wiz\nimport data.wiz as w\n\n"
        message = '\twiz.currentConfiguration == "x"\n}\n'
        path = Path(self.tmp.name, "spelled_test.rego")
        for check in ('wiz.result = "fail"', 'w.result == "fail"', 'data.wiz.result == "fail"'):
            path.write_text(head + "test_both if {\n\t" + check + "\n" + message, encoding="utf-8")
            with self.assertRaises(dr.SetupError, msg=check) as caught:
                dr.plan_tests(path)
            self.assertIn("test_both", str(caught.exception))
        path.write_text(head + 'test_fail if {\n\twiz.result = "fail"\n}\n', encoding="utf-8")
        self.assertEqual(dr.plan_tests(path), {"test_fail": "fail"})
        for imp, name in (("import data.wiz.result as verdict", "verdict"), ("import data.wiz.result", "result")):
            path.write_text(head + imp + "\n\ntest_both if {\n\t" + name + " == \"fail\"\n" + message, encoding="utf-8")
            with self.assertRaises(dr.SetupError, msg=imp):
                dr.plan_tests(path)
        # a variable named fail is not the literal "fail"
        path.write_text(head + 'test_var if {\n\tfail := "pass"\n\tdata.wiz.result = fail\n}\n', encoding="utf-8")
        self.assertEqual(dr.plan_tests(path), {"test_var": "other"})


@unittest.skipUnless(dr.OPA, "opa is not installed: the sandbox tests need the real binary")
class DraftModeTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.rules = Path(tmp.name)
        for rule_id in (EBS, dr.EXAMPLE):
            shutil.copytree(dr.RULES / rule_id, self.rules / rule_id)
        self.policy = human(EBS)
        self.target = self.rules / EBS / "policy.rego"
        self.target.unlink()
        patch = mock.patch.object(dr, "RULES", self.rules)
        patch.start()
        self.addCleanup(patch.stop)

    def draft(self, policy):
        with redirect_stdout(io.StringIO()) as out:
            code = dr.draft_rule(EBS, MODEL, stub(lambda _: policy))
        return code, out.getvalue()

    def test_writes_when_clean_and_every_test_passes(self):
        code, _ = self.draft(self.policy)
        self.assertEqual(code, 0)
        self.assertEqual(self.target.read_bytes(), self.policy.encode())
        self.assertEqual(sorted(p.name for p in self.target.parent.iterdir()), ["policy.rego", "policy_test.rego", "rule.yaml"])

    def test_writes_when_only_wording_tests_fail(self):
        reworded = self.policy.replace("EBS volume is not encrypted.", "Volume lacks encryption.")
        self.assertNotEqual(reworded, self.policy)
        code, out = self.draft(reworded)
        self.assertEqual(code, 0, out)
        self.assertEqual(self.target.read_bytes(), reworded.encode())
        self.assertIn("failing wording tests: test_unencrypted_message", out)
        self.assertIn("check-rules.sh will fail until", out)

    def test_refuses_test_files_that_cannot_judge_behavior(self):
        tests = self.rules / EBS / "policy_test.rego"
        head = "package wiz_test\n\nimport future.keywords.if\n\nimport data.wiz\n\n"
        wording = 'test_message if {\n\twiz.currentConfiguration == "x" with input as {}\n}\n'
        asked = []
        for body in (wording, "helper := 1\n"):
            tests.write_text(head + body, encoding="utf-8")
            with self.assertRaises(dr.SetupError):
                dr.draft_rule(EBS, MODEL, lambda *a: asked.append(a))
        self.assertEqual(asked, [])  # refused before Claude is called
        self.assertFalse(self.target.exists())

    def test_target_that_appears_while_drafting_is_left_alone(self):
        def ask(system, user, model):
            self.target.write_text("mine\n", encoding="utf-8")
            return self.policy, (1, 1), "end_turn", model

        with self.assertRaises(dr.SetupError), redirect_stdout(io.StringIO()):
            dr.draft_rule(EBS, MODEL, ask)
        self.assertEqual(self.target.read_text(encoding="utf-8"), "mine\n")

    def test_writes_nothing_when_a_behavior_test_fails(self):
        code, out = self.draft(ALWAYS_PASS + "\n# \x1b[2J\u202ehidden\tkept\n")
        self.assertEqual(code, 1)
        self.assertFalse(self.target.exists())
        self.assertIn("test_absent_fails", out)
        self.assertIn('result := "pass"\n', out)
        self.assertIn("# [2Jhidden\tkept\n", out)  # the printed draft cannot drive the terminal
        self.assertFalse([c for c in out if not c.isprintable() and c not in "\n\t"])

    def test_writes_nothing_when_not_clean(self):
        unused = self.policy.replace("\ndefault result", '\nhelper(unused) := "x"\n\ndefault result', 1)
        code, out = self.draft(unused)
        self.assertEqual(code, 1, out)
        self.assertIn("  not clean\n    not clean (--strict): policy.rego:", out)
        self.assertIn("unused argument", out)
        self.assertFalse(self.target.exists())

    def test_never_overwrites(self):
        self.target.write_text("mine\n", encoding="utf-8")
        with self.assertRaises(dr.SetupError):
            self.draft(self.policy)
        self.assertEqual(self.target.read_text(encoding="utf-8"), "mine\n")
        self.assertEqual(dr.main(["draft", "no-such-rule"]), 2)


@unittest.skipUnless(dr.OPA, "opa is not installed: the sandbox tests need the real binary")
class HeldOutEvalTest(unittest.TestCase):
    """eval --rules on a folder outside the repository, with --runs and --save."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.held = Path(tmp.name, "held out")
        self.out = Path(tmp.name, "saved")
        self.assertNotIn(dr.ROOT, self.held.resolve().parents)
        # Rule "held-out" is the EBS rule under a new id, with one test the repository lacks.
        for rule_id, source in (("held-out", EBS), (dr.EXAMPLE, dr.EXAMPLE)):
            shutil.copytree(dr.RULES / source, self.held / rule_id)
        rule_yaml = self.held / "held-out" / "rule.yaml"
        text = rule_yaml.read_text(encoding="utf-8").replace(f"id: {EBS}\n", "id: held-out\n")
        rule_yaml.write_text(text + "# HELD-OUT-MARKER\n", encoding="utf-8")
        with open(self.held / "held-out" / "policy_test.rego", "a", encoding="utf-8") as tests:
            tests.write('\ntest_held_out_only_fails if {\n\twiz.result == "fail" with input as {"Encrypted": "yes"}\n}\n')
        self.prompts = []

    def run_eval(self, policy, *args):
        def ask(system, user, model):
            self.prompts.append(system + user)
            return stub(policy)(system, user, model)

        with mock.patch.object(dr, "ask_claude", ask), redirect_stdout(io.StringIO()) as out:
            with mock.patch("sys.stderr", new_callable=io.StringIO) as err:
                code = dr.main(["eval", "--rules", str(self.held), *args])
        return code, out.getvalue(), err.getvalue()

    def test_scores_rules_from_the_folder_and_saves_every_run(self):
        policies = {"held-out": human(EBS), dr.EXAMPLE: human(dr.EXAMPLE)}
        code, out, err = self.run_eval(policies.get, "--runs", "2", "--save", str(self.out))
        self.assertEqual((code, err), (0, ""), out)
        # The prompt: the folder's rule.yaml, this repository's example, no path of the folder.
        self.assertEqual(len(self.prompts), 4)
        for prompt in self.prompts:
            held = "id: held-out\n" in prompt
            self.assertEqual("# HELD-OUT-MARKER\n" in prompt, held)
            example = dr.EXAMPLE if held else dr.EXAMPLE_FOR_EXAMPLE
            self.assertIn(f"another rule ({example}):\n<example>\n{human(example)}</example>", prompt)
            self.assertTrue(prompt.startswith(dr.SYSTEM))
            for part in (str(self.held), self.held.as_posix(), self.held.name, self.held.parent.name, "policy_test"):
                self.assertNotIn(part, prompt)
        for text in (
            "run 1/2\nheld-out  behavior",
            "\nrun 2/2\nheld-out  behavior",
            "    held-out  saveable 2/2\n",
            f"    {dr.EXAMPLE}  saveable 2/2\n",
            "saveable drafts (clean, every behavior test passing): 4/4\n",
            "drafts with all behavior tests passing: 4/4\n",
            "400 input + 40 output tokens, estimated $0.00\n",
            "cost per saveable draft: $0.0003\n",
        ):
            self.assertIn(text, out)
        saved = self.out / MODEL
        files = sorted(p.relative_to(saved).as_posix() for p in saved.rglob("*") if p.is_file())
        expected = [f"run{k}/{rule}.rego" for k in (1, 2) for rule in ("held-out", dr.EXAMPLE)]
        self.assertEqual(files, sorted(["results.json", *expected]))
        self.assertEqual((saved / "run2" / "held-out.rego").read_bytes(), human(EBS).encode())
        data = json.loads((saved / "results.json").read_text(encoding="utf-8"))
        self.assertEqual(data["model"], MODEL)
        order = [(k, rule) for k in (1, 2) for rule in ("held-out", dr.EXAMPLE)]
        self.assertEqual([(r["run"], r["rule"]) for r in data["results"]], order)
        row = data["results"][2]
        self.assertEqual(
            {k: row[k] for k in ("saveable", "clean", "unclean", "problem", "error", "usage")},
            {"saveable": True, "clean": True, "unclean": [], "problem": "", "error": "", "usage": {"input": 100, "output": 10}},
        )
        self.assertEqual((row["stop_reason"], row["reported_model"]), ("end_turn", MODEL))
        # The folder's test file was the one that ran, not the repository's.
        self.assertEqual(row["tests"]["test_held_out_only_fails"], {"kind": "fail", "passed": True})
        self.assertEqual(row["tests"]["test_unencrypted_message"], {"kind": "wording", "passed": True})
        self.assertEqual(len(row["tests"]), len(dr.plan_tests(dr.RULES / EBS / "policy_test.rego")) + 1)

    def test_runs_are_added_up_and_an_unscored_draft_exits_2(self):
        turn = iter(range(3))

        def policy(_):
            n = next(turn)  # which run gets which draft does not matter to the totals
            if n == 2:
                raise RuntimeError("connection reset")
            return human(EBS) if n else ALWAYS_PASS

        code, out, _ = self.run_eval(policy, "--runs", "3", "--save", str(self.out), "held-out")
        self.assertEqual(code, 2, out)
        missed = sum(kind == "fail" for kind in dr.plan_tests(self.held / "held-out" / "policy_test.rego").values())
        for text in (
            "run 3/3\n",
            "    held-out  saveable 1/3\n",
            "saveable drafts (clean, every behavior test passing): 1/3\n",
            "drafts with all behavior tests passing: 1/2\n",
            f"the draft did not): {missed}\n",
            "not scored (no draft, or a local error): 1\n",
            "200 input + 20 output tokens",
            "cost per saveable draft: $0.0006\n",
        ):
            self.assertIn(text, out)
        self.assertEqual(out.count("    missed: test_held_out_only_fails\n"), 1)
        rows = json.loads((self.out / MODEL / "results.json").read_text(encoding="utf-8"))["results"]
        self.assertEqual(sorted((r["saveable"], bool(r["error"])) for r in rows), [(False, False), (False, True), (True, False)])
        for r in rows:  # the failed request has neither: no reply arrived
            self.assertEqual((r["stop_reason"], r["reported_model"]), (None, None) if r["error"] else ("end_turn", MODEL))
        self.assertEqual(len(list((self.out / MODEL).rglob("*.rego"))), 2)  # the failed request left no draft

    def test_save_refuses_an_existing_folder_before_any_request(self):
        (self.out / MODEL).mkdir(parents=True)
        code, out, err = self.run_eval(human, "--save", str(self.out))
        self.assertEqual((code, out, self.prompts), (2, "", []))
        self.assertIn("already exists", err)
        self.assertEqual(list((self.out / MODEL).iterdir()), [])

    def test_a_baseline_that_fails_in_the_folder_stops_before_any_request(self):
        (self.held / "held-out" / "policy.rego").write_text(ALWAYS_PASS, encoding="utf-8")
        code, out, err = self.run_eval(human, "--save", str(self.out))
        self.assertEqual((code, out, self.prompts), (2, "", []))
        self.assertIn("baseline: held-out's own policy does not pass", err)
        self.assertIn("test_held_out_only_fails", err)
        self.assertFalse((self.out / MODEL).exists())  # a later run is not refused for it
        for args in (["--runs", "0"], ["--runs", "11"], ["--runs", "2", "--no-such"]):
            with self.assertRaises(SystemExit), mock.patch("sys.stderr", new_callable=io.StringIO):
                dr.main(["eval", *args])
        with self.assertRaises(SystemExit), mock.patch("sys.stderr", new_callable=io.StringIO):
            dr.main(["draft", "--rules", str(self.held), "held-out"])  # eval only


if __name__ == "__main__":
    unittest.main()

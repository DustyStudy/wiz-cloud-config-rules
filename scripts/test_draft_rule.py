"""Tests for draft_rule.py. Claude is stubbed; OPA is real, because the sandbox is the point."""

import io
import os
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


def human(rule_id):
    return (dr.RULES / rule_id / "policy.rego").read_text(encoding="utf-8")


def stub(policy):
    """An `ask` that returns `policy(rule_id)` and reports 100 input and 10 output tokens."""

    def ask(system, user, model):
        rule_id = user.split("\nid: ", 1)[1].split("\n", 1)[0] if "\nid: " in user else ""
        return policy(rule_id), (100, 10)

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
        self.assertEqual(len(results), 13)
        for r in results:
            self.assertEqual((r.error, r.problem, r.clean, r.missed), ("", "", True, 0), r.rule)
            self.assertEqual(r.passed, set(r.plan), r.rule)
            self.assertEqual(r.usage, (100, 10))
        with redirect_stdout(io.StringIO()) as out:
            dr.report(results, MODEL)
        self.assertIn("rules with all behavior tests passing: 13/13", out.getvalue())
        self.assertIn("1300 input + 130 output tokens", out.getvalue())

    def test_blocked_builtins_and_schema_refs_score_zero(self):
        secret = Path(self.tmp.name, "secret.json")
        secret.write_text('{"type": "string"}', encoding="utf-8")
        schema = '\n# METADATA\n# schemas:\n#   - input: {"$ref": "%s"}\nleak if input.a.b == 1\n'
        hostile = {
            "http.send": '\nx := http.send({"method": "get", "url": "http://127.0.0.1:9/"})\n',
            "opa.runtime": "\nx := opa.runtime()\n",
            "time.now_ns": "\nx := time.now_ns()\n",
            "print": '\nx if print("hi")\n',
            "local schema": schema % secret.as_uri(),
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

    def test_refusal_is_an_error_its_tokens_count_and_there_is_no_fallback(self):
        calls = []

        def create(**kwargs):
            calls.append(kwargs)
            return types.SimpleNamespace(
                stop_reason="refusal" if kwargs["model"] == MODEL else "end_turn",
                usage=types.SimpleNamespace(input_tokens=700, output_tokens=70),
                content=[types.SimpleNamespace(type="text", text='{"policy": "package wiz"}')],
            )

        client = types.SimpleNamespace(messages=types.SimpleNamespace(create=create))
        fake = types.SimpleNamespace(Anthropic=lambda **_: client)
        with mock.patch.dict(sys.modules, {"anthropic": fake}):
            result = dr.attempt(EBS, self.plan, MODEL, dr.ask_claude, self.caps)
            self.assertEqual(dr.ask_claude("s", "u", "claude-opus-5-5"), ("package wiz", (700, 70)))
        self.assertIn("refusal", result.error)
        self.assertEqual((result.usage, result.passed, result.problem), ((700, 70), set(), ""))
        for call in calls:
            self.assertFalse({"betas", "fallbacks", "thinking"} & call.keys())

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
            return self.policy, (1, 1)

        with self.assertRaises(dr.SetupError), redirect_stdout(io.StringIO()):
            dr.draft_rule(EBS, MODEL, ask)
        self.assertEqual(self.target.read_text(encoding="utf-8"), "mine\n")

    def test_writes_nothing_when_a_behavior_test_fails(self):
        code, out = self.draft('package wiz\n\nresult := "pass"\n')
        self.assertEqual(code, 1)
        self.assertFalse(self.target.exists())
        self.assertIn("test_absent_fails", out)
        self.assertIn('result := "pass"', out)

    def test_writes_nothing_when_not_clean(self):
        unused = self.policy.replace("\ndefault result", '\nhelper(unused) := "x"\n\ndefault result', 1)
        code, out = self.draft(unused)
        self.assertEqual(code, 1, out)
        self.assertIn("not clean", out)
        self.assertFalse(self.target.exists())

    def test_never_overwrites(self):
        self.target.write_text("mine\n", encoding="utf-8")
        with self.assertRaises(dr.SetupError):
            self.draft(self.policy)
        self.assertEqual(self.target.read_text(encoding="utf-8"), "mine\n")
        self.assertEqual(dr.main(["draft", "no-such-rule"]), 2)


if __name__ == "__main__":
    unittest.main()

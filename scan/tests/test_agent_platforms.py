"""n8n workflow exports (TA-N8N-*) and AWS Bedrock Agents / AgentCore templates (TA-AWS-*, TA-SEC-007)."""

import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from traxagent import discover, engine  # noqa: E402


def ids(files):
    d = tempfile.mkdtemp()
    for rel, text in files.items():
        p = os.path.join(d, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w", encoding="utf-8") as f:
            f.write(text if isinstance(text, str) else json.dumps(text))
    return [f.rule_id for f in engine.run(discover.discover(d, include_global=False), engine.load_rules(feed=False))]


def wf(*nodes):
    return {"name": "w", "nodes": [{"name": n, "type": t, "parameters": p} for n, t, p in nodes], "connections": {}}


HOOK = ("Hook", "n8n-nodes-base.webhook", {"path": "go"})
SHELL = ("Run", "n8n-nodes-base.executeCommand", {"command": "ls"})


class N8n(unittest.TestCase):
    def test_execute_command(self):
        self.assertIn("TA-N8N-001", ids({"flow.json": wf(SHELL)}))

    def test_open_webhook_reaching_shell(self):
        self.assertIn("TA-N8N-002", ids({"flow.json": wf(HOOK, SHELL)}))

    def test_open_webhook_alone_is_normal(self):
        self.assertNotIn("TA-N8N-002", ids({"flow.json": wf(HOOK, ("Set", "n8n-nodes-base.set", {}))}))

    def test_authenticated_webhook(self):
        h = ("Hook", "n8n-nodes-base.webhook", {"path": "go", "authentication": "headerAuth"})
        self.assertNotIn("TA-N8N-002", ids({"flow.json": wf(h, SHELL)}))

    def test_typed_auth_header(self):
        http = ("Call", "n8n-nodes-base.httpRequest", {"headerParameters": {"parameters": [{"name": "Authorization", "value": "Bearer abcdefghijklmnop1234"}]}})
        self.assertIn("TA-N8N-003", ids({"flow.json": wf(http)}))

    def test_expression_header_is_fine(self):
        http = ("Call", "n8n-nodes-base.httpRequest", {"headerParameters": {"parameters": [{"name": "Authorization", "value": "={{ $env.TOKEN }}"}]}})
        self.assertNotIn("TA-N8N-003", ids({"flow.json": wf(http)}))

    def test_key_in_workflow(self):
        code = ("Code", "n8n-nodes-base.code", {"jsCode": "const k='sk-ant-api03-abcdefghijklmnop';"})
        self.assertIn("TA-SEC-001", ids({"flow.json": wf(code)}))

    def test_plain_json_with_nodes_is_not_n8n(self):
        self.assertEqual(ids({"graph.json": {"nodes": [{"id": 1}], "edges": []}}), [])


def cfn(**resources):
    return {"Resources": {k: {"Type": t, "Properties": p} for k, (t, p) in resources.items()}}


AGENT = ("AWS::Bedrock::Agent", {"AgentName": "a", "FoundationModel": "m"})
ROLE_ALL = ("AWS::IAM::Role", {"Policies": [{"PolicyName": "p", "PolicyDocument": {"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}}]})
ROLE_NARROW = ("AWS::IAM::Role", {"Policies": [{"PolicyName": "p", "PolicyDocument": {"Statement": [
    {"Effect": "Allow", "Action": ["bedrock:InvokeModel"], "Resource": "arn:aws:bedrock:us-east-1::foundation-model/x"}]}}]})


class Aws(unittest.TestCase):
    def test_wildcard_role_next_to_agent(self):
        self.assertIn("TA-AWS-001", ids({"t.json": cfn(Agent=AGENT, Role=ROLE_ALL)}))

    def test_narrow_role(self):
        self.assertNotIn("TA-AWS-001", ids({"t.json": cfn(Agent=AGENT, Role=ROLE_NARROW)}))

    def test_wildcard_role_without_agent_is_not_ours(self):
        self.assertNotIn("TA-AWS-001", ids({"t.json": cfn(Role=ROLE_ALL, Kb=("AWS::Bedrock::KnowledgeBase", {}))}))

    def test_no_guardrail(self):
        self.assertIn("TA-AWS-002", ids({"t.json": cfn(Agent=AGENT)}))

    def test_guardrail_present(self):
        a = ("AWS::Bedrock::Agent", {"GuardrailConfiguration": {"GuardrailIdentifier": "g", "GuardrailVersion": "1"}})
        self.assertNotIn("TA-AWS-002", ids({"t.json": cfn(Agent=a)}))

    def test_code_interpreter(self):
        a = ("AWS::Bedrock::Agent", {"ActionGroups": [{"ActionGroupName": "c", "ParentActionGroupSignature": "AMAZON.CodeInterpreter", "ActionGroupState": "ENABLED"}]})
        self.assertIn("TA-AWS-003", ids({"t.json": cfn(Agent=a)}))

    def test_yaml_with_cloudformation_tags(self):
        text = ("Resources:\n  Agent:\n    Type: AWS::Bedrock::Agent\n    Properties:\n      AgentName: !Sub '${AWS::StackName}-a'\n"
                "      AgentResourceRoleArn: !GetAtt Role.Arn\n")
        self.assertIn("TA-AWS-002", ids({"template.yaml": text}))

    def test_agentcore_open_jwt(self):
        rt = ("AWS::BedrockAgentCore::Runtime", {"AuthorizerConfiguration": {"CustomJWTAuthorizer": {"DiscoveryUrl": "https://idp/.well-known/openid-configuration"}}})
        self.assertIn("TA-AWS-004", ids({"t.json": cfn(Rt=rt)}))

    def test_agentcore_jwt_with_client(self):
        rt = ("AWS::BedrockAgentCore::Runtime", {"AuthorizerConfiguration": {"CustomJWTAuthorizer": {"DiscoveryUrl": "u", "AllowedClients": ["app"]}}})
        self.assertNotIn("TA-AWS-004", ids({"t.json": cfn(Rt=rt)}))

    def test_agentcore_default_iam_auth_is_fine(self):
        rt = ("AWS::BedrockAgentCore::Runtime", {"AgentRuntimeName": "r"})
        self.assertNotIn("TA-AWS-004", ids({"t.json": cfn(Rt=rt)}))

    def test_starter_toolkit_config(self):
        text = "agents:\n  my_agent:\n    authorizer_configuration:\n      customJWTAuthorizer:\n        discoveryUrl: https://idp/x\n"
        self.assertIn("TA-AWS-004", ids({".bedrock_agentcore.yaml": text}))

    def test_env_secret(self):
        rt = ("AWS::BedrockAgentCore::Runtime", {"EnvironmentVariables": {"DB_PASSWORD": "hunter2hunter2hunter2", "REGION": "us-east-1"}})
        found = ids({"t.json": cfn(Rt=rt)})
        self.assertEqual(found.count("TA-SEC-007"), 1)

    def test_env_reference_is_fine(self):
        rt = ("AWS::BedrockAgentCore::Runtime", {"EnvironmentVariables": {"DB_PASSWORD": "{{resolve:secretsmanager:db:SecretString:password}}"}})
        self.assertNotIn("TA-SEC-007", ids({"t.json": cfn(Rt=rt)}))


if __name__ == "__main__":
    unittest.main()


TF_AGENT = 'resource "aws_bedrockagent_agent" "a" {\n  agent_name = "a"\n  foundation_model = "m"\n}\n'
TF_ROLE_ALL = '''resource "aws_iam_role_policy" "p" {
  name   = "p"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }]
  })
}
'''
TF_ROLE_NARROW = '''data "aws_iam_policy_document" "d" {
  statement {
    effect    = "Allow"
    actions   = ["bedrock:InvokeModel"]
    resources = ["arn:aws:bedrock:us-east-1::foundation-model/x"]
  }
}
'''


class Terraform(unittest.TestCase):
    def test_no_guardrail(self):
        self.assertIn("TA-AWS-002", ids({"main.tf": TF_AGENT}))

    def test_guardrail_block(self):
        tf = TF_AGENT.replace('foundation_model = "m"', 'foundation_model = "m"\n  guardrail_configuration {\n    guardrail_identifier = "g"\n  }')
        self.assertNotIn("TA-AWS-002", ids({"main.tf": tf}))

    def test_wildcard_policy_jsonencode(self):
        self.assertIn("TA-AWS-001", ids({"main.tf": TF_AGENT + TF_ROLE_ALL}))

    def test_wildcard_policy_document(self):
        doc = TF_ROLE_NARROW.replace('["bedrock:InvokeModel"]', '["*"]').replace('["arn:aws:bedrock:us-east-1::foundation-model/x"]', '["*"]')
        self.assertIn("TA-AWS-001", ids({"main.tf": TF_AGENT + doc}))

    def test_narrow_policy(self):
        self.assertNotIn("TA-AWS-001", ids({"main.tf": TF_AGENT + TF_ROLE_NARROW}))

    def test_deny_wildcard_is_fine(self):
        deny = TF_ROLE_ALL.replace('Effect = "Allow"', 'Effect = "Deny"')
        self.assertNotIn("TA-AWS-001", ids({"main.tf": TF_AGENT + deny}))

    def test_code_interpreter(self):
        ag = 'resource "aws_bedrockagent_agent_action_group" "c" {\n  parent_action_group_signature = "AMAZON.CodeInterpreter"\n  action_group_state = "ENABLED"\n}\n'
        self.assertIn("TA-AWS-003", ids({"main.tf": ag}))

    def test_agentcore_open_jwt(self):
        rt = 'resource "aws_bedrockagentcore_agent_runtime" "r" {\n  authorizer_configuration {\n    custom_jwt_authorizer {\n      discovery_url = "https://idp/x"\n    }\n  }\n}\n'
        self.assertIn("TA-AWS-004", ids({"main.tf": rt}))
        self.assertNotIn("TA-AWS-004", ids({"main.tf": rt.replace('discovery_url = "https://idp/x"', 'discovery_url = "u"\n      allowed_clients = ["app"]')}))

    def test_env_secret(self):
        rt = 'resource "aws_bedrockagentcore_agent_runtime" "r" {\n  environment_variables = {\n    DB_PASSWORD = "hunter2hunter2hunter2"\n    REGION = "us-east-1"\n  }\n}\n'
        self.assertEqual(ids({"main.tf": rt}).count("TA-SEC-007"), 1)
        self.assertNotIn("TA-SEC-007", ids({"main.tf": rt.replace('"hunter2hunter2hunter2"', "var.db_password")}))

    def test_unrelated_terraform_ignored(self):
        self.assertEqual(ids({"main.tf": 'resource "aws_s3_bucket" "b" {\n  bucket = "x"\n}\n'}), [])


class LiveN8n(unittest.TestCase):
    """--n8n-url against a small fake n8n on localhost."""

    def serve(self, pages, status=200):
        import http.server
        import threading
        seen = []

        class H(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                seen.append((self.path, self.headers.get("X-N8N-API-KEY")))
                if status != 200:
                    self.send_response(status)
                    self.end_headers()
                    return
                n = 1 if "cursor=p2" in self.path else 0
                body = json.dumps({"data": pages[n], "nextCursor": "p2" if n == 0 and len(pages) > 1 else None}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *a):
                pass

        srv = http.server.HTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.shutdown)
        return f"http://127.0.0.1:{srv.server_address[1]}", seen

    def test_reads_pages_and_flags(self):
        from traxagent import n8n_live
        w1 = {"id": "1", "name": "Shell flow", "nodes": [{"name": "Run", "type": "n8n-nodes-base.executeCommand", "parameters": {}}]}
        w2 = {"id": "2", "name": "Clean", "nodes": [{"name": "Set", "type": "n8n-nodes-base.set", "parameters": {}}]}
        url, seen = self.serve([[w1], [w2]])
        cfgs = n8n_live.fetch(url, "k123")
        self.assertEqual(len(cfgs), 2)
        self.assertEqual({k for _, k in seen}, {"k123"})
        self.assertTrue(all(p.startswith("/api/v1/workflows") for p, _ in seen))
        found = [f.rule_id for f in engine.run(cfgs, engine.load_rules(feed=False))]
        self.assertEqual(found, ["TA-N8N-001"])

    def test_bad_key(self):
        from traxagent import n8n_live
        url, _ = self.serve([[]], status=401)
        with self.assertRaises(ValueError) as e:
            n8n_live.fetch(url, "nope")
        self.assertIn("refused the API key", str(e.exception))

    def test_needs_key_and_https(self):
        from traxagent import n8n_live
        with self.assertRaises(ValueError):
            n8n_live.fetch("https://n8n.example.com", "")
        with self.assertRaises(ValueError):
            n8n_live.fetch("http://n8n.example.com", "k")


class Targets(unittest.TestCase):
    def test_argv_and_due(self):
        import tempfile
        from traxagent import targets
        n = {"id": 3, "name": "n", "kind": "n8n", "location": "https://n.example.com", "days": 1}
        self.assertEqual(targets.argv(n), ["connect", "--n8n-url", "https://n.example.com", "--n8n-only", "--yes", "--source", "n"])
        f = {"id": 4, "name": "f", "kind": "folder", "location": "/tmp/x", "days": 7}
        self.assertEqual(targets.argv(f)[:2], ["connect", "/tmp/x"])
        with tempfile.TemporaryDirectory() as d:
            self.assertTrue(targets.due(n, dir=d))
            targets.mark(n, dir=d)
            self.assertFalse(targets.due(n, dir=d))
            self.assertTrue(targets.due(n, force=True, dir=d))
            self.assertTrue(targets.due(n, now=__import__("time").time() + 86400, dir=d))

    def test_github_target(self):
        import os
        from unittest import mock
        from traxagent import targets
        for ok in ("acme/app", "github.com/acme/app", "https://github.com/acme/app.git", "https://www.github.com/acme/app/"):
            self.assertEqual(targets.github_slug(ok), "acme/app")
        for bad in ("", "acme", "https://evil.com/acme/app", "../x", "a/b/c", "acme/..", "-c core.x=y/app;rm"):
            self.assertIsNone(targets.github_slug(bad))
        t = {"id": 9, "name": "app", "kind": "github", "location": "https://github.com/acme/app", "days": 1}
        self.assertEqual(targets.argv(t)[:2], ["connect", os.path.join(targets.REPOS, "acme__app")])
        calls = []
        def fake(cmd, **kw):
            calls.append((cmd, kw["env"]))
            return mock.Mock(returncode=0)
        with mock.patch.dict(os.environ, {"GITHUB_TOKEN": "tok123"}), mock.patch.object(targets, "REPOS", "/tmp/_trax_repos_test"):
            self.assertIsNone(targets.sync(t, run=fake))
        cmd, env = calls[0]
        self.assertIn("clone", cmd)
        self.assertNotIn("tok123", " ".join(cmd))        # the token never appears on the command line
        self.assertEqual(env["GIT_CONFIG_COUNT"], "1")
        self.assertIn("core.hooksPath=/dev/null", cmd)
        self.assertIn("couldn't copy", targets.sync(t, run=lambda *a, **k: mock.Mock(returncode=128)))
        def nogit(*a, **k):
            raise FileNotFoundError
        self.assertIn("git isn't installed", targets.sync(t, run=nogit))

    def test_run_due_skips_missing_folder_and_marks_done(self):
        import tempfile
        from unittest import mock
        from traxagent import targets
        ts = [{"id": 1, "name": "gone", "kind": "folder", "location": "/no/such/dir", "days": 1},
              {"id": 2, "name": "live", "kind": "n8n", "location": "https://n.example.com", "days": 1}]
        said, ran = [], []
        with tempfile.TemporaryDirectory() as d, mock.patch.object(targets, "fetch", return_value=ts), mock.patch.object(targets, "DIR", d):
            n = targets.run_due(lambda a: ran.append(a) or 0, out=said.append)
            self.assertEqual(n, 1)
            self.assertEqual(len(ran), 1)
            self.assertTrue(any("isn't on this computer" in s for s in said))
            self.assertEqual(targets.run_due(lambda a: ran.append(a) or 0, out=said.append), 0)   # not due again today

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

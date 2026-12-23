"""Agent code rules: fire on risky lines in files that use an agent framework, quiet on safe code and on non-agent files."""

import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from traxagent import discover, engine  # noqa: E402

KEY = "sk-ant-api03-" + "Q" * 40   # built at runtime so nothing key-shaped is committed

BAD = f'''from langchain_community.agent_toolkits import FileManagementToolkit
from langchain_experimental.tools import PythonREPLTool
import os, subprocess
def run(cmd):
    os.system(cmd)
    subprocess.run(cmd, shell=True)
    return eval(cmd)
tools = [PythonREPLTool(), *FileManagementToolkit().get_tools()]
agent = create_agent(allow_dangerous_code=True)
client = Anthropic(api_key="{KEY}")
'''
BAD_JS = '''import { tool } from "ai";
import { execSync } from "child_process";
export const sh = tool({ execute: async ({ cmd }) => execSync(cmd).toString() });
'''
GOOD = '''from langchain_community.agent_toolkits import FileManagementToolkit
import os, subprocess
# os.system(cmd)  commented out is fine
def run():
    subprocess.run(["git", "status"])
tools = FileManagementToolkit(root_dir="./workspace").get_tools()
client_key = os.environ["ANTHROPIC_API_KEY"]
'''
PLAIN = "import os\nos.system(cmd)\nx = eval(s)\n"   # no agent framework: not this scanner's business


def scan(files):
    with tempfile.TemporaryDirectory() as d:
        for name, text in files.items():
            os.makedirs(os.path.dirname(os.path.join(d, name)), exist_ok=True)
            with open(os.path.join(d, name), "w") as f:
                f.write(text)
        configs = discover.discover(d, include_global=False)
        rules = [r for r in engine.load_rules(feed=False) if r.get("category") == "code"]
        return engine.run(configs, rules)


class CodeRules(unittest.TestCase):
    def test_bad_python_fires_every_rule(self):
        ids = {f.rule_id for f in scan({"agent.py": BAD})}
        self.assertEqual(ids, {"TA-CODE-001", "TA-CODE-002", "TA-CODE-003", "TA-CODE-004", "TA-CODE-005"})

    def test_bad_js_shell(self):
        self.assertIn("TA-CODE-001", {f.rule_id for f in scan({"tool.ts": BAD_JS})})

    def test_safe_code_is_quiet(self):
        self.assertEqual(scan({"agent.py": GOOD}), [])

    def test_non_agent_file_is_quiet(self):
        self.assertEqual(scan({"util.py": PLAIN}), [])

    def test_key_value_never_in_output(self):
        for f in scan({"agent.py": BAD}):
            self.assertNotIn(KEY, f.message + f.fix + str(f.to_dict()))

    def test_config_rules_skip_source(self):
        rules = [r for r in engine.load_rules(feed=False) if r["id"] == "TA-SEC-001"]
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "a.py"), "w") as f:
                f.write(f'key = "{KEY}"\n')
            self.assertEqual(engine.run(discover.discover(d, include_global=False), rules), [])



class FalseAlarms(unittest.TestCase):
    def test_test_files_and_example_text_are_quiet_but_keys_are_not(self):
        example = 'from anthropic import Anthropic\nDEMO = "subprocess.run(cmd, shell=True)"\nPAGE = """\nos.system(cmd)\n"""\n'
        js = 'import OpenAI from "openai";\nconst why = "runs eval(x) on input";\n'
        self.assertEqual(scan({"demo.py": example, "page.ts": js, "tests/test_a.py": BAD_TEST, "a.spec.ts": BAD_JS}), [])
        ids = [x.rule_id for x in scan({"tests/test_k.py": f'from anthropic import Anthropic\nc = Anthropic(api_key="{KEY}")\n'})]
        self.assertEqual(ids, ["TA-CODE-005"])


BAD_TEST = "from anthropic import Anthropic\nimport os\nos.system(cmd)\n"


if __name__ == "__main__":
    unittest.main()

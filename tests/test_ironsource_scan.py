"""Unit tests for IronSource Scan (rules, scanner, CLI, SARIF, and stdio MCP server)."""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from ironsource_scan import (
    RULES,
    format_markdown,
    format_sarif,
    format_text,
    scan_directory,
    scan_single_file,
)
from ironsource_scan.mcp_server import handle_message


class TestIronSourceScan(unittest.TestCase):
    def test_clean_repo_scores_100(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "package.json").write_text(json.dumps({"dependencies": {"next": "15.0.0", "@supabase/supabase-js": "2.0.0"}}))
            (root / "supabase" / "migrations").mkdir(parents=True)
            (root / "supabase" / "migrations" / "001.sql").write_text(
                "CREATE TABLE public.notes (id uuid primary key, user_id uuid);\n"
                "ALTER TABLE public.notes ENABLE ROW LEVEL SECURITY;\n"
                "CREATE POLICY own_notes ON public.notes FOR ALL USING (auth.uid() = user_id) WITH CHECK (auth.uid() = user_id);\n"
            )
            (root / "app" / "api" / "notes").mkdir(parents=True)
            (root / "app" / "api" / "notes" / "route.ts").write_text(
                "import { z } from 'zod';\n"
                "export async function POST(req: Request) {\n"
                "  const { data: { user } } = await supabase.auth.getUser();\n"
                "  if (!user) return Response.json({ error: 'no' }, { status: 401 });\n"
                "  const body = z.object({ title: z.string() }).safeParse(await req.json());\n"
                "  return Response.json({ ok: true, body });\n"
                "}\n"
            )
            res = scan_directory(root)
            self.assertEqual(res["score"], 100)
            self.assertEqual(res["grade"], "A")
            self.assertEqual(res["findings"], [])
            self.assertIn("nextjs", res["stacks"])
            self.assertIn("supabase", res["stacks"])

    def test_vulnerable_repo_catches_all_key_rules_without_emitting_secret(self):
        fake_secret = "sk_" + "live_" + "1234567890abcdefghij1234"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".env").write_text("DATABASE_URL=postgres://secret\n")
            (root / "migrations").mkdir()
            (root / "migrations" / "init.sql").write_text(
                "CREATE TABLE public.orders (id uuid primary key);\n"
            )
            (root / "app" / "api" / "webhooks" / "stripe").mkdir(parents=True)
            (root / "app" / "api" / "webhooks" / "stripe" / "route.ts").write_text(
                "export async function POST(req: Request) {\n"
                "  const event = await req.json();\n"
                "  if (event.type === 'checkout.session.completed') console.log(event);\n"
                "  return Response.json({ ok: true });\n"
                "}\n"
            )
            (root / "src").mkdir()
            (root / "src" / "ai.ts").write_text(
                f"const k = '{fake_secret}';\n"
                "const out = await openai.chat.completions.create({ model: 'gpt-4o', messages: [] });\n"
                "headers.set('Access-Control-Allow-Origin', '*');\n"
            )

            res = scan_directory(root)
            codes = set(res["finding_codes"])
            self.assertIn("committed_env_file", codes)
            self.assertIn("supabase_missing_rls", codes)
            self.assertIn("unverified_stripe_webhook", codes)
            self.assertIn("unauth_api_routes", codes)
            self.assertIn("missing_input_validation", codes)
            self.assertIn("client_exposed_secret_pattern", codes)
            self.assertIn("unbounded_llm_calls", codes)
            self.assertIn("open_cors_wildcard", codes)
            self.assertTrue(res["has_live_secret"])
            self.assertEqual(res["grade"], "F")

            # Guarantee raw secret is NEVER emitted in any formatter
            serialized = json.dumps(res) + format_text(res) + format_markdown(res) + json.dumps(format_sarif(res))
            self.assertNotIn(fake_secret, serialized)

    def test_single_file_scan_and_sarif(self):
        with tempfile.TemporaryDirectory() as tmp:
            f = Path(tmp) / "policy.sql"
            f.write_text("CREATE POLICY bad ON public.t FOR INSERT USING (true) WITH CHECK (true);\n")
            res = scan_single_file(f)
            self.assertIn("supabase_permissive_rls", res["finding_codes"])
            sarif = format_sarif(res)
            self.assertEqual(sarif["version"], "2.1.0")
            self.assertEqual(len(sarif["runs"][0]["results"]), 1)

    def test_cli_fail_on_exit_code(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / ".env").write_text("KEY=1\n")
            p = subprocess.run(
                [sys.executable, "-m", "ironsource_scan.cli", "scan", tmp, "--format", "json", "--fail-on", "critical"],
                text=True,
                capture_output=True,
            )
            self.assertEqual(p.returncode, 2)
            data = json.loads(p.stdout)
            self.assertIn("committed_env_file", data["finding_codes"])

    def test_mcp_protocol_handlers(self):
        init_resp = handle_message({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05"}})
        self.assertEqual(init_resp["result"]["serverInfo"]["name"], "ironsource-scan")

        list_resp = handle_message({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        tool_names = [t["name"] for t in list_resp["result"]["tools"]]
        self.assertEqual(tool_names, ["scan_repo", "scan_file", "list_rules"])

        rules_resp = handle_message({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "list_rules", "arguments": {}}})
        parsed_rules = json.loads(rules_resp["result"]["content"][0]["text"])
        self.assertEqual(len(parsed_rules), len(RULES))

        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "x.ts").write_text("export const ok = 1;\n")
            scan_resp = handle_message({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {"name": "scan_repo", "arguments": {"path": tmp}},
            })
            self.assertFalse(scan_resp["result"]["isError"])
            payload = json.loads(scan_resp["result"]["content"][0]["text"])
            self.assertEqual(payload["score"], 100)


if __name__ == "__main__":
    unittest.main()

"""Unit tests for IronSource Scan v0.2.0 (multi-stack rules, logic bugs, line numbers, ignores, SARIF, MCP)."""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from ironsource_scan import (
    RULES,
    extract_attack_surface,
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

    def test_comment_stripping_and_exact_line_numbers(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "app" / "api" / "webhooks" / "stripe").mkdir(parents=True)
            # Comment mentions constructEvent & getUser — MUST NOT bypass rules!
            (root / "app" / "api" / "webhooks" / "stripe" / "route.ts").write_text(
                "// TODO: add getUser() and stripe.webhooks.constructEvent later\n"
                "import Stripe from 'stripe';\n"
                "export async function POST(req: Request) {\n"
                "  const event = await req.json();\n"
                "  if (event.type === 'checkout.session.completed') {\n"
                "    await db.credits.insert({ amount: 100 });\n"
                "  }\n"
                "  return Response.json({ ok: true });\n"
                "}\n"
            )
            res = scan_directory(root)
            by_code = {f["code"]: f for f in res["findings"]}
            self.assertIn("unverified_stripe_webhook", by_code)
            self.assertIn("unauth_api_routes", by_code)
            self.assertIn("logic_non_idempotent_webhook", by_code)
            # export async function POST is on line 3
            self.assertEqual(by_code["unauth_api_routes"]["locations"][0]["line"], 3)

            sarif = format_sarif(res)
            start_lines = [r["locations"][0]["physicalLocation"]["region"]["startLine"] for r in sarif["runs"][0]["results"]]
            self.assertIn(3, start_lines)

    def test_inline_ignore_and_ironsourceignore_and_middleware(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".ironsourceignore").write_text("app/api/public/*\n")
            (root / "middleware.ts").write_text(
                "export async function middleware(req: Request) {\n"
                "  const user = await getSession(req);\n"
                "  if (!user && req.url.includes('/api/')) return new Response('no', { status: 401 });\n"
                "}\n"
            )
            (root / "app" / "api" / "public").mkdir(parents=True)
            (root / "app" / "api" / "public" / "route.ts").write_text(
                "export async function POST(req: Request) { return Response.json(await req.json()); }\n"
            )
            (root / "app" / "api" / "ping").mkdir(parents=True)
            (root / "app" / "api" / "ping" / "route.ts").write_text(
                "export async function POST() {\n"
                "  headers.set('Access-Control-Allow-Origin', '*'); // ironsource-ignore IS010\n"
                "  return Response.json({ ok: true });\n"
                "}\n"
            )
            res = scan_directory(root)
            self.assertTrue(res["middleware_api_auth_detected"])
            self.assertEqual(res["findings"], [])

    def test_multi_stack_rules_server_actions_django_fastapi_firebase_rails_docker(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "actions.ts").write_text(
                "'use server';\n"
                "export async function nuke(id: string) {\n"
                "  await db.projects.delete({ where: { id } });\n"
                "}\n"
            )
            (root / "myproj").mkdir()
            (root / "myproj" / "settings.py").write_text(
                "DEBUG = True\nALLOWED_HOSTS = ['*']\n"
            )
            (root / "api.py").write_text(
                "from fastapi import FastAPI\n"
                "app = FastAPI()\n"
                "app.add_middleware(CORSMiddleware, allow_origins=['*'], allow_credentials=True)\n"
            )
            (root / "firestore.rules").write_text(
                "rules_version = '2';\nservice cloud.firestore {\n  match /{document=**} { allow read, write: if true; }\n}\n"
            )
            (root / "app_controller.rb").write_text(
                "class UsersController < ApplicationController\n  def create; User.create(params.permit!); end\nend\n"
            )
            (root / "docker-compose.yml").write_text(
                "services:\n  db:\n    ports:\n      - '0.0.0.0:5432:5432'\n"
            )
            res = scan_directory(root)
            codes = set(res["finding_codes"])
            self.assertIn("nextjs_unauth_server_action", codes)
            self.assertIn("django_insecure_settings", codes)
            self.assertIn("fastapi_flask_insecure_config", codes)
            self.assertIn("firebase_permissive_rules", codes)
            self.assertIn("rails_laravel_mass_assignment", codes)
            self.assertIn("docker_insecure_config", codes)

    def test_tier1_logic_bugs_and_tier2_attack_surface_without_secret_leak(self):
        fake_secret = "sk_" + "live_" + "1234567890abcdefghij1234"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "app" / "api" / "checkout").mkdir(parents=True)
            (root / "app" / "api" / "checkout" / "route.ts").write_text(
                f"const k = '{fake_secret}';\n"
                "export async function POST(req: Request) {\n"
                "  const { data: { user } } = await supabase.auth.getUser();\n"
                "  const body = await req.json();\n"
                "  await stripe.paymentIntents.create({ amount: body.amount, currency: 'usd' });\n"
                "  if (user.credits >= 10) {\n"
                "    await db.from('users').update({ credits: user.credits - 10 }).eq('id', user.id);\n"
                "  }\n"
                "  return Response.json({ ok: true });\n"
                "}\n"
            )
            (root / "app" / "api" / "invoices" / "[id]").mkdir(parents=True)
            (root / "app" / "api" / "invoices" / "[id]" / "route.ts").write_text(
                "export async function DELETE(req: Request, { params }: any) {\n"
                "  const { data: { user } } = await supabase.auth.getUser();\n"
                "  if (!user) return Response.json({ error: 'no' }, { status: 401 });\n"
                "  await supabase.from('invoices').delete().eq('id', params.id);\n"
                "  await supabase.from('profiles').update(await req.json());\n"
                "  return Response.json({ ok: true });\n"
                "}\n"
            )
            res = scan_directory(root)
            codes = set(res["finding_codes"])
            self.assertIn("logic_client_trusted_price", codes)
            self.assertIn("logic_non_atomic_balance_update", codes)
            self.assertIn("logic_idor_missing_owner_filter", codes)
            self.assertIn("logic_mass_assignment", codes)
            self.assertIn("client_exposed_secret_pattern", codes)

            # Tier 2 Attack Surface extraction scrubs secrets and extracts billing + mutating routes
            surface = extract_attack_surface(root)
            self.assertGreaterEqual(len(surface["attack_surface_files"]), 2)
            self.assertGreaterEqual(len(surface["logic_audit_checklist"]), 5)

            serialized = (
                json.dumps(res)
                + format_text(res)
                + format_markdown(res)
                + json.dumps(format_sarif(res))
                + json.dumps(surface)
            )
            self.assertNotIn(fake_secret, serialized)

    def test_cli_and_mcp_tools_and_prompts(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / ".env").write_text("KEY=1\n")
            p = subprocess.run(
                [sys.executable, "-m", "ironsource_scan.cli", "scan", tmp, "--format", "json", "--fail-on", "critical"],
                text=True,
                capture_output=True,
            )
            self.assertEqual(p.returncode, 2)

            init_resp = handle_message({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05"}})
            self.assertEqual(init_resp["result"]["serverInfo"]["version"], "0.3.0")

            list_resp = handle_message({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
            tool_names = [t["name"] for t in list_resp["result"]["tools"]]
            self.assertEqual(tool_names, ["scan_repo", "scan_file", "extract_attack_surface", "list_rules"])

            prompts_resp = handle_message({"jsonrpc": "2.0", "id": 3, "method": "prompts/list"})
            self.assertEqual(prompts_resp["result"]["prompts"][0]["name"], "audit_before_launch")

            pget = handle_message({"jsonrpc": "2.0", "id": 4, "method": "prompts/get", "params": {"name": "audit_before_launch", "arguments": {"path": tmp}}})
            self.assertIn("extract_attack_surface", pget["result"]["messages"][0]["content"]["text"])

            surf_resp = handle_message({"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "extract_attack_surface", "arguments": {"path": tmp}}})
            self.assertFalse(surf_resp["result"]["isError"])
            self.assertEqual(len(RULES), 24)

    def test_ai_code_security_rules_is025_to_is027(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "admin.ts").write_text(
                "export function isAdmin(user: any) { return user.user_metadata.role === 'admin'; }\n"
                "export async function chat(req: any) {\n"
                "  return openai.chat.completions.create({ model: 'gpt-4o', max_tokens: 200, messages: [{ role: 'system', content: 'You are a bot. ' + req.body.message }] });\n"
                "}\n"
            )
            (root / "bucket.sql").write_text(
                "INSERT INTO storage.buckets (id, name, public) VALUES ('docs', 'docs', true);\n"
            )
            res = scan_directory(root)
            codes = set(res["finding_codes"])
            self.assertIn("supabase_user_metadata_authz", codes)
            self.assertIn("llm_prompt_injection_sink", codes)
            self.assertIn("supabase_public_storage_bucket", codes)

    def test_single_file_scan(self):
        with tempfile.TemporaryDirectory() as tmp:
            f = Path(tmp) / "policy.sql"
            f.write_text("-- header\nCREATE POLICY bad ON public.t FOR INSERT USING (true) WITH CHECK (true);\n")
            res = scan_single_file(f)
            self.assertIn("supabase_permissive_rls", res["finding_codes"])
            self.assertEqual(res["findings"][0]["locations"][0]["line"], 2)


if __name__ == "__main__":
    unittest.main()

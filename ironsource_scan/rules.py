"""Static security rules targeting common AI-built / vibe-coded MVP failure modes.
# ironsource-ignore-file (contains sanitized example patterns for rule definitions)
"""
import re

SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1}
SEVERITY_PENALTY = {"Critical": 25, "High": 15, "Medium": 8, "Low": 3}

# Live-looking secret patterns (ONLY detected as booleans/line numbers; raw token is NEVER emitted)
LIVE_SECRET_PATTERNS = [
    re.compile(r"\bsk-(?:proj-|live-)?[A-Za-z0-9_\-]{24,}\b"),
    re.compile(r"\bsk_live_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bghp_[A-Za-z0-9]{30,}\b"),
    re.compile(r"\bgho_[A-Za-z0-9]{30,}\b"),
    re.compile(r"\bAIzaSy[A-Za-z0-9_\-]{30,}\b"),
    re.compile(r"\bsb_secret_[A-Za-z0-9_\-]{20,}\b"),
]

CLIENT_SECRET_ENV_RE = re.compile(
    r"\b(?:NEXT_PUBLIC|VITE|REACT_APP)_[A-Z0-9_]*(?:SECRET|SERVICE_ROLE|PRIVATE_KEY|OPENAI_API_KEY|ANTHROPIC_API_KEY|STRIPE_SECRET)\b"
)
CREATE_TABLE_RE = re.compile(r"CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?([a-zA-Z0-9_.\"`]+)", re.I)
ENABLE_RLS_RE = re.compile(r"ENABLE\s+ROW\s+LEVEL\s+SECURITY", re.I)
PERMISSIVE_RLS_RE = re.compile(
    r"CREATE\s+POLICY\b[\s\S]{0,220}?\bFOR\s+(?:ALL|INSERT|UPDATE|DELETE)\b[\s\S]{0,220}?(?:USING|WITH\s+CHECK)\s*\(\s*true\s*\)",
    re.I,
)
API_MUTATION_RE = re.compile(
    r"export\s+async\s+function\s+(POST|PUT|PATCH|DELETE)\b|req\.method\s*===?\s*['\"](POST|PUT|PATCH|DELETE)['\"]"
)
AUTH_CHECK_RE = re.compile(
    r"\b(getUser|getSession|getServerSession|currentUser|auth\s*\(|requireAuth|verifyToken|verifyJwt|jwt\.verify|constructEvent|x-webhook-secret|authorization|headers\.get\s*\(\s*['\"]authorization['\"]|apiKey|cron_secret|CRON_SECRET)\b",
    re.I,
)
VALIDATION_RE = re.compile(r"\b(zod|z\.object|safeParse|parseAsync|yup\.|joi\.|valibot|pydantic|BaseModel)\b", re.I)
STRIPE_WEBHOOK_RE = re.compile(
    r"\b(stripe|checkout\.session\.completed|invoice\.payment_succeeded|customer\.subscription)\b", re.I
)
STRIPE_SIG_RE = re.compile(r"\bconstructEvent\b")
LLM_CALL_RE = re.compile(
    r"\b(chat\.completions\.create|messages\.create|responses\.create|generateText|streamText)\s*\("
)
LLM_CAP_RE = re.compile(r"\b(max_tokens|max_completion_tokens|maxTokens|maxOutputTokens)\b")
CORS_WILDCARD_RE = re.compile(r"Access-Control-Allow-Origin['\"]?\s*[:,]\s*['\"]\*['\"]")
UNSAFE_HTML_RE = re.compile(r"dangerouslySetInnerHTML\s*=\s*\{\s*\{\s*__html\s*:\s*[^'\"`\s}]")
RAW_SQL_INTERP_RE = re.compile(r"`\s*(?:SELECT|INSERT|UPDATE|DELETE)\b[^`]*\$\{", re.I)

RULES = {
    "supabase_missing_rls": {
        "id": "IS001",
        "code": "supabase_missing_rls",
        "title": "Database tables created without Row Level Security (RLS)",
        "severity": "Critical",
        "category": "Database Security",
        "oss_safe": True,
        "risk": "Any authenticated or anonymous user with the public anon key can read or mutate rows across tenants.",
        "fix_before": (
            "CREATE TABLE public.projects (\n"
            "  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),\n"
            "  user_id uuid NOT NULL REFERENCES auth.users(id),\n"
            "  name text NOT NULL\n"
            ");"
        ),
        "fix_after": (
            "CREATE TABLE public.projects (\n"
            "  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),\n"
            "  user_id uuid NOT NULL REFERENCES auth.users(id),\n"
            "  name text NOT NULL\n"
            ");\n"
            "ALTER TABLE public.projects ENABLE ROW LEVEL SECURITY;\n"
            "CREATE POLICY \"users_manage_own_projects\" ON public.projects\n"
            "  FOR ALL USING (auth.uid() = user_id) WITH CHECK (auth.uid() = user_id);"
        ),
    },
    "supabase_permissive_rls": {
        "id": "IS002",
        "code": "supabase_permissive_rls",
        "title": "Overly permissive RLS policies using USING (true) / WITH CHECK (true)",
        "severity": "High",
        "category": "Database Security",
        "oss_safe": True,
        "risk": "Enabling RLS with a blanket true policy gives a false sense of security while leaving writes wide open.",
        "fix_before": (
            "CREATE POLICY \"allow_all\" ON public.invoices\n"
            "  FOR ALL USING (true) WITH CHECK (true);"
        ),
        "fix_after": (
            "CREATE POLICY \"tenant_isolation\" ON public.invoices\n"
            "  FOR ALL USING (auth.uid() = owner_id) WITH CHECK (auth.uid() = owner_id);"
        ),
    },
    "unauth_api_routes": {
        "id": "IS003",
        "code": "unauth_api_routes",
        "title": "Mutating API routes (POST/PUT/DELETE) missing server-side auth checks",
        "severity": "Critical",
        "category": "Authentication & Authorization",
        "oss_safe": False,
        "risk": "Hiding a button in React does not protect the API endpoint; anyone can curl POST/DELETE directly.",
        "fix_before": (
            "export async function POST(req: Request) {\n"
            "  const body = await req.json();\n"
            "  await db.from('items').insert(body);\n"
            "  return Response.json({ ok: true });\n"
            "}"
        ),
        "fix_after": (
            "export async function POST(req: Request) {\n"
            "  const supabase = await createServerClient();\n"
            "  const { data: { user } } = await supabase.auth.getUser();\n"
            "  if (!user) return Response.json({ error: 'Unauthorized' }, { status: 401 });\n"
            "  const parsed = ItemSchema.safeParse(await req.json());\n"
            "  if (!parsed.success) return Response.json({ error: 'Invalid input' }, { status: 400 });\n"
            "  await supabase.from('items').insert({ ...parsed.data, user_id: user.id });\n"
            "  return Response.json({ ok: true });\n"
            "}"
        ),
    },
    "unverified_stripe_webhook": {
        "id": "IS004",
        "code": "unverified_stripe_webhook",
        "title": "Stripe webhook handlers missing cryptographic signature verification",
        "severity": "Critical",
        "category": "Billing Security",
        "oss_safe": True,
        "risk": "Without stripe.webhooks.constructEvent(), an attacker can forge checkout.session.completed events for free upgrades.",
        "fix_before": (
            "export async function POST(req: Request) {\n"
            "  const event = await req.json();\n"
            "  if (event.type === 'checkout.session.completed') await grantProAccess(event.data.object);\n"
            "  return Response.json({ received: true });\n"
            "}"
        ),
        "fix_after": (
            "export async function POST(req: Request) {\n"
            "  const rawBody = await req.text();\n"
            "  const sig = req.headers.get('stripe-signature') ?? '';\n"
            "  const event = stripe.webhooks.constructEvent(rawBody, sig, process.env.STRIPE_WEBHOOK_SECRET!);\n"
            "  if (event.type === 'checkout.session.completed') await grantProAccess(event.data.object);\n"
            "  return Response.json({ received: true });\n"
            "}"
        ),
    },
    "client_exposed_secret_pattern": {
        "id": "IS005",
        "code": "client_exposed_secret_pattern",
        "title": "Server secrets prefixed with NEXT_PUBLIC_ / VITE_ or hardcoded key patterns",
        "severity": "Critical",
        "category": "Secret Exposure",
        "oss_safe": False,
        "risk": "Public env prefixes inline credentials directly into browser JS bundles where any visitor can copy them.",
        "fix_before": (
            "const admin = createClient(process.env.NEXT_PUBLIC_SUPABASE_URL!, "
            "process.env.NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY!);"
        ),
        "fix_after": (
            "// Server-only module (import 'server-only'); never prefix secret keys with NEXT_PUBLIC_\n"
            "const admin = createClient(process.env.SUPABASE_URL!, process.env.SUPABASE_SERVICE_ROLE_KEY!);"
        ),
    },
    "committed_env_file": {
        "id": "IS006",
        "code": "committed_env_file",
        "title": "Tracked .env or .env.local file committed into repository",
        "severity": "Critical",
        "category": "Secret Exposure",
        "oss_safe": False,
        "risk": "Committed .env files expose database URLs and API keys permanently in git history even after deletion.",
        "fix_before": "# .env committed to git without .gitignore rule",
        "fix_after": "# Add .env and .env.local to .gitignore, rotate all exposed keys, and commit only .env.example",
    },
    "unbounded_llm_calls": {
        "id": "IS007",
        "code": "unbounded_llm_calls",
        "title": "LLM API calls without max_tokens or output spend caps",
        "severity": "High",
        "category": "Cost & DoS Protection",
        "oss_safe": True,
        "risk": "Unbounded completions let a single runaway prompt or bot loop burn through your OpenAI/Anthropic billing balance.",
        "fix_before": (
            "const res = await openai.chat.completions.create({\n"
            "  model: 'gpt-4o',\n"
            "  messages,\n"
            "});"
        ),
        "fix_after": (
            "const res = await openai.chat.completions.create({\n"
            "  model: 'gpt-4o-mini',\n"
            "  messages: messages.slice(-12),\n"
            "  max_tokens: 600,\n"
            "});"
        ),
    },
    "unsafe_html_or_sql": {
        "id": "IS008",
        "code": "unsafe_html_or_sql",
        "title": "Dynamic dangerouslySetInnerHTML or raw SQL string interpolation",
        "severity": "High",
        "category": "Injection & XSS",
        "oss_safe": True,
        "risk": "Opens direct XSS or SQL injection vectors when user-controlled input flows into HTML or query strings.",
        "fix_before": "<div dangerouslySetInnerHTML={{ __html: userBio }} />",
        "fix_after": (
            "import DOMPurify from 'isomorphic-dompurify';\n"
            "<div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(userBio) }} />"
        ),
    },
    "missing_input_validation": {
        "id": "IS009",
        "code": "missing_input_validation",
        "title": "API endpoints parsing raw request JSON without schema validation",
        "severity": "Medium",
        "category": "Input Validation",
        "oss_safe": True,
        "risk": "Unvalidated request bodies allow mass-assignment bugs (such as injecting role='admin' or plan='pro').",
        "fix_before": (
            "const data = await req.json();\n"
            "await db.users.update({ where: { id: user.id }, data });"
        ),
        "fix_after": (
            "const ProfilePatch = z.object({ displayName: z.string().min(1).max(80) });\n"
            "const parsed = ProfilePatch.safeParse(await req.json());\n"
            "if (!parsed.success) return Response.json({ error: 'Bad request' }, { status: 400 });\n"
            "await db.users.update({ where: { id: user.id }, data: parsed.data });"
        ),
    },
    "open_cors_wildcard": {
        "id": "IS010",
        "code": "open_cors_wildcard",
        "title": "Wildcard Access-Control-Allow-Origin: * on backend API handlers",
        "severity": "Medium",
        "category": "API Hardening",
        "oss_safe": True,
        "risk": "Permits arbitrary third-party origins to interact with internal API routes.",
        "fix_before": "headers.set('Access-Control-Allow-Origin', '*');",
        "fix_after": (
            "const allowed = process.env.APP_ORIGIN ?? 'https://app.example.com';\n"
            "headers.set('Access-Control-Allow-Origin', allowed);"
        ),
    },
}

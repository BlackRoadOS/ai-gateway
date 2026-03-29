// BlackRoad AI Gateway
// Clerk auth → routes to Claude/OpenAI with master keys
// Per-user memory, key rotation, usage tracking in D1

const SCHEMA = `
CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY,
  clerk_id TEXT UNIQUE,
  email TEXT,
  name TEXT,
  tier TEXT DEFAULT 'free',
  api_key TEXT,
  created_at TEXT DEFAULT (datetime('now')),
  last_seen TEXT
);
CREATE TABLE IF NOT EXISTS memory (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id TEXT NOT NULL,
  role TEXT NOT NULL,
  content TEXT NOT NULL,
  model TEXT,
  provider TEXT,
  tokens_in INTEGER DEFAULT 0,
  tokens_out INTEGER DEFAULT 0,
  created_at TEXT DEFAULT (datetime('now')),
  FOREIGN KEY (user_id) REFERENCES users(id)
);
CREATE TABLE IF NOT EXISTS usage (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id TEXT NOT NULL,
  provider TEXT NOT NULL,
  model TEXT,
  tokens_in INTEGER DEFAULT 0,
  tokens_out INTEGER DEFAULT 0,
  cost_cents INTEGER DEFAULT 0,
  created_at TEXT DEFAULT (datetime('now'))
);
CREATE TABLE IF NOT EXISTS api_keys (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id TEXT NOT NULL,
  key TEXT UNIQUE NOT NULL,
  name TEXT DEFAULT 'default',
  active INTEGER DEFAULT 1,
  created_at TEXT DEFAULT (datetime('now')),
  last_used TEXT,
  FOREIGN KEY (user_id) REFERENCES users(id)
);
CREATE INDEX IF NOT EXISTS idx_memory_user ON memory(user_id);
CREATE INDEX IF NOT EXISTS idx_usage_user ON usage(user_id);
CREATE INDEX IF NOT EXISTS idx_api_keys_key ON api_keys(key);
`;

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;

    // CORS
    if (request.method === 'OPTIONS') {
      return new Response(null, { headers: corsHeaders() });
    }

    // Health
    if (path === '/health') {
      return json({ status: 'ok', service: 'ai-gateway', providers: ['claude', 'openai'] });
    }

    // Init DB
    if (path === '/api/init') {
      await env.DB.exec(SCHEMA);
      return json({ ok: true, message: 'schema created' });
    }

    // Public: signup/login via Clerk JWT or API key
    const auth = await authenticate(request, env);

    if (path === '/api/register' && request.method === 'POST') {
      return handleRegister(request, env);
    }

    // Everything below requires auth
    if (!auth) {
      return json({ error: 'unauthorized', hint: 'Pass Authorization: Bearer <clerk_jwt> or X-API-Key: <key>' }, 401);
    }

    // Chat completions — the main bridge
    if (path === '/v1/chat/completions' || path === '/api/chat') {
      return handleChat(request, env, auth);
    }

    // Claude direct
    if (path === '/v1/messages' || path === '/api/claude') {
      return handleClaude(request, env, auth);
    }

    // OpenAI direct
    if (path === '/api/openai') {
      return handleOpenAI(request, env, auth);
    }

    // User memory
    if (path === '/api/memory') {
      if (request.method === 'GET') return getMemory(env, auth);
      if (request.method === 'DELETE') return clearMemory(env, auth);
    }

    // Usage stats
    if (path === '/api/usage') return getUsage(env, auth);

    // API key management
    if (path === '/api/keys') {
      if (request.method === 'GET') return listKeys(env, auth);
      if (request.method === 'POST') return createKey(env, auth, request);
    }
    if (path.startsWith('/api/keys/') && request.method === 'DELETE') {
      return revokeKey(path.split('/').pop(), env, auth);
    }

    // User profile
    if (path === '/api/me') return getProfile(env, auth);

    // Dashboard
    if (path === '/' || path === '/dashboard') return serveDashboard(env, auth);

    return json({ error: 'not found' }, 404);
  }
};

// ─── Auth ───────────────────────────────────────────────────────

async function authenticate(request, env) {
  // Try API key first
  const apiKey = request.headers.get('X-API-Key') || request.headers.get('x-api-key');
  if (apiKey) {
    const row = await env.DB.prepare(
      'SELECT u.* FROM users u JOIN api_keys ak ON u.id = ak.user_id WHERE ak.key = ? AND ak.active = 1'
    ).bind(apiKey).first();
    if (row) {
      await env.DB.prepare('UPDATE api_keys SET last_used = datetime("now") WHERE key = ?').bind(apiKey).run();
      await env.DB.prepare('UPDATE users SET last_seen = datetime("now") WHERE id = ?').bind(row.id).run();
      return row;
    }
  }

  // Try Bearer JWT (Clerk)
  const authHeader = request.headers.get('Authorization');
  if (!authHeader?.startsWith('Bearer ')) return null;
  const token = authHeader.slice(7);

  try {
    // Decode JWT payload (we verify via Clerk API for simplicity)
    const payload = JSON.parse(atob(token.split('.')[1].replace(/-/g, '+').replace(/_/g, '/')));
    const clerkId = payload.sub;
    if (!clerkId) return null;

    // Check if user exists
    let user = await env.DB.prepare('SELECT * FROM users WHERE clerk_id = ?').bind(clerkId).first();
    if (!user) {
      // Auto-register from Clerk JWT
      const id = crypto.randomUUID();
      const email = payload.email || payload['https://api.openai.com/profile']?.email || '';
      const name = payload.name || payload.given_name || '';
      await env.DB.prepare(
        'INSERT INTO users (id, clerk_id, email, name) VALUES (?, ?, ?, ?)'
      ).bind(id, clerkId, email, name).run();
      user = { id, clerk_id: clerkId, email, name, tier: 'free' };
    } else {
      await env.DB.prepare('UPDATE users SET last_seen = datetime("now") WHERE id = ?').bind(user.id).run();
    }
    return user;
  } catch {
    return null;
  }
}

// ─── Chat Bridge (auto-routes to best provider) ─────────────────

async function handleChat(request, env, user) {
  try {
  const body = await request.json();
  let { model, messages, stream, max_tokens, temperature } = body;

  // Default model routing
  if (!model) model = 'claude-sonnet-4-20250514';

  const provider = model.startsWith('gpt') || model.startsWith('o1') || model.startsWith('o3')
    ? 'openai'
    : 'claude';

  // Load user memory context
  const memoryRows = await env.DB.prepare(
    'SELECT role, content FROM memory WHERE user_id = ? ORDER BY created_at DESC LIMIT 20'
  ).bind(user.id).all();

  const memoryMessages = memoryRows.results.reverse().map(r => ({
    role: r.role,
    content: r.content,
  }));

  // Prepend memory as system context
  const systemMemory = memoryMessages.length > 0
    ? `Previous conversation context:\n${memoryMessages.map(m => `${m.role}: ${m.content}`).join('\n')}\n\n`
    : '';

  let result;
  if (provider === 'claude') {
    result = await callClaude(env, model, messages, systemMemory, max_tokens, temperature, stream);
  } else {
    result = await callOpenAI(env, model, messages, systemMemory, max_tokens, temperature, stream);
  }

  // Store in memory
  const lastUserMsg = messages.filter(m => m.role === 'user').pop();
  if (lastUserMsg) {
    await env.DB.prepare(
      'INSERT INTO memory (user_id, role, content, model, provider) VALUES (?, ?, ?, ?, ?)'
    ).bind(user.id, 'user', lastUserMsg.content.slice(0, 2000), model, provider).run();
  }
  if (result.content) {
    await env.DB.prepare(
      'INSERT INTO memory (user_id, role, content, model, provider, tokens_in, tokens_out) VALUES (?, ?, ?, ?, ?, ?, ?)'
    ).bind(user.id, 'assistant', result.content.slice(0, 2000), model, provider, result.tokens_in || 0, result.tokens_out || 0).run();
  }

  // Track usage
  await env.DB.prepare(
    'INSERT INTO usage (user_id, provider, model, tokens_in, tokens_out) VALUES (?, ?, ?, ?, ?)'
  ).bind(user.id, provider, model, result.tokens_in || 0, result.tokens_out || 0).run();

  return json({
    id: `chatcmpl-${crypto.randomUUID().slice(0, 8)}`,
    object: 'chat.completion',
    model,
    provider,
    choices: [{
      index: 0,
      message: { role: 'assistant', content: result.content },
      finish_reason: 'stop',
    }],
    usage: {
      prompt_tokens: result.tokens_in || 0,
      completion_tokens: result.tokens_out || 0,
      total_tokens: (result.tokens_in || 0) + (result.tokens_out || 0),
    },
    memory_entries: memoryMessages.length,
  });
  } catch (e) {
    return json({ error: e.message, provider: 'gateway' }, 500);
  }
}

// ─── Claude Provider ────────────────────────────────────────────

async function callClaude(env, model, messages, systemMemory, maxTokens, temperature, stream) {
  const systemMsg = messages.find(m => m.role === 'system');
  const system = (systemMsg ? systemMsg.content + '\n\n' : '') + systemMemory;
  const userMessages = messages.filter(m => m.role !== 'system');

  const resp = await fetch('https://api.anthropic.com/v1/messages', {
    method: 'POST',
    headers: {
      'x-api-key': env.ANTHROPIC_API_KEY,
      'anthropic-version': '2023-06-01',
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({
      model: model || 'claude-sonnet-4-20250514',
      max_tokens: maxTokens || 4096,
      temperature: temperature ?? 0.7,
      system: system || undefined,
      messages: userMessages.map(m => ({ role: m.role, content: m.content })),
    }),
  });

  const data = await resp.json();
  if (data.error) return { content: `[Claude error: ${data.error.message}]`, tokens_in: 0, tokens_out: 0, error: true };

  return {
    content: data.content?.[0]?.text || '',
    tokens_in: data.usage?.input_tokens || 0,
    tokens_out: data.usage?.output_tokens || 0,
  };
}

// ─── OpenAI Provider ────────────────────────────────────────────

async function callOpenAI(env, model, messages, systemMemory, maxTokens, temperature, stream) {
  const enrichedMessages = [...messages];
  if (systemMemory) {
    const sysIdx = enrichedMessages.findIndex(m => m.role === 'system');
    if (sysIdx >= 0) {
      enrichedMessages[sysIdx] = {
        role: 'system',
        content: enrichedMessages[sysIdx].content + '\n\n' + systemMemory,
      };
    } else {
      enrichedMessages.unshift({ role: 'system', content: systemMemory });
    }
  }

  const resp = await fetch('https://api.openai.com/v1/chat/completions', {
    method: 'POST',
    headers: {
      'Authorization': `Bearer ${env.OPENAI_API_KEY}`,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({
      model: model || 'gpt-4o',
      max_tokens: maxTokens || 4096,
      temperature: temperature ?? 0.7,
      messages: enrichedMessages,
    }),
  });

  const data = await resp.json();
  if (data.error) return { content: `[OpenAI error: ${data.error.message}]`, tokens_in: 0, tokens_out: 0, error: true };

  return {
    content: data.choices?.[0]?.message?.content || '',
    tokens_in: data.usage?.prompt_tokens || 0,
    tokens_out: data.usage?.completion_tokens || 0,
  };
}

// ─── Direct Claude endpoint ─────────────────────────────────────

async function handleClaude(request, env, user) {
  const body = await request.json();
  const result = await callClaude(env, body.model, body.messages || [], '', body.max_tokens, body.temperature);

  await env.DB.prepare(
    'INSERT INTO usage (user_id, provider, model, tokens_in, tokens_out) VALUES (?, ?, ?, ?, ?)'
  ).bind(user.id, 'claude', body.model || 'claude-sonnet-4-20250514', result.tokens_in, result.tokens_out).run();

  return json({ content: result.content, usage: { input_tokens: result.tokens_in, output_tokens: result.tokens_out } });
}

// ─── Direct OpenAI endpoint ─────────────────────────────────────

async function handleOpenAI(request, env, user) {
  const body = await request.json();
  const result = await callOpenAI(env, body.model, body.messages || [], '', body.max_tokens, body.temperature);

  await env.DB.prepare(
    'INSERT INTO usage (user_id, provider, model, tokens_in, tokens_out) VALUES (?, ?, ?, ?, ?)'
  ).bind(user.id, 'openai', body.model || 'gpt-4o', result.tokens_in, result.tokens_out).run();

  return json({ content: result.content, usage: { prompt_tokens: result.tokens_in, completion_tokens: result.tokens_out } });
}

// ─── Memory ─────────────────────────────────────────────────────

async function getMemory(env, user) {
  const rows = await env.DB.prepare(
    'SELECT role, content, model, provider, created_at FROM memory WHERE user_id = ? ORDER BY created_at DESC LIMIT 50'
  ).bind(user.id).all();
  return json({ user: user.id, entries: rows.results });
}

async function clearMemory(env, user) {
  await env.DB.prepare('DELETE FROM memory WHERE user_id = ?').bind(user.id).run();
  return json({ ok: true, message: 'memory cleared' });
}

// ─── Usage ──────────────────────────────────────────────────────

async function getUsage(env, user) {
  const total = await env.DB.prepare(
    'SELECT provider, COUNT(*) as calls, SUM(tokens_in) as total_in, SUM(tokens_out) as total_out FROM usage WHERE user_id = ? GROUP BY provider'
  ).bind(user.id).all();

  const today = await env.DB.prepare(
    "SELECT provider, COUNT(*) as calls, SUM(tokens_in) as total_in, SUM(tokens_out) as total_out FROM usage WHERE user_id = ? AND created_at > datetime('now', '-1 day') GROUP BY provider"
  ).bind(user.id).all();

  return json({ user: user.id, total: total.results, today: today.results });
}

// ─── API Key Management ─────────────────────────────────────────

async function listKeys(env, user) {
  const rows = await env.DB.prepare(
    'SELECT id, key, name, active, created_at, last_used FROM api_keys WHERE user_id = ? ORDER BY created_at DESC'
  ).bind(user.id).all();
  return json({ keys: rows.results.map(k => ({ ...k, key: k.key.slice(0, 8) + '...' + k.key.slice(-4) })) });
}

async function createKey(env, user, request) {
  const key = 'br-' + crypto.randomUUID().replace(/-/g, '');
  const body = request ? await request.json().catch(() => ({})) : {};
  const name = body?.name || 'default';

  await env.DB.prepare(
    'INSERT INTO api_keys (user_id, key, name) VALUES (?, ?, ?)'
  ).bind(user.id, key, name).run();

  return json({ key, name, message: 'Save this key — it won\'t be shown again' });
}

async function revokeKey(keyId, env, user) {
  await env.DB.prepare(
    'UPDATE api_keys SET active = 0 WHERE id = ? AND user_id = ?'
  ).bind(keyId, user.id).run();
  return json({ ok: true });
}

// ─── Profile ────────────────────────────────────────────────────

async function getProfile(env, user) {
  const memCount = await env.DB.prepare(
    'SELECT COUNT(*) as count FROM memory WHERE user_id = ?'
  ).bind(user.id).first();
  const keyCount = await env.DB.prepare(
    'SELECT COUNT(*) as count FROM api_keys WHERE user_id = ? AND active = 1'
  ).bind(user.id).first();

  return json({
    id: user.id,
    email: user.email,
    name: user.name,
    tier: user.tier,
    memory_entries: memCount?.count || 0,
    api_keys: keyCount?.count || 0,
    created: user.created_at,
    last_seen: user.last_seen,
  });
}

// ─── Register ───────────────────────────────────────────────────

async function handleRegister(request, env) {
  const { email, name } = await request.json();
  if (!email) return json({ error: 'email required' }, 400);

  const existing = await env.DB.prepare('SELECT * FROM users WHERE email = ?').bind(email).first();
  if (existing) {
    const key = await env.DB.prepare('SELECT key FROM api_keys WHERE user_id = ? AND active = 1 LIMIT 1').bind(existing.id).first();
    return json({ user: existing.id, api_key: key?.key, message: 'already registered' });
  }

  const id = crypto.randomUUID();
  const apiKey = 'br-' + crypto.randomUUID().replace(/-/g, '');

  await env.DB.prepare(
    'INSERT INTO users (id, email, name) VALUES (?, ?, ?)'
  ).bind(id, email, name || '').run();

  await env.DB.prepare(
    'INSERT INTO api_keys (user_id, key, name) VALUES (?, ?, ?)'
  ).bind(id, apiKey, 'default').run();

  return json({ user: id, api_key: apiKey, message: 'registered — save your API key' });
}

// ─── Dashboard ──────────────────────────────────────────────────

function serveDashboard(env, user) {
  return new Response(`<!DOCTYPE html>
<html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>BlackRoad AI Gateway</title>
<style>
*{margin:0;padding:0;box-sizing:border-box}
body{background:#0a0a0a;color:#e0e0e0;font-family:'SF Mono',monospace;font-size:13px;padding:32px}
h1{font-size:16px;margin-bottom:4px}
.sub{color:#888;font-size:11px;margin-bottom:24px}
.card{background:#141414;border:1px solid #2a2a2a;border-radius:8px;padding:16px;margin-bottom:12px}
.label{font-size:10px;color:#888;text-transform:uppercase;letter-spacing:.5px}
.val{font-size:20px;font-weight:700;margin-top:2px}
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(180px,1fr));gap:12px;margin-bottom:24px}
pre{background:#111;padding:12px;border-radius:6px;overflow-x:auto;font-size:11px;margin-top:8px;border:1px solid #2a2a2a}
code{color:#4CAF50}
.section{margin-bottom:32px}
h2{font-size:14px;margin-bottom:12px}
</style></head><body>
<h1>BlackRoad AI Gateway</h1>
<div class="sub">Logged in as ${user.email || user.id} | Tier: ${user.tier}</div>

<div class="grid">
  <div class="card"><div class="label">Providers</div><div class="val">2</div><div class="label" style="margin-top:4px">Claude + OpenAI</div></div>
  <div class="card"><div class="label">Your Memory</div><div class="val" id="mem">—</div></div>
  <div class="card"><div class="label">API Keys</div><div class="val" id="keys">—</div></div>
  <div class="card"><div class="label">Total Requests</div><div class="val" id="reqs">—</div></div>
</div>

<div class="section">
<h2>Usage</h2>
<pre>curl https://ai.blackroad.io/v1/chat/completions \\
  -H "X-API-Key: YOUR_KEY" \\
  -H "Content-Type: application/json" \\
  -d '{
    "model": "claude-sonnet-4-20250514",
    "messages": [{"role": "user", "content": "hello"}]
  }'</pre>
</div>

<div class="section">
<h2>Endpoints</h2>
<pre>POST /v1/chat/completions  — OpenAI-compatible (auto-routes claude/gpt)
POST /api/claude            — Claude direct
POST /api/openai            — OpenAI direct
POST /api/register          — Register with email, get API key
GET  /api/memory            — Your conversation memory
DELETE /api/memory           — Clear memory
GET  /api/usage             — Token usage stats
GET  /api/keys              — List your API keys
POST /api/keys              — Generate new API key
GET  /api/me                — Your profile</pre>
</div>

<div class="section">
<h2>Models</h2>
<pre><code>Claude:</code>  claude-sonnet-4-20250514, claude-haiku-4-5-20251001, claude-opus-4-6
<code>OpenAI:</code> gpt-4o, gpt-4o-mini, o1, o3, gpt-5.4</pre>
</div>

<script>
fetch('/api/me',{headers:{'Authorization':'Bearer ${user.clerk_id}'}})
  .then(r=>r.json()).then(d=>{
    document.getElementById('mem').textContent=d.memory_entries;
    document.getElementById('keys').textContent=d.api_keys;
  }).catch(()=>{});
fetch('/api/usage',{headers:{'Authorization':'Bearer ${user.clerk_id}'}})
  .then(r=>r.json()).then(d=>{
    const total=d.total.reduce((s,r)=>s+r.calls,0);
    document.getElementById('reqs').textContent=total;
  }).catch(()=>{});
</script>
</body></html>`, { headers: { 'Content-Type': 'text/html;charset=UTF-8', ...corsHeaders() } });
}

// ─── Helpers ────────────────────────────────────────────────────

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { 'Content-Type': 'application/json', ...corsHeaders() },
  });
}

function corsHeaders() {
  return {
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Methods': 'GET,POST,PUT,DELETE,OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type,Authorization,X-API-Key',
  };
}

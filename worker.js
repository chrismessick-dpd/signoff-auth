// signoff-auth: the token exchange behind the Signoff suite's "Sign in with GitHub".
//
// GitHub's token endpoint needs the GitHub App's client secret and has no CORS, so the suite's static
// pages can't finish a sign-in on their own. This Worker holds the secret and does five things only:
//
//   POST /exchange  {code, code_verifier, redirect_uri}  one-time code → access and refresh tokens
//   POST /refresh   {refresh_token}                       a new token pair (the old refresh token dies)
//   POST /revoke    {access_token}                        sign out: GitHub forgets the authorization
//   POST /invitations {access_token}                      the caller's pending invitations on INVITE_OWNER's
//                                                         private repos, which a sign-in token can't list
//   POST /projects {access_token, name}                   a new Loom project: creates INVITE_OWNER's private
//                                                         loom-project-<slug> as the app, for someone on a
//                                                         roster, and invites them and the FTEs
//
// It is not a proxy: no other route, no other GitHub call. It stores nothing and logs nothing.
//
// Settings (Cloudflare → the Worker → Settings → Variables and secrets):
//   GITHUB_CLIENT_ID      the app's client id (plain text is fine)
//   GITHUB_CLIENT_SECRET  the app's client secret (type: Secret)
//   ALLOWED_ORIGINS       space-separated page origins, e.g. "https://chrismessick-dpd.github.io"
//   ALLOWED_REDIRECTS     space-separated callback URLs registered on the app, e.g.
//                         "https://chrismessick-dpd.github.io/signoff/auth.html"
//   GITHUB_APP_ID         /invitations only: the app's numeric App ID (not the client id)
//   GITHUB_APP_PRIVATE_KEY  /invitations only: the app's private key, the whole .pem (type: Secret)
//   INVITE_OWNER          /invitations and /projects: the account whose repos are looked through, e.g. "chrismessick-dpd"
//   PROJECT_ROSTERS       /projects, optional: roster files under INVITE_OWNER that say who may create a project
//                         (default "ee_design_review_data/users.json loom_data/users.json"); FTEs there are invited
//   PROJECT_LIMIT         /projects, optional: how many projects one person who isn't an FTE may create (default 10)

const GITHUB_TOKEN_URL = 'https://github.com/login/oauth/access_token';
const GITHUB_API = 'https://api.github.com';
const MAX_BODY = 4096;
const USER_AGENT = 'signoff-auth';

// What a token response may carry back to the page. Anything else GitHub adds is dropped.
const TOKEN_FIELDS = ['access_token', 'expires_in', 'refresh_token', 'refresh_token_expires_in', 'token_type', 'scope'];

// Loose shape checks: enough to refuse junk before it reaches GitHub, without guessing GitHub's formats.
const SHAPES = {
  code: /^[A-Za-z0-9_-]{1,128}$/,
  code_verifier: /^[A-Za-z0-9._~-]{43,128}$/,   // RFC 7636
  refresh_token: /^[A-Za-z0-9_-]{1,512}$/,
  access_token: /^[A-Za-z0-9_-]{1,512}$/,
};

function list(value) {
  return String(value || '').split(/[\s,]+/).filter(Boolean);
}

function corsHeaders(origin) {
  return {
    'Access-Control-Allow-Origin': origin,
    'Access-Control-Allow-Methods': 'POST, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type',
    'Access-Control-Max-Age': '600',
    'Vary': 'Origin',
  };
}

function reply(status, body, origin) {
  const headers = {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'no-referrer',
  };
  if (origin) Object.assign(headers, corsHeaders(origin));
  return new Response(JSON.stringify(body), { status, headers });
}

function fail(status, error, description, origin) {
  return reply(status, { error, error_description: description }, origin);
}

async function readJson(request) {
  const type = request.headers.get('Content-Type') || '';
  if (!/^application\/json\b/i.test(type)) return { error: 'Expected Content-Type: application/json.' };
  const text = await request.text();
  if (text.length > MAX_BODY) return { error: 'Request body too large.' };
  let data;
  try { data = JSON.parse(text); } catch (e) { return { error: 'Request body is not JSON.' }; }
  if (!data || typeof data !== 'object' || Array.isArray(data)) return { error: 'Request body must be a JSON object.' };
  return { data };
}

function field(data, name) {
  const v = data[name];
  return typeof v === 'string' && SHAPES[name].test(v) ? v : null;
}

// GitHub answers 200 even for a bad code, with {error, error_description}. Pass those through as 400.
async function tokenCall(env, params, origin, fetchImpl) {
  const body = new URLSearchParams(Object.assign({
    client_id: env.GITHUB_CLIENT_ID,
    client_secret: env.GITHUB_CLIENT_SECRET,
  }, params));
  let res;
  try {
    res = await fetchImpl(GITHUB_TOKEN_URL, {
      method: 'POST',
      headers: { 'Accept': 'application/json', 'Content-Type': 'application/x-www-form-urlencoded', 'User-Agent': USER_AGENT },
      body,
    });
  } catch (e) {
    return fail(502, 'github_unreachable', 'Could not reach GitHub. Try again.', origin);
  }
  let data = null;
  try { data = await res.json(); } catch (e) { data = null; }
  if (!res.ok || !data) return fail(502, 'github_error', 'GitHub answered ' + res.status + '.', origin);
  if (data.error) return fail(400, String(data.error), String(data.error_description || data.error), origin);
  if (!data.access_token) return fail(502, 'github_error', 'GitHub sent no token.', origin);
  const out = {};
  TOKEN_FIELDS.forEach((k) => { if (data[k] !== undefined) out[k] = data[k]; });
  return reply(200, out, origin);
}

async function revoke(env, accessToken, origin, fetchImpl) {
  const basic = btoa(env.GITHUB_CLIENT_ID + ':' + env.GITHUB_CLIENT_SECRET);
  let res;
  try {
    res = await fetchImpl(GITHUB_API + '/applications/' + encodeURIComponent(env.GITHUB_CLIENT_ID) + '/token', {
      method: 'DELETE',
      headers: {
        'Accept': 'application/vnd.github+json',
        'Authorization': 'Basic ' + basic,
        'Content-Type': 'application/json',
        'User-Agent': USER_AGENT,
        'X-GitHub-Api-Version': '2022-11-28',
      },
      body: JSON.stringify({ access_token: accessToken }),
    });
  } catch (e) {
    return fail(502, 'github_unreachable', 'Could not reach GitHub. Try again.', origin);
  }
  // 204: revoked. 404/422: GitHub doesn't know the token (already revoked or expired). Either way it's gone.
  if (res.status === 204 || res.status === 404 || res.status === 422) return reply(200, { revoked: true }, origin);
  return fail(502, 'github_error', 'GitHub answered ' + res.status + '.', origin);
}

// ── /invitations ──────────────────────────────────────────────────────────────────────────────────
// A sign-in token (ghu_) can accept an invitation to a private repo by its id, but GitHub hides the
// invitation from that token's own list until it's accepted (the app reaches only repos the person can
// already see). So the Worker looks them up as the app: it learns who is asking from their own token
// (GET /user), then lists each private repo's pending invitations with an installation token and
// returns only those addressed to that login. The page accepts them with the person's own token.

const MAX_CALLS = 45;          // Cloudflare's free plan allows 50 outgoing requests per request
const SCAN_BATCH = 6;

function b64url(bytes) {
  let s = '';
  for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
function b64urlText(text) { return b64url(new TextEncoder().encode(text)); }

// DER pieces, to wrap GitHub's PKCS#1 key ("BEGIN RSA PRIVATE KEY") as the PKCS#8 WebCrypto imports.
function derLen(n) {
  if (n < 0x80) return [n];
  const out = [];
  while (n > 0) { out.unshift(n & 0xff); n >>= 8; }
  return [0x80 | out.length].concat(out);
}
function der(tag, body) {
  const head = [tag].concat(derLen(body.length));
  const out = new Uint8Array(head.length + body.length);
  out.set(head, 0); out.set(body, head.length);
  return out;
}
function concat(parts) {
  const total = parts.reduce((n, p) => n + p.length, 0), out = new Uint8Array(total);
  let at = 0;
  parts.forEach((p) => { out.set(p, at); at += p.length; });
  return out;
}
export function pemToPkcs8(pem) {
  const text = String(pem || '').replace(/\\n/g, '\n');
  const m = text.match(/-----BEGIN (RSA )?PRIVATE KEY-----([\s\S]*?)-----END (RSA )?PRIVATE KEY-----/);
  if (!m) throw new Error('not a PEM private key');
  const bin = atob(m[2].replace(/\s+/g, ''));
  const body = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) body[i] = bin.charCodeAt(i);
  if (!m[1]) return body;   // already PKCS#8
  const version = new Uint8Array([0x02, 0x01, 0x00]);
  const algorithm = new Uint8Array([0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00]);
  return der(0x30, concat([version, algorithm, der(0x04, body)]));
}

export async function appJwt(env, nowSec) {
  const key = await crypto.subtle.importKey('pkcs8', pemToPkcs8(env.GITHUB_APP_PRIVATE_KEY),
    { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['sign']);
  const now = nowSec || Math.floor(Date.now() / 1000);
  const head = b64urlText(JSON.stringify({ alg: 'RS256', typ: 'JWT' }));
  const body = b64urlText(JSON.stringify({ iat: now - 60, exp: now + 540, iss: String(env.GITHUB_APP_ID) }));
  const sig = new Uint8Array(await crypto.subtle.sign('RSASSA-PKCS1-v1_5', key, new TextEncoder().encode(head + '.' + body)));
  return head + '.' + body + '.' + b64url(sig);
}

// An installation token lasts an hour; keep it while this isolate lives (never stored anywhere else),
// one per owner, app, and set of permissions asked for.
let installCache = {};
export function _forgetInstallation() { installCache = {}; }

// An installation token on the owner. perms: the permissions to narrow it to, or null for all the app
// has. Also says whether the owner is a user or an organization (where repos are created differs).
async function installation(env, call, perms) {
  const owner = String(env.INVITE_OWNER).toLowerCase();
  const key = owner + ':' + env.GITHUB_APP_ID + ':' + JSON.stringify(perms || null);
  const hit = installCache[key];
  if (hit && hit.expires - Date.now() >= 5 * 60000) return hit;
  const jwt = 'Bearer ' + await appJwt(env);
  let kind = 'user';
  let inst = await call('/users/' + encodeURIComponent(owner) + '/installation', jwt);
  if (inst.status === 404) { kind = 'org'; inst = await call('/orgs/' + encodeURIComponent(owner) + '/installation', jwt); }
  if (!inst.ok) { const e = new Error('The app isn’t installed on ' + owner + ' (GitHub answered ' + inst.status + ').'); e.gh = true; throw e; }
  const id = (await inst.json()).id;
  const tok = await call('/app/installations/' + id + '/access_tokens', jwt, perms
    ? { method: 'POST', body: JSON.stringify({ permissions: perms }) } : { method: 'POST' });
  if (!tok.ok) { const e = new Error('GitHub refused an installation token (' + tok.status + ').'); e.gh = true; throw e; }
  const t = await tok.json();
  installCache[key] = { token: t.token, kind, expires: Date.parse(t.expires_at) || Date.now() + 3600000 };
  return installCache[key];
}

// Who a Signoff sign-in belongs to, checked with the app's client id and secret (a token from another
// app, or a pasted personal token, is refused). Returns the lowercased login, or a Response to send.
async function whoIs(env, call, accessToken, origin) {
  const me = await call('/applications/' + encodeURIComponent(env.GITHUB_CLIENT_ID) + '/token',
    'Basic ' + btoa(env.GITHUB_CLIENT_ID + ':' + env.GITHUB_CLIENT_SECRET),
    { method: 'POST', body: JSON.stringify({ access_token: accessToken }) });
  if (me.status === 404 || me.status === 422) return fail(401, 'bad_token', 'That isn’t a live Signoff sign-in.', origin);
  if (!me.ok) return fail(502, 'github_error', 'GitHub answered ' + me.status + '.', origin);
  const login = String(((await me.json()).user || {}).login || '').toLowerCase();
  if (!login) return fail(502, 'github_error', 'GitHub didn’t say who you are.', origin);
  return login;
}

function ghHeaders(auth) {
  return {
    'Accept': 'application/vnd.github+json',
    'Content-Type': 'application/json',
    'Authorization': auth,
    'User-Agent': USER_AGENT,
    'X-GitHub-Api-Version': '2022-11-28',
  };
}

async function invitations(env, accessToken, origin, fetchImpl) {
  let calls = 0;
  async function call(url, auth, init) {
    if (calls >= MAX_CALLS) { const e = new Error('budget'); e.budget = true; throw e; }
    calls++;
    return fetchImpl(GITHUB_API + url, Object.assign({ headers: ghHeaders(auth) }, init || {}));
  }
  const owner = String(env.INVITE_OWNER).toLowerCase();
  try {
    // 1. Who is asking, and that the token is this app's (a pasted token lists its own invitations):
    // GitHub's "check a token", with the app's client id and secret. Only their invitations come back.
    const login = await whoIs(env, call, accessToken, origin);
    if (typeof login !== 'string') return login;

    // 2. The app's installation on the owner, and a read-only token for it.
    const inst = 'Bearer ' + (await installation(env, call, { administration: 'read', metadata: 'read' })).token;

    // 3. The private repos (public ones the person's own token already lists), newest first.
    let repos = [], partial = false;
    for (let page = 1; page <= 10; page++) {
      const r = await call('/installation/repositories?per_page=100&page=' + page, inst);
      if (!r.ok) return fail(502, 'github_error', 'GitHub answered ' + r.status + ' listing repositories.', origin);
      const list = (await r.json()).repositories || [];
      repos = repos.concat(list);
      if (list.length < 100) break;
    }
    repos = repos.filter((r) => r.private && r.owner && String(r.owner.login).toLowerCase() === owner)
      .sort((a, b) => String(b.created_at || '').localeCompare(String(a.created_at || '')));

    // 4. Each one's pending invitations, keeping the caller's.
    const out = [];
    for (let i = 0; i < repos.length;) {
      const room = MAX_CALLS - calls;
      if (room <= 0) { partial = true; break; }
      const batch = repos.slice(i, i + Math.min(SCAN_BATCH, room));
      i += batch.length;
      const answers = await Promise.all(batch.map((r) => call('/repos/' + r.full_name + '/invitations?per_page=100', inst)
        .then(async (res) => (res.ok ? { r, list: await res.json() } : { r, list: [] }))));
      answers.forEach(({ r, list }) => {
        (Array.isArray(list) ? list : []).forEach((inv) => {
          if (inv && inv.invitee && String(inv.invitee.login).toLowerCase() === login && !inv.expired) {
            out.push({ id: inv.id, repo: r.full_name, created_at: inv.created_at || null });
          }
        });
      });
    }
    return reply(200, { login, invitations: out, partial }, origin);
  } catch (e) {
    if (e && e.budget) return fail(502, 'github_error', 'Too many repositories to check at once.', origin);
    if (e && e.gh) return fail(502, 'github_error', e.message, origin);
    return fail(502, 'github_unreachable', 'Could not reach GitHub. Try again.', origin);
  }
}

// ── /projects ─────────────────────────────────────────────────────────────────────────────────────
// Loom's customer projects (loom/docs/projects.md): one private repo per project, loom-project-<slug>,
// under INVITE_OWNER. A person's own sign-in can't create a repo there, so the Worker does it as the app,
// for someone already on one of the suite's rosters (PROJECT_ROSTERS), and invites them and the FTEs.
// It never adds anyone to a project that exists already: naming one isn't a way in.

const PROJECT_PREFIX = 'loom-project-';
const DEFAULT_ROSTERS = 'ee_design_review_data/users.json loom_data/users.json';
const DEFAULT_LIMIT = 10;   // projects one person who isn't an FTE may create

export function projectSlug(name) {
  return String(name || '').normalize('NFKD').replace(/[̀-ͯ]/g, '').toLowerCase()
    .replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 60).replace(/-+$/, '');
}
function cleanName(v) {
  if (typeof v !== 'string') return null;
  const s = v.replace(/\s+/g, ' ').trim();
  return s && s.length <= 80 && !/[\u0000-\u001f\u007f]/.test(s) && projectSlug(s) ? s : null;
}
function b64Utf8(text) {
  const bytes = new TextEncoder().encode(text);
  let s = '';
  for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
  return btoa(s);
}
// The suite's rosters (PROJECT_ROSTERS), read as the app: whether `login` is on one, whether they're an
// FTE, and every FTE. The owner counts as both. { known, fte, ftes } or { error }.
async function rosters(env, call, auth, login) {
  const owner = String(env.INVITE_OWNER).toLowerCase();
  const ftes = new Set();
  let known = login === owner, fte = login === owner;
  for (const path of list(env.PROJECT_ROSTERS || DEFAULT_ROSTERS)) {
    const [r, ...rest] = path.split('/');
    const res = await call('/repos/' + owner + '/' + r + '/contents/' + rest.join('/'), auth, null, 'application/vnd.github.raw+json');
    if (res.status === 404) continue;
    if (!res.ok) return { error: 'GitHub answered ' + res.status + ' reading ' + r + '.' };
    let roster = null;
    try { roster = JSON.parse(await res.text()); } catch (e) { roster = null; }
    Object.entries((roster && roster.users) || {}).forEach(([k, u]) => {
      if (!u || u.deleted) return;
      const who = String(u.login || k).toLowerCase();
      if (who === login) known = true;
      if (u.role === 'fte') { ftes.add(who); if (who === login) fte = true; }
    });
  }
  return { known, fte, ftes };
}

// A created-by mark in the repo's description, so counting a person's projects is one repo listing.
const madeBy = (login) => 'Loom project, created by @' + login;

async function createProject(env, accessToken, rawName, origin, fetchImpl) {
  let calls = 0;
  async function call(url, auth, init, accept) {
    if (calls >= MAX_CALLS) { const e = new Error('budget'); e.budget = true; throw e; }
    calls++;
    const headers = ghHeaders(auth);
    if (accept) headers.Accept = accept;
    return fetchImpl(GITHUB_API + url, Object.assign({}, init || {}, { headers }));
  }
  const name = cleanName(rawName);
  if (!name) return fail(400, 'bad_request', 'A project name of 1 to 80 characters, with a letter or digit, is required.', origin);
  const owner = String(env.INVITE_OWNER).toLowerCase();
  const slug = projectSlug(name), repo = PROJECT_PREFIX + slug, full = owner + '/' + repo;
  // Once the repo exists, anything that stops short of the caller's own invitation takes it away again
  // (outside the call budget): a project nobody can reach would answer every retry with "exists".
  let made = null;
  const undo = async () => {
    if (!made) return;
    try { await fetchImpl(GITHUB_API + '/repos/' + full, { method: 'DELETE', headers: ghHeaders(made) }); } catch (e) { /* best effort */ }
  };
  try {
    const login = await whoIs(env, call, accessToken, origin);
    if (typeof login !== 'string') return login;
    // All the app has: creating a repo, writing its first file, and inviting people.
    const inst = await installation(env, call, null), auth = 'Bearer ' + inst.token;

    // 1. Only someone on a roster may create a project; FTEs come from the same files.
    const ros = await rosters(env, call, auth, login);
    if (ros.error) return fail(502, 'github_error', ros.error, origin);
    const { known, fte, ftes } = ros;
    if (!known) return fail(403, 'not_on_roster', 'Ask someone at Dovetail to add you in People & access before you create a project.', origin);

    // 2. A project that exists already is a conflict, never a way in.
    const there = await call('/repos/' + full, auth);
    if (there.ok) return fail(409, 'exists', 'There is already a project named like that.', origin);
    if (there.status !== 404) return fail(502, 'github_error', 'GitHub answered ' + there.status + '.', origin);

    // 3. A limit on how many one person makes (FTEs have none).
    if (!fte) {
      let mine = 0;
      for (let page = 1; page <= 10; page++) {
        const r = await call('/installation/repositories?per_page=100&page=' + page, auth);
        if (!r.ok) return fail(502, 'github_error', 'GitHub answered ' + r.status + ' listing repositories.', origin);
        const got = (await r.json()).repositories || [];
        mine += got.filter((x) => String(x.name).startsWith(PROJECT_PREFIX) && String(x.description || '') === madeBy(login)).length;
        if (got.length < 100) break;
      }
      const limit = Number(env.PROJECT_LIMIT) > 0 ? Number(env.PROJECT_LIMIT) : DEFAULT_LIMIT;
      if (mine >= limit) return fail(429, 'limit', 'You have created ' + mine + ' projects, the most allowed. Ask someone at Dovetail.', origin);
    }

    // 4. The repo, private, with project.json as its first commit.
    const create = await call(inst.kind === 'org' ? '/orgs/' + owner + '/repos' : '/user/repos', auth, {
      method: 'POST',
      body: JSON.stringify({ name: repo, private: true, description: madeBy(login), has_issues: false, has_wiki: false, has_projects: false, auto_init: false }),
    });
    if (create.status === 422) return fail(409, 'exists', 'There is already a project named like that.', origin);
    if (create.status !== 201) return fail(502, 'github_error', 'GitHub answered ' + create.status + ' creating the repository.', origin);
    made = auth;
    const createdAt = new Date().toISOString();
    const doc = { schema: 1, name, slug, createdAt, createdBy: login };
    const put = await call('/repos/' + full + '/contents/project.json', auth, {
      method: 'PUT',
      body: JSON.stringify({ message: 'Loom: new project', content: b64Utf8(JSON.stringify(doc, null, 2) + '\n') }),
    });
    if (put.status !== 201) {
      await undo();
      return fail(502, 'github_error', 'GitHub answered ' + put.status + ' writing project.json; nothing was kept.', origin);
    }

    // 5. Invitations: the person who asked, and every FTE (the owner already has it). The caller's must
    // go through; an FTE's that fails is only reported. `permission` is for organization repos only.
    const invite = (who) => call('/repos/' + full + '/collaborators/' + encodeURIComponent(who), auth,
      { method: 'PUT', body: JSON.stringify(inst.kind === 'org' ? { permission: 'push' } : {}) });
    const ok = (r) => r.status === 201 || r.status === 204;
    const invited = [], notInvited = [];
    if (login !== owner) {
      if (!ok(await invite(login))) {
        await undo();
        return fail(502, 'github_error', 'GitHub wouldn’t invite you to the new project, so it was taken away again.', origin);
      }
      invited.push(login);
    }
    made = null;   // from here the project stands
    for (const who of [...ftes].filter((x) => x !== login && x !== owner)) {
      try { (ok(await invite(who)) ? invited : notInvited).push(who); } catch (e) { notInvited.push(who); }
    }
    return reply(201, { login, project: { name, slug, repo: full, createdAt, createdBy: login }, invited, notInvited }, origin);
  } catch (e) {
    await undo();
    if (e && e.budget) return fail(502, 'github_error', 'Too many calls to GitHub at once.', origin);
    if (e && e.gh) return fail(502, 'github_error', e.message, origin);
    return fail(502, 'github_unreachable', 'Could not reach GitHub. Try again.', origin);
  }
}

// ── /project-people ───────────────────────────────────────────────────────────────────────────────
// Who is on a Loom customer project, and changing it (Chris, 2026-12-15: any FTE and the project's creator
// may add or remove people; Loom's tab in People & access). Only the owner can change collaborators on a
// personal account's repo, so the app does it. { access_token, project: <slug>, action: 'list' | 'add' |
// 'remove', login }.
// - list: anyone on the project (a collaborator) sees its people and pending invitations.
// - add: an FTE or the creator invites a GitHub user (write access).
// - remove: an FTE or the creator takes someone off (their access and any pending invitation). Never the
//   owner, and a creator who isn't an FTE can't take an FTE off.
const LOGIN_RE = /^[a-z0-9](?:[a-z0-9]|-(?=[a-z0-9])){0,38}$/;

async function projectPeople(env, accessToken, data, origin, fetchImpl) {
  let calls = 0;
  async function call(url, auth, init, accept) {
    if (calls >= MAX_CALLS) { const e = new Error('budget'); e.budget = true; throw e; }
    calls++;
    const headers = ghHeaders(auth);
    if (accept) headers.Accept = accept;
    return fetchImpl(GITHUB_API + url, Object.assign({}, init || {}, { headers }));
  }
  const action = data.action;
  if (!['list', 'add', 'remove'].includes(action)) return fail(400, 'bad_request', 'action must be list, add, or remove.', origin);
  const slug = typeof data.project === 'string' ? data.project : '';
  if (!slug || projectSlug(slug) !== slug) return fail(400, 'bad_request', 'project must be a project’s slug.', origin);
  const who = typeof data.login === 'string' ? data.login.trim().replace(/^@/, '').toLowerCase() : '';
  if (action !== 'list' && !LOGIN_RE.test(who)) return fail(400, 'bad_request', 'login must be a GitHub username.', origin);
  const owner = String(env.INVITE_OWNER).toLowerCase(), full = owner + '/' + PROJECT_PREFIX + slug;
  try {
    const login = await whoIs(env, call, accessToken, origin);
    if (typeof login !== 'string') return login;
    const inst = await installation(env, call, null), auth = 'Bearer ' + inst.token;

    // The project: it exists, and who made it.
    const pj = await call('/repos/' + full + '/contents/project.json', auth, null, 'application/vnd.github.raw+json');
    if (pj.status === 404) return fail(404, 'no_project', 'There is no such project.', origin);
    if (!pj.ok) return fail(502, 'github_error', 'GitHub answered ' + pj.status + ' reading the project.', origin);
    let doc = null;
    try { doc = JSON.parse(await pj.text()); } catch (e) { doc = null; }
    const createdBy = String((doc && doc.createdBy) || '').toLowerCase();

    const ros = await rosters(env, call, auth, login);
    if (ros.error) return fail(502, 'github_error', ros.error, origin);
    // Who is on it now: collaborators and pending invitations.
    async function people() {
      const c = await call('/repos/' + full + '/collaborators?per_page=100&affiliation=direct', auth);
      if (!c.ok) { const e = new Error('GitHub answered ' + c.status + ' listing the project’s people.'); e.gh = true; throw e; }
      const i = await call('/repos/' + full + '/invitations?per_page=100', auth);
      if (!i.ok) { const e = new Error('GitHub answered ' + i.status + ' listing invitations.'); e.gh = true; throw e; }
      const members = ((await c.json()) || []).map((u) => String(u.login).toLowerCase());
      const invites = ((await i.json()) || []).filter((v) => v && v.invitee && !v.expired)
        .map((v) => ({ id: v.id, login: String(v.invitee.login).toLowerCase() }));
      return { members, invites };
    }
    const now = await people();
    const onIt = login === owner || now.members.includes(login);
    // The creator manages only while still on it (taken off by staff, they can't invite themselves back)
    // and still on a roster.
    const manage = ros.fte || (!!createdBy && login === createdBy && onIt && ros.known);
    if (!onIt && !manage) return fail(403, 'not_member', 'You aren’t on this project.', origin);

    if (action !== 'list') {
      if (!manage) return fail(403, 'not_allowed', 'Only Dovetail staff and the person who made this project can change who is on it.', origin);
      if (who === owner) return fail(403, 'owner', 'The account that owns the projects is always on them.', origin);
      if (action === 'add') {
        const r = await call('/repos/' + full + '/collaborators/' + encodeURIComponent(who), auth,
          { method: 'PUT', body: JSON.stringify(inst.kind === 'org' ? { permission: 'push' } : {}) });
        if (r.status === 404 || r.status === 422) return fail(404, 'no_user', 'GitHub has no user ' + who + '.', origin);
        if (r.status !== 201 && r.status !== 204) return fail(502, 'github_error', 'GitHub answered ' + r.status + ' inviting ' + who + '.', origin);
      } else {
        if (!ros.fte && ros.ftes.has(who)) return fail(403, 'not_allowed', 'Only Dovetail staff can take staff off a project.', origin);
        if (now.members.includes(who)) {
          const r = await call('/repos/' + full + '/collaborators/' + encodeURIComponent(who), auth, { method: 'DELETE' });
          if (r.status !== 204 && r.status !== 404) return fail(502, 'github_error', 'GitHub answered ' + r.status + ' removing ' + who + '.', origin);
        }
        for (const v of now.invites.filter((x) => x.login === who)) {
          const r = await call('/repos/' + full + '/invitations/' + v.id, auth, { method: 'DELETE' });
          if (r.status !== 204 && r.status !== 404) return fail(502, 'github_error', 'GitHub answered ' + r.status + ' cancelling ' + who + '’s invitation.', origin);
        }
      }
    }
    const after = action === 'list' ? now : await people();
    const out = after.members.map((l) => ({ login: l, state: 'member' }))
      .concat(after.invites.filter((v) => !after.members.includes(v.login)).map((v) => ({ login: v.login, state: 'invited' })));
    if (!out.some((p) => p.login === owner)) out.unshift({ login: owner, state: 'member' });
    out.forEach((p) => { p.fte = p.login === owner || ros.ftes.has(p.login); p.creator = p.login === createdBy; });
    return reply(200, { login, project: { slug, repo: full, name: String((doc && doc.name) || slug), createdBy }, canManage: manage, staff: ros.fte, people: out }, origin);
  } catch (e) {
    if (e && e.budget) return fail(502, 'github_error', 'Too many calls to GitHub at once.', origin);
    if (e && e.gh) return fail(502, 'github_error', e.message, origin);
    return fail(502, 'github_unreachable', 'Could not reach GitHub. Try again.', origin);
  }
}

export async function handle(request, env, fetchImpl) {
  fetchImpl = fetchImpl || fetch;
  if (!env.GITHUB_CLIENT_ID || !env.GITHUB_CLIENT_SECRET) {
    return fail(500, 'not_configured', 'The Worker has no client id or secret.', null);
  }
  const url = new URL(request.url);
  const origin = request.headers.get('Origin') || '';
  const allowed = list(env.ALLOWED_ORIGINS).includes(origin);

  // No CORS headers for a page that isn't ours, so its browser refuses to read any answer.
  if (!allowed) return fail(403, 'origin_not_allowed', 'This origin may not use signoff-auth.', null);

  const route = url.pathname.replace(/\/+$/, '');
  if (!['/exchange', '/refresh', '/revoke', '/invitations', '/projects', '/project-people'].includes(route)) return fail(404, 'not_found', 'No such route.', origin);
  if (request.method === 'OPTIONS') return new Response(null, { status: 204, headers: corsHeaders(origin) });
  if (request.method !== 'POST') return fail(405, 'method_not_allowed', 'Use POST.', origin);

  const parsed = await readJson(request);
  if (parsed.error) return fail(400, 'bad_request', parsed.error, origin);
  const data = parsed.data;

  if (route === '/exchange') {
    const code = field(data, 'code');
    const verifier = field(data, 'code_verifier');
    const redirect = typeof data.redirect_uri === 'string' ? data.redirect_uri : '';
    if (!code || !verifier) return fail(400, 'bad_request', 'code and code_verifier are required.', origin);
    if (!list(env.ALLOWED_REDIRECTS).includes(redirect)) return fail(400, 'bad_request', 'redirect_uri is not allowed.', origin);
    return tokenCall(env, { code, code_verifier: verifier, redirect_uri: redirect }, origin, fetchImpl);
  }
  if (route === '/refresh') {
    const refresh = field(data, 'refresh_token');
    if (!refresh) return fail(400, 'bad_request', 'refresh_token is required.', origin);
    return tokenCall(env, { grant_type: 'refresh_token', refresh_token: refresh }, origin, fetchImpl);
  }
  const token = field(data, 'access_token');
  if (!token) return fail(400, 'bad_request', 'access_token is required.', origin);
  if (route === '/invitations' || route === '/projects' || route === '/project-people') {
    if (!env.GITHUB_APP_ID || !env.GITHUB_APP_PRIVATE_KEY || !env.INVITE_OWNER) {
      return fail(501, 'not_configured', 'This Worker doesn’t act as the app (no app id, private key, or owner).', origin);
    }
    if (route === '/project-people') return projectPeople(env, token, data, origin, fetchImpl);
    return route === '/projects' ? createProject(env, token, data.name, origin, fetchImpl) : invitations(env, token, origin, fetchImpl);
  }
  return revoke(env, token, origin, fetchImpl);
}

export default {
  fetch(request, env) { return handle(request, env); },
};

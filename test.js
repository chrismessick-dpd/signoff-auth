// Tests for worker.js. Run: node test.js (Node 18 or later; no packages).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { handle } from './worker.js';

const ORIGIN = 'https://pages.example';
const REDIRECT = 'https://pages.example/signoff/auth.html';
const ENV = {
  GITHUB_CLIENT_ID: 'Iv1.testclient',
  GITHUB_CLIENT_SECRET: 'test-secret',
  ALLOWED_ORIGINS: ORIGIN + ' http://localhost:8774',
  ALLOWED_REDIRECTS: REDIRECT,
};
const VERIFIER = 'v'.repeat(43);

function req(path, body, opts = {}) {
  const headers = { 'Content-Type': 'application/json' };
  if (opts.origin !== null) headers.Origin = opts.origin || ORIGIN;
  return new Request('https://signoff-auth.example' + path, {
    method: opts.method || 'POST',
    headers,
    body: opts.method === 'OPTIONS' || opts.method === 'GET' ? undefined : (typeof body === 'string' ? body : JSON.stringify(body)),
  });
}

// A fake GitHub that records what it was asked.
function github(answer) {
  const calls = [];
  const fn = async (url, init) => {
    calls.push({ url, init, body: init.body instanceof URLSearchParams ? Object.fromEntries(init.body) : init.body });
    return typeof answer === 'function' ? answer(url, init) : answer;
  };
  fn.calls = calls;
  return fn;
}
const json = (status, data) => new Response(JSON.stringify(data), { status, headers: { 'Content-Type': 'application/json' } });
const TOKENS = { access_token: 'ghu_abc', expires_in: 28800, refresh_token: 'ghr_def', refresh_token_expires_in: 15897600, token_type: 'bearer', scope: '', extra: 'dropped' };

test('exchange swaps a code for tokens, with the secret and PKCE verifier', async () => {
  const gh = github(json(200, TOKENS));
  const res = await handle(req('/exchange', { code: 'abc123', code_verifier: VERIFIER, redirect_uri: REDIRECT }), ENV, gh);
  assert.equal(res.status, 200);
  assert.equal(res.headers.get('Access-Control-Allow-Origin'), ORIGIN);
  assert.equal(res.headers.get('Cache-Control'), 'no-store');
  const out = await res.json();
  assert.equal(out.access_token, 'ghu_abc');
  assert.equal(out.refresh_token, 'ghr_def');
  assert.equal(out.extra, undefined);
  assert.equal(gh.calls.length, 1);
  assert.equal(gh.calls[0].url, 'https://github.com/login/oauth/access_token');
  assert.deepEqual(gh.calls[0].body, { client_id: 'Iv1.testclient', client_secret: 'test-secret', code: 'abc123', code_verifier: VERIFIER, redirect_uri: REDIRECT });
});

test('refresh sends grant_type=refresh_token', async () => {
  const gh = github(json(200, TOKENS));
  const res = await handle(req('/refresh', { refresh_token: 'ghr_old' }), ENV, gh);
  assert.equal(res.status, 200);
  assert.equal(gh.calls[0].body.grant_type, 'refresh_token');
  assert.equal(gh.calls[0].body.refresh_token, 'ghr_old');
});

test("GitHub's 200-with-error comes back as 400 with its error", async () => {
  const gh = github(json(200, { error: 'bad_refresh_token', error_description: 'The refresh token passed is incorrect or expired.' }));
  const res = await handle(req('/refresh', { refresh_token: 'ghr_old' }), ENV, gh);
  assert.equal(res.status, 400);
  assert.equal((await res.json()).error, 'bad_refresh_token');
});

test('revoke calls DELETE /applications/{client_id}/token with basic auth', async () => {
  const gh = github(new Response(null, { status: 204 }));
  const res = await handle(req('/revoke', { access_token: 'ghu_abc' }), ENV, gh);
  assert.equal(res.status, 200);
  assert.deepEqual(await res.json(), { revoked: true });
  const call = gh.calls[0];
  assert.equal(call.url, 'https://api.github.com/applications/Iv1.testclient/token');
  assert.equal(call.init.method, 'DELETE');
  assert.equal(call.init.headers.Authorization, 'Basic ' + btoa('Iv1.testclient:test-secret'));
  assert.deepEqual(JSON.parse(call.body), { access_token: 'ghu_abc' });
});

test('revoking an unknown token still counts as signed out', async () => {
  const res = await handle(req('/revoke', { access_token: 'ghu_gone' }), ENV, github(new Response(null, { status: 404 })));
  assert.equal(res.status, 200);
});

test('a foreign origin is refused with no CORS headers, and GitHub is never called', async () => {
  const gh = github(json(200, TOKENS));
  for (const origin of ['https://evil.example', null]) {
    const res = await handle(req('/refresh', { refresh_token: 'ghr_old' }, { origin }), ENV, gh);
    assert.equal(res.status, 403);
    assert.equal(res.headers.get('Access-Control-Allow-Origin'), null);
  }
  assert.equal(gh.calls.length, 0);
});

test('preflight from an allowed origin', async () => {
  const res = await handle(req('/exchange', null, { method: 'OPTIONS', origin: 'http://localhost:8774' }), ENV, github(null));
  assert.equal(res.status, 204);
  assert.equal(res.headers.get('Access-Control-Allow-Origin'), 'http://localhost:8774');
});

test('only its routes, only POST', async () => {
  const gh = github(json(200, TOKENS));
  assert.equal((await handle(req('/user', { a: 1 }), ENV, gh)).status, 404);
  assert.equal((await handle(req('/login/oauth/access_token', { a: 1 }), ENV, gh)).status, 404);
  assert.equal((await handle(req('/refresh', null, { method: 'GET' }), ENV, gh)).status, 405);
  assert.equal(gh.calls.length, 0);
});

test('bad input is refused before GitHub is called', async () => {
  const gh = github(json(200, TOKENS));
  const cases = [
    req('/exchange', { code: 'abc', code_verifier: VERIFIER, redirect_uri: 'https://evil.example/cb' }),
    req('/exchange', { code: 'abc', code_verifier: 'short', redirect_uri: REDIRECT }),
    req('/exchange', { code: 'a b', code_verifier: VERIFIER, redirect_uri: REDIRECT }),
    req('/exchange', { code_verifier: VERIFIER, redirect_uri: REDIRECT }),
    req('/refresh', { refresh_token: 42 }),
    req('/refresh', 'not json'),
    req('/refresh', [1, 2]),
    req('/refresh', { refresh_token: 'x'.repeat(5000) }),
    req('/revoke', {}),
  ];
  for (const r of cases) assert.equal((await handle(r, ENV, gh)).status, 400);
  assert.equal(gh.calls.length, 0);
});

test('a GitHub outage is a 502, never a crash', async () => {
  const down = async () => { throw new Error('network'); };
  assert.equal((await handle(req('/refresh', { refresh_token: 'ghr_old' }), ENV, down)).status, 502);
  assert.equal((await handle(req('/refresh', { refresh_token: 'ghr_old' }), ENV, github(new Response('<html>', { status: 500 })))).status, 502);
});

test('an unconfigured Worker says so', async () => {
  const res = await handle(req('/refresh', { refresh_token: 'ghr_old' }), { ALLOWED_ORIGINS: ORIGIN }, github(null));
  assert.equal(res.status, 500);
  assert.equal((await res.json()).error, 'not_configured');
});

test('the secret never appears in any answer', async () => {
  const gh = github(json(200, { ...TOKENS, client_secret: 'test-secret' }));
  const res = await handle(req('/exchange', { code: 'abc', code_verifier: VERIFIER, redirect_uri: REDIRECT }), ENV, gh);
  assert.ok(!(await res.text()).includes('test-secret'));
});

// ── /invitations ──
import { generateKeyPairSync, createVerify } from 'node:crypto';
import { _forgetInstallation, pemToPkcs8 } from './worker.js';

const KEYS = generateKeyPairSync('rsa', { modulusLength: 2048 });
const PKCS1 = KEYS.privateKey.export({ type: 'pkcs1', format: 'pem' });   // GitHub's format
const IENV = { ...ENV, GITHUB_APP_ID: '123456', GITHUB_APP_PRIVATE_KEY: PKCS1, INVITE_OWNER: 'acme' };

function inviteGithub(opts = {}) {
  const repos = opts.repos || [
    { full_name: 'acme/data', private: true, owner: { login: 'acme' }, created_at: '2026-01-01T00:00:00Z' },
    { full_name: 'acme/review-x', private: true, owner: { login: 'acme' }, created_at: '2026-06-01T00:00:00Z' },
    { full_name: 'acme/tool', private: false, owner: { login: 'acme' }, created_at: '2026-02-01T00:00:00Z' },
  ];
  const invites = opts.invites || {
    'acme/data': [{ id: 11, invitee: { login: 'Bob' } }, { id: 12, invitee: { login: 'cat' } }],
    'acme/review-x': [{ id: 13, invitee: { login: 'bob' } }, { id: 14, invitee: { login: 'bob' }, expired: true }],
    'acme/tool': [{ id: 15, invitee: { login: 'bob' } }],
  };
  return github((url, init) => {
    const p = url.replace('https://api.github.com', '');
    const auth = init.headers.Authorization;
    if (p === '/applications/Iv1.testclient/token') {
      if (auth !== 'Basic ' + btoa('Iv1.testclient:test-secret') || init.method !== 'POST') return json(401, {});
      return JSON.parse(init.body).access_token === 'ghu_bob' ? json(200, { user: { login: 'Bob' } }) : json(404, { message: 'Not Found' });
    }
    if (p === '/users/acme/installation') return json(200, { id: 77 });
    if (p === '/app/installations/77/access_tokens') return json(201, { token: 'ghs_inst', expires_at: new Date(Date.now() + 3600e3).toISOString() });
    if (p.startsWith('/installation/repositories')) return auth === 'Bearer ghs_inst' ? json(200, { repositories: repos }) : json(401, {});
    const m = p.match(/^\/repos\/(.+)\/invitations/);
    if (m) return auth === 'Bearer ghs_inst' ? json(200, invites[m[1]] || []) : json(401, {});
    return json(404, {});
  });
}

test('invitations: only the caller’s, only private repos, newest repo first, none expired', async () => {
  _forgetInstallation();
  const gh = inviteGithub();
  const res = await handle(req('/invitations', { access_token: 'ghu_bob' }), IENV, gh);
  assert.equal(res.status, 200);
  const out = await res.json();
  assert.equal(out.login, 'bob');
  assert.deepEqual(out.invitations.map((i) => [i.id, i.repo]), [[13, 'acme/review-x'], [11, 'acme/data']]);
  assert.equal(out.partial, false);
  assert.ok(!gh.calls.some((c) => c.url.includes('/repos/acme/tool/')), 'public repos are left to the person’s own token');
});

test('invitations: the app JWT is RS256, signed by the key, issued by the app id', async () => {
  _forgetInstallation();
  const gh = inviteGithub();
  await handle(req('/invitations', { access_token: 'ghu_bob' }), IENV, gh);
  const call = gh.calls.find((c) => c.url.endsWith('/users/acme/installation'));
  const jwt = call.init.headers.Authorization.replace('Bearer ', '');
  const [h, b, s] = jwt.split('.');
  assert.equal(JSON.parse(Buffer.from(h, 'base64url')).alg, 'RS256');
  const claims = JSON.parse(Buffer.from(b, 'base64url'));
  assert.equal(claims.iss, '123456');
  assert.ok(claims.exp - claims.iat <= 600);
  const v = createVerify('RSA-SHA256'); v.update(h + '.' + b);
  assert.ok(v.verify(KEYS.publicKey, Buffer.from(s, 'base64url')));
  const tokCall = gh.calls.find((c) => c.url.endsWith('/access_tokens'));
  assert.deepEqual(JSON.parse(tokCall.init.body).permissions, { administration: 'read', metadata: 'read' });
});

test('invitations: the installation token is reused while it lasts', async () => {
  _forgetInstallation();
  const gh = inviteGithub();
  await handle(req('/invitations', { access_token: 'ghu_bob' }), IENV, gh);
  await handle(req('/invitations', { access_token: 'ghu_bob' }), IENV, gh);
  assert.equal(gh.calls.filter((c) => c.url.endsWith('/access_tokens')).length, 1);
});

test('invitations: a token that isn’t this app’s is a 401 and the app is never asked', async () => {
  _forgetInstallation();
  const gh = inviteGithub();
  const res = await handle(req('/invitations', { access_token: 'ghp_classic' }), IENV, gh);
  assert.equal(res.status, 401);
  assert.equal(gh.calls.length, 1);
});

test('invitations: stays within the outgoing request budget and says it is partial', async () => {
  _forgetInstallation();
  const repos = Array.from({ length: 80 }, (_, i) => ({ full_name: 'acme/r' + i, private: true, owner: { login: 'acme' }, created_at: '2026-01-01T00:00:' + String(i % 60).padStart(2, '0') + 'Z' }));
  const gh = inviteGithub({ repos, invites: {} });
  const res = await handle(req('/invitations', { access_token: 'ghu_bob' }), IENV, gh);
  assert.equal(res.status, 200);
  assert.equal((await res.json()).partial, true);
  assert.ok(gh.calls.length <= 45, 'made ' + gh.calls.length + ' calls');
});

test('invitations: not configured is a 501, and the other routes still work', async () => {
  const res = await handle(req('/invitations', { access_token: 'ghu_bob' }), ENV, github(null));
  assert.equal(res.status, 501);
  assert.equal((await handle(req('/refresh', { refresh_token: 'ghr_old' }), ENV, github(json(200, TOKENS)))).status, 200);
});

// ── /projects ──
import { projectSlug } from './worker.js';

const ROSTERS = {
  ee_design_review_data: { users: { acme: { role: 'fte' }, ann: { role: 'fte' }, bob: { role: 'contractor' }, old: { role: 'fte', deleted: true } } },
  loom_data: { users: { cat: { login: 'Cat', role: 'client' } } },
};
// A fake GitHub for /projects. opts: org (the owner is an organization), exists (repo names already
// there), repos (the installation's repositories), putStatus, createStatus.
function projectGithub(opts = {}) {
  const made = new Set(opts.exists || []);
  return github((url, init) => {
    const p = url.replace('https://api.github.com', '');
    const auth = init.headers.Authorization, m = init.method || 'GET';
    if (p === '/applications/Iv1.testclient/token') {
      const t = JSON.parse(init.body).access_token;
      const who = { ghu_bob: 'Bob', ghu_ann: 'ann', ghu_eve: 'eve', ghu_acme: 'acme', ghu_cat: 'cat' }[t];
      return who ? json(200, { user: { login: who } }) : json(404, {});
    }
    if (p === '/users/acme/installation') return opts.org ? json(404, {}) : json(200, { id: 77 });
    if (p === '/orgs/acme/installation') return json(200, { id: 78 });
    if (/^\/app\/installations\/7[78]\/access_tokens$/.test(p)) return json(201, { token: 'ghs_all', expires_at: new Date(Date.now() + 3600e3).toISOString() });
    if (auth !== 'Bearer ghs_all') return json(401, {});
    const roster = p.match(/^\/repos\/acme\/(\w+)\/contents\/users\.json$/);
    if (roster) return ROSTERS[roster[1]] ? new Response(JSON.stringify(ROSTERS[roster[1]]), { status: 200 }) : json(404, {});
    if (p.startsWith('/installation/repositories')) return json(200, { repositories: opts.repos || [] });
    if ((p === '/user/repos' || p === '/orgs/acme/repos') && m === 'POST') {
      if (opts.createStatus) return json(opts.createStatus, {});
      const name = JSON.parse(init.body).name;
      made.add(name);
      return json(201, { full_name: 'acme/' + name });
    }
    const repo = p.match(/^\/repos\/acme\/([\w.-]+)$/);
    if (repo && m === 'GET') return made.has(repo[1]) ? json(200, { full_name: 'acme/' + repo[1] }) : json(404, {});
    if (repo && m === 'DELETE') { made.delete(repo[1]); return new Response(null, { status: 204 }); }
    if (/\/contents\/project\.json$/.test(p) && m === 'PUT') return json(opts.putStatus || 201, {});
    const collab = p.match(/\/collaborators\/(\w+)$/);
    if (collab && m === 'PUT') return new Response(null, { status: (opts.collab || {})[collab[1]] || 201 });
    return json(404, {});
  });
}
const proj = (token, name) => req('/projects', { access_token: token, name });
const posted = (gh, re, method) => gh.calls.filter((c) => re.test(c.url) && (c.init.method || 'GET') === method);

test('projects: a slug from any name', () => {
  assert.equal(projectSlug('  Pump & Valve — Rev B!! '), 'pump-valve-rev-b');
  assert.equal(projectSlug('Café Déjà Vu'), 'cafe-deja-vu');
  assert.equal(projectSlug('!!!'), '');
  assert.ok(projectSlug('x'.repeat(200)).length <= 60);
});

test('projects: a contractor on a roster creates one; it is private, starts with project.json, and invites them and the FTEs', async () => {
  _forgetInstallation();
  const gh = projectGithub();
  const res = await handle(proj('ghu_bob', 'Pump Cart'), IENV, gh);
  assert.equal(res.status, 201);
  const out = await res.json();
  assert.deepEqual(out.project.repo, 'acme/loom-project-pump-cart');
  assert.equal(out.project.name, 'Pump Cart');
  assert.deepEqual(out.invited.sort(), ['ann', 'bob']);   // not the owner, not a deleted FTE
  const create = posted(gh, /\/user\/repos$/, 'POST')[0];
  const body = JSON.parse(create.init.body);
  assert.equal(body.private, true);
  assert.equal(body.name, 'loom-project-pump-cart');
  assert.equal(body.description, 'Loom project, created by @bob');
  const put = posted(gh, /project\.json$/, 'PUT')[0];
  const doc = JSON.parse(Buffer.from(JSON.parse(put.init.body).content, 'base64').toString('utf8'));
  assert.deepEqual([doc.schema, doc.name, doc.slug, doc.createdBy], [1, 'Pump Cart', 'pump-cart', 'bob']);
  // A contractor's count is checked; the token asked for is the app's full one (it creates and invites).
  assert.equal(posted(gh, /\/installation\/repositories/, 'GET').length, 1);
  assert.equal(posted(gh, /access_tokens$/, 'POST')[0].init.body, undefined);
});

test('projects: someone on no roster is refused and nothing is created', async () => {
  _forgetInstallation();
  const gh = projectGithub();
  const res = await handle(proj('ghu_eve', 'Pump Cart'), IENV, gh);
  assert.equal(res.status, 403);
  assert.equal((await res.json()).error, 'not_on_roster');
  assert.equal(posted(gh, /\/user\/repos$/, 'POST').length, 0);
});

test('projects: Loom’s roster counts too, by its login field', async () => {
  _forgetInstallation();
  const res = await handle(proj('ghu_cat', 'Cat Things'), IENV, projectGithub());
  assert.equal(res.status, 201);
});

test('projects: an existing project is a 409, and nobody is invited to it', async () => {
  _forgetInstallation();
  const gh = projectGithub({ exists: ['loom-project-pump-cart'] });
  const res = await handle(proj('ghu_bob', 'pump  cart'), IENV, gh);
  assert.equal(res.status, 409);
  assert.equal(posted(gh, /\/collaborators\//, 'PUT').length, 0);
  assert.equal(posted(gh, /\/user\/repos$/, 'POST').length, 0);
});

test('projects: GitHub’s 422 on create (a race) is a 409 too', async () => {
  _forgetInstallation();
  const res = await handle(proj('ghu_bob', 'Pump Cart'), IENV, projectGithub({ createStatus: 422 }));
  assert.equal(res.status, 409);
});

test('projects: a contractor at the limit is refused; an FTE has none', async () => {
  _forgetInstallation();
  const repos = Array.from({ length: 3 }, (_, i) => ({ name: 'loom-project-p' + i, description: 'Loom project, created by @bob' }))
    .concat([{ name: 'loom-project-q', description: 'Loom project, created by @ann' }]);
  let gh = projectGithub({ repos });
  let res = await handle(proj('ghu_bob', 'One More'), { ...IENV, PROJECT_LIMIT: '3' }, gh);
  assert.equal(res.status, 429);
  assert.equal(posted(gh, /\/user\/repos$/, 'POST').length, 0);
  gh = projectGithub({ repos });
  res = await handle(proj('ghu_ann', 'One More'), { ...IENV, PROJECT_LIMIT: '1' }, gh);
  assert.equal(res.status, 201);
  assert.equal(posted(gh, /\/installation\/repositories/, 'GET').length, 0);
});

test('projects: if project.json can’t be written, the new repo is taken away again', async () => {
  _forgetInstallation();
  const gh = projectGithub({ putStatus: 409 });
  const res = await handle(proj('ghu_bob', 'Pump Cart'), IENV, gh);
  assert.equal(res.status, 502);
  assert.equal(posted(gh, /\/repos\/acme\/loom-project-pump-cart$/, 'DELETE').length, 1);
  assert.equal(posted(gh, /\/collaborators\//, 'PUT').length, 0);
});

test('projects: if the caller can’t be invited, the new repo is taken away again', async () => {
  _forgetInstallation();
  const gh = projectGithub({ collab: { bob: 403 } });
  const res = await handle(proj('ghu_bob', 'Pump Cart'), IENV, gh);
  assert.equal(res.status, 502);
  assert.equal(posted(gh, /\/repos\/acme\/loom-project-pump-cart$/, 'DELETE').length, 1);
});

test('projects: an FTE’s failed invitation is only reported', async () => {
  _forgetInstallation();
  const gh = projectGithub({ collab: { ann: 403 } });
  const res = await handle(proj('ghu_bob', 'Pump Cart'), IENV, gh);
  assert.equal(res.status, 201);
  const out = await res.json();
  assert.deepEqual([out.invited, out.notInvited], [['bob'], ['ann']]);
  assert.equal(posted(gh, /\/repos\/acme\/loom-project-pump-cart$/, 'DELETE').length, 0);
});

test('projects: a user account’s invitations send no permission; an organization’s say push', async () => {
  _forgetInstallation();
  let gh = projectGithub();
  await handle(proj('ghu_bob', 'Pump Cart'), IENV, gh);
  assert.deepEqual(JSON.parse(posted(gh, /\/collaborators\/bob$/, 'PUT')[0].init.body), {});
  _forgetInstallation();
  gh = projectGithub({ org: true });
  const res = await handle(proj('ghu_ann', 'Org Thing'), IENV, gh);
  assert.equal(res.status, 201);
  assert.equal(posted(gh, /\/orgs\/acme\/repos$/, 'POST').length, 1);
  assert.deepEqual(JSON.parse(posted(gh, /\/collaborators\/ann$/, 'PUT')[0].init.body), { permission: 'push' });
});

test('projects: bad names, a bad token, and no app settings', async () => {
  _forgetInstallation();
  for (const name of ['', '   ', '!!!', 'x'.repeat(81), 'bell\u0007here', 42]) {
    assert.equal((await handle(proj('ghu_bob', name), IENV, projectGithub())).status, 400, JSON.stringify(name));
  }
  assert.equal((await handle(proj('ghp_classic', 'Pump Cart'), IENV, projectGithub())).status, 401);
  assert.equal((await handle(proj('ghu_bob', 'Pump Cart'), ENV, github(null))).status, 501);
});

test('projects: the owner may create one and isn’t invited to their own repo', async () => {
  _forgetInstallation();
  const gh = projectGithub();
  const res = await handle(proj('ghu_acme', 'Owner Made'), IENV, gh);
  assert.equal(res.status, 201);
  assert.deepEqual((await res.json()).invited, ['ann']);
});

// ── /project-people ──
// One project, loom-project-pump-cart, made by bob: acme (the owner), bob, and ann on it, cat invited.
function peopleGithub(opts = {}) {
  const st = { members: ['acme', 'bob', 'ann'], invites: [{ id: 9, login: 'cat' }], nextId: 10 };
  const base = projectGithub(opts);
  const gh = github((url, init) => {
    const p = url.replace('https://api.github.com', ''), m = init.method || 'GET';
    const P = '/repos/acme/loom-project-pump-cart';
    if (init.headers.Authorization === 'Bearer ghs_all' && p.startsWith('/repos/acme/loom-project-')) {
      if (!p.startsWith(P + '/') ) return json(404, {});
      if (p === P + '/contents/project.json') return new Response(JSON.stringify({ schema: 1, name: 'Pump Cart', slug: 'pump-cart', createdBy: 'bob' }), { status: 200 });
      if (p.startsWith(P + '/collaborators?')) return json(200, st.members.map((l) => ({ login: l })));
      if (p.startsWith(P + '/invitations?')) return json(200, st.invites.map((v) => ({ id: v.id, invitee: { login: v.login } })));
      const c = p.match(/\/collaborators\/([\w-]+)$/);
      if (c && m === 'PUT') {
        if (c[1] === 'nobody') return json(404, {});
        if (st.members.includes(c[1])) return new Response(null, { status: 204 });
        st.invites.push({ id: st.nextId++, login: c[1] }); return new Response(null, { status: 201 });
      }
      if (c && m === 'DELETE') { st.members = st.members.filter((x) => x !== c[1]); return new Response(null, { status: 204 }); }
      const i = p.match(/\/invitations\/(\d+)$/);
      if (i && m === 'DELETE') { st.invites = st.invites.filter((v) => v.id !== Number(i[1])); return new Response(null, { status: 204 }); }
      return json(404, {});
    }
    return base(url, init);
  });
  gh.st = st;
  return gh;
}
const ppl = (token, action, login, project) => req('/project-people', { access_token: token, project: project || 'pump-cart', action, login });

test('project-people: anyone on it lists its people, with pending invitations, FTEs, and the creator marked', async () => {
  _forgetInstallation();
  const res = await handle(ppl('ghu_bob', 'list'), IENV, peopleGithub());
  assert.equal(res.status, 200);
  const out = await res.json();
  assert.deepEqual(out.people, [
    { login: 'acme', state: 'member', fte: true, creator: false },
    { login: 'bob', state: 'member', fte: false, creator: true },
    { login: 'ann', state: 'member', fte: true, creator: false },
    { login: 'cat', state: 'invited', fte: false, creator: false },
  ]);
  assert.equal(out.canManage, true);
  assert.equal(out.project.name, 'Pump Cart');
});

test('project-people: someone not on it can’t list it; an FTE can, and manage it', async () => {
  _forgetInstallation();
  const gh = peopleGithub();
  gh.st.members = ['acme', 'bob'];
  assert.equal((await handle(ppl('ghu_cat', 'list'), IENV, gh)).status, 403);
  const res = await handle(ppl('ghu_ann', 'list'), IENV, gh);
  assert.equal(res.status, 200);
  assert.equal((await res.json()).canManage, true);
});

test('project-people: the creator adds and removes people; removing cancels a pending invitation', async () => {
  _forgetInstallation();
  const gh = peopleGithub();
  let res = await handle(ppl('ghu_bob', 'add', '@Eve'), IENV, gh);
  assert.equal(res.status, 200);
  assert.ok((await res.json()).people.some((p) => p.login === 'eve' && p.state === 'invited'));
  const put = posted(gh, /\/collaborators\/eve$/, 'PUT')[0];
  assert.equal(put.init.body, '{}');   // a user account's repo takes no permission
  res = await handle(ppl('ghu_bob', 'remove', 'cat'), IENV, gh);
  assert.equal(res.status, 200);
  assert.deepEqual(gh.st.invites.map((v) => v.login), ['eve']);
  assert.equal(posted(gh, /\/collaborators\/cat$/, 'DELETE').length, 0, 'not a collaborator yet: only the invitation goes');
});

test('project-people: an FTE removes a member', async () => {
  _forgetInstallation();
  const gh = peopleGithub();
  const res = await handle(ppl('ghu_ann', 'remove', 'bob'), IENV, gh);
  assert.equal(res.status, 200);
  assert.deepEqual(gh.st.members, ['acme', 'ann']);
});

test('project-people: a creator taken off by staff can’t invite themselves back', async () => {
  _forgetInstallation();
  const gh = peopleGithub();
  assert.equal((await handle(ppl('ghu_ann', 'remove', 'bob'), IENV, gh)).status, 200);
  for (const action of ['list', 'add']) {
    const res = await handle(ppl('ghu_bob', action, 'bob'), IENV, gh);
    assert.equal(res.status, 403, action);
  }
  assert.equal(posted(gh, /\/collaborators\/bob$/, 'PUT').length, 0);
});

test('project-people: a member who isn’t an FTE or the creator can only look', async () => {
  _forgetInstallation();
  const gh = peopleGithub();
  gh.st.members.push('eve');
  assert.equal((await handle(ppl('ghu_eve', 'list'), IENV, gh)).status, 200);
  const res = await handle(ppl('ghu_eve', 'add', 'dan'), IENV, gh);
  assert.equal(res.status, 403);
  assert.equal((await res.json()).error, 'not_allowed');
  assert.equal(posted(gh, /\/collaborators\/dan$/, 'PUT').length, 0);
});

test('project-people: never the owner; a creator who isn’t staff can’t take staff off', async () => {
  _forgetInstallation();
  const gh = peopleGithub();
  let res = await handle(ppl('ghu_ann', 'remove', 'acme'), IENV, gh);
  assert.deepEqual([res.status, (await res.json()).error], [403, 'owner']);
  res = await handle(ppl('ghu_bob', 'remove', 'ann'), IENV, gh);
  assert.deepEqual([res.status, (await res.json()).error], [403, 'not_allowed']);
  assert.deepEqual(gh.st.members, ['acme', 'bob', 'ann']);
});

test('project-people: bad input, an unknown project or user, and a foreign token', async () => {
  _forgetInstallation();
  for (const body of [{ action: 'nuke' }, { action: 'list', project: '../etc' }, { action: 'list', project: 'Pump Cart' }, { action: 'add', login: 'bad name' }, { action: 'add', login: '-x' }]) {
    const b = Object.assign({ access_token: 'ghu_bob', project: 'pump-cart' }, body);
    assert.equal((await handle(req('/project-people', b), IENV, peopleGithub())).status, 400, JSON.stringify(body));
  }
  assert.equal((await handle(ppl('ghu_bob', 'list', '', 'other'), IENV, peopleGithub())).status, 404);
  assert.equal((await handle(ppl('ghu_bob', 'add', 'nobody'), IENV, peopleGithub())).status, 404);
  assert.equal((await handle(ppl('ghp_classic', 'list'), IENV, peopleGithub())).status, 401);
  assert.equal((await handle(ppl('ghu_bob', 'list'), ENV, github(null))).status, 501);
});

test('invitations: a PKCS#8 key works too, and the key never appears in an answer', async () => {
  _forgetInstallation();
  const pkcs8 = KEYS.privateKey.export({ type: 'pkcs8', format: 'pem' });
  assert.equal(pemToPkcs8(pkcs8).length, pemToPkcs8(PKCS1).length);
  const res = await handle(req('/invitations', { access_token: 'ghu_bob' }), { ...IENV, GITHUB_APP_PRIVATE_KEY: pkcs8 }, inviteGithub());
  const text = await res.text();
  assert.equal(res.status, 200);
  assert.ok(!text.includes('PRIVATE KEY') && !text.includes('ghs_inst'));
});

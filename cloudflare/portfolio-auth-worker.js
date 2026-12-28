const SITE_ORIGIN = "https://khine1532004-arch.github.io";
const WORKER_ORIGIN = "https://portfolio-auth.khine1532004.workers.dev";
const REPOSITORY = "khine1532004-arch/my-portfolio";
const BRANCH = "main";
const SESSION_MINUTES = 30;
const MAX_PDF_BYTES = 8 * 1024 * 1024;
const ALLOWED_ROOT_PDFS = new Set([
  "sJournal.pdf",
  "School & Institutions Journal.pdf",
  "thailand-journal.pdf",
  "ged-journal.pdf",
  "tefl-certificate.pdf",
  "ecd-certificate.pdf"
]);
const CATEGORIES = ["courses", "diplomas", "experience"];
const EDITABLE_FIELDS = ["tag", "title", "subtitle", "description", "details"];

class HttpError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    try {
      if (url.pathname === "/auth" && request.method === "GET") {
        return startOAuth(env);
      }
      if (url.pathname === "/callback" && request.method === "GET") {
        return finishOAuth(request, env, url);
      }
      if (!url.pathname.startsWith("/api/")) {
        return new Response("Not found", { status: 404 });
      }

      const origin = request.headers.get("Origin");
      if (origin !== SITE_ORIGIN) {
        return apiResponse({ error: "Origin is not allowed." }, 403, null);
      }
      if (request.method === "OPTIONS") {
        return new Response(null, { status: 204, headers: corsHeaders(origin) });
      }

      requireConfiguration(env);
      const session = await requireSession(request, env);
      const response = await routeApi(request, env, url, session);
      return withCors(response, origin);
    } catch (error) {
      const origin = request.headers.get("Origin");
      const status = error instanceof HttpError ? error.status : 500;
      const message = error instanceof HttpError
        ? error.message
        : "The portfolio request could not be completed.";
      return apiResponse({ error: message }, status, origin === SITE_ORIGIN ? origin : null);
    }
  },

  async scheduled(_event, env, ctx) {
    ctx.waitUntil(cleanExpiredSessions(env));
  }
};

function requireConfiguration(env) {
  if (env.ALLOWED_USER !== "khine1532004-arch") {
    throw new HttpError(503, "The owner allowlist is not configured correctly.");
  }
  if (!env.GITHUB_CLIENT_ID || !env.GITHUB_CLIENT_SECRET || !env.SESSIONS) {
    throw new HttpError(503, "The Worker is missing a required binding.");
  }
}

function corsHeaders(origin) {
  return {
    "Access-Control-Allow-Origin": origin,
    "Access-Control-Allow-Methods": "GET, POST, PUT, DELETE, OPTIONS",
    "Access-Control-Allow-Headers": "Authorization, Content-Type",
    "Access-Control-Max-Age": "600",
    "Vary": "Origin"
  };
}

function apiResponse(body, status, origin) {
  const headers = new Headers({
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff"
  });
  if (origin) {
    for (const [name, value] of Object.entries(corsHeaders(origin))) {
      headers.set(name, value);
    }
  }
  return new Response(JSON.stringify(body), { status, headers });
}

function withCors(response, origin) {
  const headers = new Headers(response.headers);
  for (const [name, value] of Object.entries(corsHeaders(origin))) {
    headers.set(name, value);
  }
  return new Response(response.body, { status: response.status, headers });
}

function randomToken(byteCount = 32) {
  const bytes = crypto.getRandomValues(new Uint8Array(byteCount));
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function cookieValue(request, name) {
  const cookie = request.headers.get("Cookie") || "";
  const entry = cookie.split(";").map((part) => part.trim()).find((part) => part.startsWith(`${name}=`));
  return entry ? decodeURIComponent(entry.slice(name.length + 1)) : "";
}

function startOAuth(env) {
  requireConfiguration(env);
  const state = randomToken();
  const callback = `${WORKER_ORIGIN}/callback`;
  const authorize = new URL("https://github.com/login/oauth/authorize");
  authorize.searchParams.set("client_id", env.GITHUB_CLIENT_ID);
  authorize.searchParams.set("redirect_uri", callback);
  authorize.searchParams.set("scope", "public_repo");
  authorize.searchParams.set("state", state);
  return new Response(null, {
    status: 302,
    headers: {
      "Location": authorize.toString(),
      "Cache-Control": "no-store",
      "Set-Cookie": `portfolio_oauth_state=${encodeURIComponent(state)}; Secure; HttpOnly; SameSite=Lax; Path=/callback; Max-Age=600`
    }
  });
}

async function finishOAuth(request, env, url) {
  requireConfiguration(env);
  const state = url.searchParams.get("state") || "";
  const expectedState = cookieValue(request, "portfolio_oauth_state");
  const clearCookie = "portfolio_oauth_state=; Secure; HttpOnly; SameSite=Lax; Path=/callback; Max-Age=0";
  if (!state || !expectedState || state !== expectedState) {
    return authResultPage({ error: "Authorization could not be verified." }, clearCookie);
  }
  if (url.searchParams.has("error")) {
    return authResultPage({ error: "GitHub authorization was declined." }, clearCookie);
  }

  const code = url.searchParams.get("code");
  if (!code || code.length > 2048) {
    return authResultPage({ error: "GitHub authorization could not be completed." }, clearCookie);
  }

  const tokenResponse = await fetch("https://github.com/login/oauth/access_token", {
    method: "POST",
    headers: { "Accept": "application/json", "Content-Type": "application/json" },
    body: JSON.stringify({
      client_id: env.GITHUB_CLIENT_ID,
      client_secret: env.GITHUB_CLIENT_SECRET,
      code,
      redirect_uri: `${WORKER_ORIGIN}/callback`
    })
  });
  if (!tokenResponse.ok) {
    return authResultPage({ error: "GitHub authorization could not be completed." }, clearCookie);
  }
  const tokenResult = await tokenResponse.json();
  const githubToken = typeof tokenResult.access_token === "string" ? tokenResult.access_token : "";
  if (!githubToken) {
    return authResultPage({ error: "GitHub authorization could not be completed." }, clearCookie);
  }

  const userResponse = await fetch("https://api.github.com/user", {
    headers: {
      "Accept": "application/vnd.github+json",
      "Authorization": `Bearer ${githubToken}`,
      "X-GitHub-Api-Version": "2022-11-28",
      "User-Agent": "khine1532004-arch-portfolio"
    }
  });
  if (!userResponse.ok) {
    await revokeGithubToken(env, githubToken);
    return authResultPage({ error: "GitHub account could not be verified." }, clearCookie);
  }
  const ghUser = await userResponse.json();
  if (ghUser && typeof ghUser.login === "string" &&
      ghUser.login === "khine1532004-arch") {
    // Issue a Worker session only for the explicitly allowed account.
  } else {
    await revokeGithubToken(env, githubToken);
    return authResultPage({ error: "This GitHub account is not authorized." }, clearCookie);
  }
  if (ghUser.login !== env.ALLOWED_USER) {
    await revokeGithubToken(env, githubToken);
    return authResultPage({ error: "This GitHub account is not authorized." }, clearCookie);
  }

  const credential = randomToken();
  const expiresAt = Date.now() + SESSION_MINUTES * 60 * 1000;
  await env.SESSIONS.put(`session:${await sha256Hex(credential)}`, JSON.stringify({
    login: ghUser.login,
    githubToken,
    expiresAt
  }));
  return authResultPage({ credential }, clearCookie);
}

function authResultPage(result, clearCookie) {
  const message = JSON.stringify({
    type: "authorizing:github",
    step: result.credential ? "credential" : "error",
    ...(result.credential ? { credential: result.credential } : { error: result.error })
  });
  const safeMessage = message.replace(/</g, "\\u003c");
  const html = `<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>Portfolio sign-in</title><body><p>Returning to your portfolio…</p><script>
const siteOrigin = ${JSON.stringify(SITE_ORIGIN)};
const result = ${safeMessage};
if (window.opener && !window.opener.closed) {
  window.opener.postMessage(result, siteOrigin);
  window.addEventListener("message", function onAck(event) {
    if (event.origin === siteOrigin && event.source === window.opener &&
        event.data && event.data.type === "authorizing:github" && event.data.step === "ack") {
      window.removeEventListener("message", onAck);
      window.close();
    }
  });
} else {
  document.body.textContent = result.step === "error" ? result.error : "Return to the portfolio tab to finish sign-in.";
}
</script></body></html>`;
  return new Response(html, {
    status: 200,
    headers: {
      "Content-Type": "text/html; charset=utf-8",
      "Cache-Control": "no-store",
      "Referrer-Policy": "no-referrer",
      "X-Content-Type-Options": "nosniff",
      "Content-Security-Policy": "default-src 'none'; script-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'",
      "Set-Cookie": clearCookie
    }
  });
}

async function requireSession(request, env) {
  const authorization = request.headers.get("Authorization") || "";
  const credential = authorization.startsWith("Bearer ") ? authorization.slice(7) : "";
  if (!/^[A-Za-z0-9_-]{40,60}$/.test(credential)) {
    throw new HttpError(401, "Owner sign-in is required.");
  }
  const key = `session:${await sha256Hex(credential)}`;
  const session = await env.SESSIONS.get(key, "json");
  if (!session || session.login !== "khine1532004-arch") {
    throw new HttpError(401, "Owner sign-in is required.");
  }
  if (session.expiresAt <= Date.now()) {
    await revokeGithubToken(env, session.githubToken);
    await env.SESSIONS.delete(key);
    throw new HttpError(401, "Owner session expired. Sign in again.");
  }
  return { ...session, key };
}

async function routeApi(request, env, url, session) {
  if (url.pathname === "/api/session" && request.method === "GET") {
    return apiResponse({ login: session.login, expiresAt: session.expiresAt }, 200, null);
  }
  if (url.pathname === "/api/logout" && request.method === "POST") {
    await revokeGithubToken(env, session.githubToken);
    await env.SESSIONS.delete(session.key);
    return apiResponse({ ok: true }, 200, null);
  }
  if (url.pathname === "/api/portfolio/items" && request.method === "POST") {
    const body = await readJson(request);
    if (Object.keys(body).some((key) => !["category", "item"].includes(key))) {
      throw new HttpError(400, "Portfolio item request contains unsupported fields.");
    }
    const category = body.category;
    if (!CATEGORIES.includes(category)) throw new HttpError(400, "Portfolio category is invalid.");
    const item = normalizeItem(body.item);
    item.id = `item-${randomToken(12)}`;
    item.status = "upcoming";
    item.locked = false;
    item.pdfPath = "";
    item.pdfSha = "";
    const portfolio = await mutatePortfolio(env, session, (data) => {
      data[category].push(item);
      return data;
    }, `Add ${category} portfolio item`);
    return apiResponse({ portfolio, item }, 201, null);
  }

  const match = url.pathname.match(/^\/api\/portfolio\/items\/([A-Za-z0-9_-]{1,80})(?:\/pdf)?$/);
  if (!match) throw new HttpError(404, "Portfolio route was not found.");
  const itemId = match[1];
  const isPdfRoute = url.pathname.endsWith("/pdf");
  if (isPdfRoute && request.method === "POST") {
    return uploadPdf(request, env, session, itemId);
  }
  if (isPdfRoute && request.method === "DELETE") {
    return deletePdf(request, env, session, itemId);
  }
  if (!isPdfRoute && request.method === "PUT") {
    const body = await readJson(request);
    if (Object.keys(body).some((key) => key !== "locked" && !EDITABLE_FIELDS.includes(key))) {
      throw new HttpError(400, "Portfolio update contains unsupported fields.");
    }
    const portfolio = await mutatePortfolio(env, session, (data) => {
      const item = findItem(data, itemId);
      if (Object.hasOwn(body, "locked")) {
        if (typeof body.locked !== "boolean") throw new HttpError(400, "Lock value must be boolean.");
        item.locked = body.locked;
      }
      for (const field of EDITABLE_FIELDS) {
        if (Object.hasOwn(body, field)) item[field] = validateText(body[field], field);
      }
      if (!Object.keys(body).some((field) => field === "locked" || EDITABLE_FIELDS.includes(field))) {
        throw new HttpError(400, "No editable portfolio fields were provided.");
      }
      return data;
    }, `Edit portfolio item ${itemId}`);
    return apiResponse({ portfolio }, 200, null);
  }
  throw new HttpError(405, "Method is not allowed for this route.");
}

async function uploadPdf(request, env, session, itemId) {
  const body = await readJson(request, 12 * 1024 * 1024);
  if (Object.keys(body).some((key) => !["filename", "contentBase64"].includes(key))) {
    throw new HttpError(400, "PDF upload request contains unsupported fields.");
  }
  const filename = typeof body.filename === "string" ? body.filename : "";
  const contentBase64 = typeof body.contentBase64 === "string" ? body.contentBase64 : "";
  if (!/^[A-Za-z0-9][A-Za-z0-9._-]{0,119}\.pdf$/i.test(filename)) {
    throw new HttpError(400, "Use a PDF filename containing only letters, numbers, dots, underscores, or hyphens.");
  }
  if (!contentBase64 || contentBase64.length > Math.ceil(MAX_PDF_BYTES / 3) * 4 ||
      !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(contentBase64)) {
    throw new HttpError(413, "PDF must be no larger than 8 MiB.");
  }
  const binary = atob(contentBase64);
  if (binary.length > MAX_PDF_BYTES || !binary.startsWith("%PDF-")) {
    throw new HttpError(400, "The selected file is not a valid PDF or exceeds 8 MiB.");
  }
  const data = await readPortfolio(env, session);
  findItem(data.data, itemId);
  const path = `uploads/${randomToken(12)}-${filename}`;
  const uploaded = await githubContentsRequest(env, session.githubToken, path, "PUT", {
    message: `Upload portfolio PDF ${filename}`,
    content: contentBase64,
    branch: BRANCH
  });
  try {
    const portfolio = await writePortfolio(env, session, data, (current) => {
      const item = findItem(current, itemId);
      item.pdfPath = path;
      item.pdfSha = uploaded.content.sha;
      item.status = "available";
      item.locked = false;
      return current;
    }, `Attach PDF to portfolio item ${itemId}`);
    return apiResponse({ portfolio, pdfPath: path, pdfSha: uploaded.content.sha }, 200, null);
  } catch (_error) {
    let rollbackSucceeded = true;
    try {
      await githubContentsRequest(env, session.githubToken, path, "DELETE", {
        message: `Roll back unlinked portfolio PDF ${filename}`,
        sha: uploaded.content.sha,
        branch: BRANCH
      });
    } catch (_rollbackError) {
      rollbackSucceeded = false;
    }
    throw new HttpError(502, rollbackSucceeded
      ? "The PDF was uploaded but its portfolio update failed; no attachment was kept."
      : "The portfolio update failed and the uploaded PDF may remain unlinked in uploads/.");
  }
}

async function deletePdf(request, env, session, itemId) {
  const body = await readJson(request);
  if (Object.keys(body).some((key) => key !== "sha") ||
      typeof body.sha !== "string" || !/^[a-f0-9]{40}$/i.test(body.sha)) {
    throw new HttpError(400, "A GitHub file SHA is required to delete a PDF.");
  }
  const data = await readPortfolio(env, session);
  const item = findItem(data.data, itemId);
  const path = item.pdfPath;
  if (!path || item.pdfSha !== body.sha) {
    throw new HttpError(409, "The PDF reference changed. Reload the portfolio before deleting it.");
  }
  assertDeletablePdfPath(path);
  const currentFile = await githubContentsRequest(env, session.githubToken, path, "GET");
  if (currentFile.sha !== body.sha) {
    throw new HttpError(409, "The PDF changed on GitHub. Reload the portfolio before deleting it.");
  }
  const portfolio = await writePortfolio(env, session, data, (current) => {
    for (const category of CATEGORIES) {
      for (const record of current[category]) {
        if (record.pdfPath === path) {
          record.pdfPath = "";
          record.pdfSha = "";
        }
      }
    }
    return current;
  }, `Clear deleted PDF reference ${path}`);
  try {
    await githubContentsRequest(env, session.githubToken, path, "DELETE", {
      message: `Delete portfolio PDF ${path}`,
      sha: currentFile.sha,
      branch: BRANCH
    });
  } catch (_error) {
    throw new HttpError(502, "The portfolio reference was cleared, but GitHub could not delete the PDF; the file may remain in the repository.");
  }
  return apiResponse({ portfolio }, 200, null);
}

function assertDeletablePdfPath(path) {
  const isUpload = /^uploads\/[A-Za-z0-9_-]{8,40}-[A-Za-z0-9][A-Za-z0-9._-]{0,119}\.pdf$/i.test(path);
  if (!isUpload && !ALLOWED_ROOT_PDFS.has(path)) {
    throw new HttpError(400, "This PDF path is not allowed.");
  }
}

async function readJson(request, maxBytes = 64 * 1024) {
  const contentLength = Number(request.headers.get("Content-Length") || 0);
  if (contentLength > maxBytes) throw new HttpError(413, "Request body is too large.");
  const text = await request.text();
  if (new TextEncoder().encode(text).byteLength > maxBytes) {
    throw new HttpError(413, "Request body is too large.");
  }
  try {
    const value = JSON.parse(text);
    if (!value || typeof value !== "object" || Array.isArray(value)) throw new Error();
    return value;
  } catch (_error) {
    throw new HttpError(400, "Request body must be a JSON object.");
  }
}

function normalizeItem(value) {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw new HttpError(400, "Portfolio item is invalid.");
  }
  if (Object.keys(value).some((field) => !EDITABLE_FIELDS.includes(field))) {
    throw new HttpError(400, "New portfolio item contains unsupported fields.");
  }
  const item = {};
  for (const field of EDITABLE_FIELDS) {
    item[field] = validateText(value[field] ?? "", field);
  }
  if (!item.title.trim()) throw new HttpError(400, "Portfolio item title is required.");
  return item;
}

function validateText(value, field) {
  const limits = { tag: 160, title: 240, subtitle: 300, description: 3000, details: 3000 };
  if (typeof value !== "string" || value.length > limits[field]) {
    throw new HttpError(400, `The ${field} field is invalid or too long.`);
  }
  return value;
}

function findItem(portfolio, id) {
  for (const category of CATEGORIES) {
    const item = portfolio[category].find((record) => record.id === id);
    if (item) return item;
  }
  throw new HttpError(404, "Portfolio item was not found.");
}

async function readPortfolio(env, session) {
  const file = await githubContentsRequest(env, session.githubToken, "data/portfolio.json", "GET");
  const bytes = decodeBase64(file.content);
  let portfolio;
  try {
    portfolio = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
  } catch (_error) {
    throw new HttpError(502, "Portfolio JSON on GitHub could not be read.");
  }
  if (!portfolio || !CATEGORIES.every((category) => Array.isArray(portfolio[category]))) {
    throw new HttpError(502, "Portfolio JSON has an invalid structure.");
  }
  return { data: portfolio, sha: file.sha };
}

async function mutatePortfolio(env, session, mutate, message) {
  const current = await readPortfolio(env, session);
  const changed = mutate(current.data);
  return writePortfolio(env, session, current, () => changed, message);
}

async function writePortfolio(env, session, previous, mutate, message) {
  const current = previous && previous.data
    ? previous
    : await readPortfolio(env, session);
  const portfolio = mutate(current.data);
  const content = `${JSON.stringify(portfolio, null, 2)}\n`;
  await githubContentsRequest(env, session.githubToken, "data/portfolio.json", "PUT", {
    message,
    content: encodeUtf8Base64(content),
    sha: current.sha,
    branch: BRANCH
  });
  return portfolio;
}

async function githubContentsRequest(env, token, path, method, body) {
  const encodedPath = path.split("/").map(encodeURIComponent).join("/");
  const response = await fetch(`https://api.github.com/repos/${REPOSITORY}/contents/${encodedPath}?ref=${BRANCH}`, {
    method,
    headers: {
      "Accept": "application/vnd.github+json",
      "Authorization": `Bearer ${token}`,
      "Content-Type": "application/json",
      "X-GitHub-Api-Version": "2022-11-28",
      "User-Agent": "khine1532004-arch-portfolio"
    },
    ...(body ? { body: JSON.stringify(body) } : {})
  });
  if (response.status === 404) throw new HttpError(404, "The requested portfolio file was not found on main.");
  if (response.status === 409 || response.status === 422) {
    throw new HttpError(409, "GitHub reports a conflicting edit. Reload the portfolio and try again.");
  }
  if (response.status === 401 || response.status === 403) {
    throw new HttpError(502, "GitHub did not authorize this repository change.");
  }
  if (!response.ok) throw new HttpError(502, "GitHub could not complete the repository change.");
  return response.status === 204 ? {} : response.json();
}

function encodeUtf8Base64(value) {
  const bytes = new TextEncoder().encode(value);
  let binary = "";
  const chunkSize = 0x8000;
  for (let offset = 0; offset < bytes.length; offset += chunkSize) {
    binary += String.fromCharCode(...bytes.subarray(offset, offset + chunkSize));
  }
  return btoa(binary);
}

function decodeBase64(value) {
  const binary = atob(value.replace(/\s/g, ""));
  return Uint8Array.from(binary, (character) => character.charCodeAt(0));
}

async function sha256Hex(value) {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value));
  return Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, "0")).join("");
}

async function revokeGithubToken(env, token) {
  const basic = btoa(`${env.GITHUB_CLIENT_ID}:${env.GITHUB_CLIENT_SECRET}`);
  const response = await fetch(`https://api.github.com/applications/${encodeURIComponent(env.GITHUB_CLIENT_ID)}/grant`, {
    method: "DELETE",
    headers: {
      "Accept": "application/vnd.github+json",
      "Authorization": `Basic ${basic}`,
      "Content-Type": "application/json",
      "X-GitHub-Api-Version": "2022-11-28",
      "User-Agent": "khine1532004-arch-portfolio"
    },
    body: JSON.stringify({ access_token: token })
  });
  if (!response.ok && response.status !== 404) {
    throw new HttpError(502, "GitHub could not revoke the owner authorization.");
  }
}

async function cleanExpiredSessions(env) {
  let cursor;
  do {
    const page = await env.SESSIONS.list({ prefix: "session:", cursor, limit: 1000 });
    for (const entry of page.keys) {
      const session = await env.SESSIONS.get(entry.name, "json");
      if (session && session.expiresAt <= Date.now()) {
        try {
          await revokeGithubToken(env, session.githubToken);
          await env.SESSIONS.delete(entry.name);
        } catch (_error) {
          console.error("Expired portfolio session cleanup failed.");
        }
      }
    }
    cursor = page.list_complete ? undefined : page.cursor;
  } while (cursor);
}

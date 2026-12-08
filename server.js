const { createServer } = require("node:http");
const { createHash, randomBytes, timingSafeEqual } = require("node:crypto");
const { mkdir, readFile, rename, writeFile } = require("node:fs/promises");
const path = require("node:path");

const port = Number(process.env.PORT || 3000);
const host = process.env.HOST || "127.0.0.1";
const production = process.env.NODE_ENV === "production";
const clientId = process.env.DISCORD_CLIENT_ID;
const clientSecret = process.env.DISCORD_CLIENT_SECRET;
const redirectUri = process.env.DISCORD_REDIRECT_URI
  || `http://${host}:${port}/auth/discord/callback`;
const guildId = process.env.DISCORD_GUILD_ID || "";
const staffRoleIds = new Set(
  (process.env.DISCORD_STAFF_ROLE_IDS || "")
    .split(",")
    .map((id) => id.trim())
    .filter(Boolean)
);

const oauthConfigured = Boolean(clientId && clientSecret && redirectUri && guildId && staffRoleIds.size > 0);
if (!/^\d{17,20}$/.test(guildId)) {
  if (guildId) throw new Error("DISCORD_GUILD_ID must be a Discord server ID.");
}
if ([...staffRoleIds].some((id) => !/^\d{17,20}$/.test(id))) {
  throw new Error("DISCORD_STAFF_ROLE_IDS must contain comma-separated Discord role IDs.");
}

const callback = new URL(redirectUri);
const siteOrigin = callback.origin;
const secureCookie = production ? "; Secure" : "";
const indexPath = path.join(__dirname, "index.html");
const dataDirectory = path.join(__dirname, "data");
const statusPath = path.join(dataDirectory, "status.json");
const incidentsPath = path.join(dataDirectory, "incidents.json");
const publicDirectory = path.join(__dirname, "public");
const serviceIds = ["bot", "discord", "commands", "roleplay"];
const defaultStatus = {
  name: "Logan",
  description: "Here to help keep the roleplay moving.",
  prefix: "!",
  avatar: "public/Loganrp.png",
  online: true,
  services: {
    bot: true,
    discord: true,
    commands: true,
    roleplay: true
  }
};
let status = { ...defaultStatus };
let statusWriteQueue = Promise.resolve();
let incidents = [];
let incidentsWriteQueue = Promise.resolve();

const oauthAttempts = new Map();
const sessions = new Map();
const oauthStateCookie = "discord_oauth_state";
const sessionCookie = "status_session";
const sessionLifetimeMs = 8 * 60 * 60 * 1000;

function randomToken(bytes = 32) {
  return randomBytes(bytes).toString("base64url");
}

function parseCookies(request) {
  const parsed = {};
  for (const part of (request.headers.cookie || "").split(";")) {
    const separator = part.indexOf("=");
    if (separator < 0) continue;
    const name = part.slice(0, separator).trim();
    const value = part.slice(separator + 1).trim();
    try {
      parsed[name] = decodeURIComponent(value);
    } catch {
      continue;
    }
  }
  return parsed;
}

function equalTokens(left, right) {
  if (typeof left !== "string" || typeof right !== "string") return false;
  const leftBuffer = Buffer.from(left);
  const rightBuffer = Buffer.from(right);
  return leftBuffer.length === rightBuffer.length && timingSafeEqual(leftBuffer, rightBuffer);
}

function setCookie(response, name, value, maxAge) {
  appendCookie(
    response,
    `${name}=${encodeURIComponent(value)}; HttpOnly; SameSite=Lax; Path=/; Max-Age=${maxAge}${secureCookie}`
  );
}

function clearCookie(response, name) {
  appendCookie(response, `${name}=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0${secureCookie}`);
}

function appendCookie(response, cookie) {
  const existing = response.getHeader("Set-Cookie");
  response.setHeader("Set-Cookie", existing ? [...(Array.isArray(existing) ? existing : [existing]), cookie] : cookie);
}

function sendJson(response, statusCode, value) {
  response.writeHead(statusCode, { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" });
  response.end(JSON.stringify(value));
}

function fail(statusCode, message) {
  const error = new Error(message);
  error.statusCode = statusCode;
  return error;
}

function getSession(request) {
  const id = parseCookies(request)[sessionCookie];
  if (!id) return null;
  const session = sessions.get(id);
  if (!session) return null;
  if (session.expiresAt <= Date.now()) {
    sessions.delete(id);
    return null;
  }
  return session;
}

function removeExpiredEntries(entries) {
  const now = Date.now();
  for (const [id, entry] of entries) {
    if (entry.expiresAt <= now) entries.delete(id);
  }
}

function requireStaff(request) {
  const session = getSession(request);
  if (!session || !session.isStaff) {
    throw fail(403, "Staff sign-in is required to edit status.");
  }
  return session;
}

function requireSameOrigin(request) {
  const origin = request.headers.origin;
  if (origin !== siteOrigin) throw fail(403, "Request origin was not accepted.");
}

async function readJson(request) {
  const chunks = [];
  let length = 0;
  for await (const chunk of request) {
    length += chunk.length;
    if (length > 10_000) throw fail(413, "Request body is too large.");
    chunks.push(chunk);
  }
  try {
    return JSON.parse(Buffer.concat(chunks).toString("utf8"));
  } catch {
    throw fail(400, "Request body must be valid JSON.");
  }
}

function validateStatus(input, current) {
  if (!input || typeof input !== "object" || Array.isArray(input)) {
    throw fail(400, "Status settings are invalid.");
  }
  let services;
  if (input.services !== undefined) {
    if (!input.services || typeof input.services !== "object" || Array.isArray(input.services)) {
      throw fail(400, "Service statuses are invalid.");
    }
    services = {};
    for (const id of serviceIds) {
      const currentValue = current.services?.[id] ?? current.online;
      if (Object.prototype.hasOwnProperty.call(input.services, id)
        && typeof input.services[id] !== "boolean") {
        throw fail(400, "Each service status must be operational or unavailable.");
      }
      services[id] = Object.prototype.hasOwnProperty.call(input.services, id)
        ? input.services[id]
        : currentValue;
    }
  } else {
    const online = typeof input.online === "boolean" ? input.online : current.online;
    services = Object.fromEntries(serviceIds.map((id) => [id, online]));
  }
  const result = {
    name: typeof input.name === "string" ? input.name.trim() : current.name,
    description: typeof input.description === "string" ? input.description.trim() : current.description,
    prefix: typeof input.prefix === "string" ? input.prefix.trim() : current.prefix,
    avatar: typeof input.avatar === "string" ? input.avatar.trim() : current.avatar,
    online: serviceIds.every((id) => services[id]),
    services
  };
  if (!result.name || result.name.length > 32) throw fail(400, "Bot name must be 1–32 characters.");
  if (!result.description || result.description.length > 90) throw fail(400, "Description must be 1–90 characters.");
  if (!result.prefix || result.prefix.length > 4) throw fail(400, "Prefix must be 1–4 characters.");
  if (!result.avatar || result.avatar.length > 2048) throw fail(400, "Avatar path is invalid.");
  return result;
}

async function writeStatus(nextStatus) {
  await mkdir(dataDirectory, { recursive: true });
  const temporaryPath = path.join(dataDirectory, `status.${randomToken(8)}.tmp`);
  await writeFile(temporaryPath, JSON.stringify(nextStatus, null, 2), { encoding: "utf8", mode: 0o600 });
  await rename(temporaryPath, statusPath);
}

async function writeIncidents(nextIncidents) {
  await mkdir(dataDirectory, { recursive: true });
  const temporaryPath = path.join(dataDirectory, `incidents.${randomToken(8)}.tmp`);
  await writeFile(temporaryPath, JSON.stringify(nextIncidents, null, 2), { encoding: "utf8", mode: 0o600 });
  await rename(temporaryPath, incidentsPath);
}

function validateIncident(input) {
  if (!input || typeof input !== "object" || Array.isArray(input)) {
    throw fail(400, "Incident details are invalid.");
  }
  const title = typeof input.title === "string" ? input.title.trim() : "";
  const details = typeof input.details === "string" ? input.details.trim() : "";
  if (!title || title.length > 100) throw fail(400, "Incident title must be 1–100 characters.");
  if (details.length > 500) throw fail(400, "Incident details must be 500 characters or fewer.");
  return { title, details };
}

async function readProviderJson(response, message) {
  let value;
  try {
    value = await response.json();
  } catch {
    throw new Error(message);
  }
  if (!response.ok) {
    const error = value && typeof value.error === "string" ? value.error : "";
    const description = value && typeof value.error_description === "string"
      ? value.error_description
      : "";
    const details = [error, description].filter(Boolean).join(": ");
    throw new Error(details ? `${message} (${details})` : message);
  }
  return value;
}

async function handleOAuthCallback(request, response, url) {
  const cookies = parseCookies(request);
  const state = url.searchParams.get("state");
  const attempt = state && oauthAttempts.get(state);
  clearCookie(response, oauthStateCookie);
  if (url.searchParams.has("error")) {
    console.warn(`Discord OAuth authorization returned error: ${url.searchParams.get("error")}`);
    if (state) oauthAttempts.delete(state);
    response.writeHead(302, {
      Location: url.searchParams.get("error") === "access_denied"
        ? "/?auth=cancelled"
        : "/?auth=provider-error"
    });
    response.end();
    return;
  }
  if (!attempt || attempt.expiresAt <= Date.now()
    || !equalTokens(state, cookies[oauthStateCookie])) {
    console.warn("Discord OAuth callback rejected: missing or invalid state cookie.");
    if (state) oauthAttempts.delete(state);
    response.writeHead(302, { Location: "/?auth=state-error" });
    response.end();
    return;
  }
  oauthAttempts.delete(state);

  try {
    const code = url.searchParams.get("code");
    if (!code) throw new Error("Discord did not return an authorization code.");
    const tokenBody = new URLSearchParams({
      client_id: clientId,
      client_secret: clientSecret,
      grant_type: "authorization_code",
      code,
      redirect_uri: redirectUri,
      code_verifier: attempt.verifier
    });
    const tokenResponse = await fetch("https://discord.com/api/oauth2/token", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: tokenBody,
      signal: AbortSignal.timeout(10_000)
    });
    const tokenData = await readProviderJson(tokenResponse, "Discord token exchange failed.");
    if (typeof tokenData.access_token !== "string") throw new Error("Discord did not return an access token.");

    const userResponse = await fetch("https://discord.com/api/v10/users/@me", {
      headers: { Authorization: `Bearer ${tokenData.access_token}` },
      signal: AbortSignal.timeout(10_000)
    });
    const user = await readProviderJson(userResponse, "Could not read the Discord account.");
    if (typeof user.id !== "string" || typeof user.username !== "string") {
      throw new Error("Discord returned an invalid account.");
    }

    const memberResponse = await fetch(
      `https://discord.com/api/v10/users/@me/guilds/${guildId}/member`,
      {
        headers: { Authorization: `Bearer ${tokenData.access_token}` },
        signal: AbortSignal.timeout(10_000)
      }
    );
    if (memberResponse.status === 404) {
      throw new Error("The signed-in Discord account is not a member of DISCORD_GUILD_ID.");
    }
    const member = await readProviderJson(
      memberResponse,
      "Could not read Discord server roles. Sign in again and approve guilds.members.read."
    );
    if (!Array.isArray(member.roles) || member.roles.some((roleId) => typeof roleId !== "string")) {
      throw new Error("Discord returned invalid server role information.");
    }

    const sessionId = randomToken();
    const isStaff = member.roles.some((roleId) => staffRoleIds.has(roleId));
    sessions.set(sessionId, {
      user: { id: user.id, username: user.username, globalName: user.global_name || user.username },
      isStaff,
      expiresAt: Date.now() + sessionLifetimeMs
    });
    setCookie(response, sessionCookie, sessionId, sessionLifetimeMs / 1000);
    response.writeHead(302, { Location: isStaff ? "/" : "/?auth=denied" });
    response.end();
  } catch (error) {
    console.error("Discord OAuth callback failed:", error.message);
    response.writeHead(302, { Location: "/?auth=error" });
    response.end();
  }
}

async function handle(request, response) {
  const url = new URL(request.url, siteOrigin);

  if (request.method === "GET" && url.pathname === "/auth/discord") {
    if (!oauthConfigured) {
      sendJson(response, 503, {
        error: "Discord sign-in is not configured. Set the Discord OAuth values in .env."
      });
      return;
    }
    if ((request.headers.host || "").toLowerCase() !== callback.host.toLowerCase()) {
      response.writeHead(302, {
        Location: `${siteOrigin}${url.pathname}${url.search}`,
        "Cache-Control": "no-store"
      });
      response.end();
      return;
    }
    removeExpiredEntries(oauthAttempts);
    removeExpiredEntries(sessions);
    const stateToken = randomToken();
    const verifier = randomToken(48);
    const challenge = createHash("sha256")
      .update(verifier)
      .digest("base64url");
    oauthAttempts.set(stateToken, { verifier, expiresAt: Date.now() + 10 * 60 * 1000 });
    setCookie(response, oauthStateCookie, stateToken, 600);
    const authorizeUrl = new URL("https://discord.com/oauth2/authorize");
    authorizeUrl.search = new URLSearchParams({
      client_id: clientId,
      response_type: "code",
      redirect_uri: redirectUri,
      scope: "identify guilds.members.read",
      prompt: "consent",
      state: stateToken,
      code_challenge: challenge,
      code_challenge_method: "S256"
    }).toString();
    response.writeHead(302, { Location: authorizeUrl.toString(), "Cache-Control": "no-store" });
    response.end();
    return;
  }

  if (request.method === "GET" && url.pathname === "/auth/discord/callback") {
    await handleOAuthCallback(request, response, url);
    return;
  }

  if (request.method === "POST" && url.pathname === "/auth/logout") {
    requireSameOrigin(request);
    const id = parseCookies(request)[sessionCookie];
    if (id) sessions.delete(id);
    clearCookie(response, sessionCookie);
    response.writeHead(204, { "Cache-Control": "no-store" });
    response.end();
    return;
  }

  if (request.method === "GET" && url.pathname === "/api/session") {
    const session = getSession(request);
    sendJson(response, 200, {
      signedIn: Boolean(session),
      isStaff: Boolean(session && session.isStaff),
      user: session?.user || null
    });
    return;
  }

  if (request.method === "GET" && url.pathname === "/api/status") {
    sendJson(response, 200, status);
    return;
  }

  if (request.method === "GET" && url.pathname === "/api/incidents") {
    sendJson(response, 200, { incidents });
    return;
  }

  if (request.method === "POST" && url.pathname === "/api/incidents") {
    requireSameOrigin(request);
    requireStaff(request);
    const input = await readJson(request);
    const operation = incidentsWriteQueue.then(async () => {
      const incident = validateIncident(input);
      const nextIncidents = [{
        id: randomToken(12),
        title: incident.title,
        details: incident.details,
        createdAt: new Date().toISOString()
      }, ...incidents].slice(0, 50);
      await writeIncidents(nextIncidents);
      incidents = nextIncidents;
      return incidents;
    });
    incidentsWriteQueue = operation.catch(() => {});
    sendJson(response, 201, { incidents: await operation });
    return;
  }

  if (request.method === "DELETE" && url.pathname.startsWith("/api/incidents/")) {
    requireSameOrigin(request);
    requireStaff(request);
    const id = url.pathname.slice("/api/incidents/".length);
    const operation = incidentsWriteQueue.then(async () => {
      const nextIncidents = incidents.filter((incident) => incident.id !== id);
      await writeIncidents(nextIncidents);
      incidents = nextIncidents;
      return incidents;
    });
    incidentsWriteQueue = operation.catch(() => {});
    sendJson(response, 200, { incidents: await operation });
    return;
  }

  if (request.method === "PUT" && url.pathname === "/api/status") {
    requireSameOrigin(request);
    requireStaff(request);
    const input = await readJson(request);
    const operation = statusWriteQueue.then(async () => {
      const nextStatus = validateStatus(input, status);
      await writeStatus(nextStatus);
      status = nextStatus;
      return status;
    });
    statusWriteQueue = operation.catch(() => {});
    sendJson(response, 200, await operation);
    return;
  }

  if (request.method === "GET" && (url.pathname === "/" || url.pathname === "/index.html")) {
    const html = await readFile(indexPath);
    response.writeHead(200, {
      "Content-Type": "text/html; charset=utf-8",
      "Cache-Control": "no-store"
    });
    response.end(html);
    return;
  }

  if (request.method === "GET" && url.pathname === "/favicon.ico") {
    response.writeHead(204);
    response.end();
    return;
  }

  if (request.method === "GET" && url.pathname.startsWith("/public/")) {
    let relativePath;
    try {
      relativePath = decodeURIComponent(url.pathname).slice("/public/".length);
    } catch {
      sendJson(response, 404, { error: "Not found." });
      return;
    }
    const filePath = path.resolve(publicDirectory, relativePath);
    if (filePath !== publicDirectory && !filePath.startsWith(`${publicDirectory}${path.sep}`)) {
      sendJson(response, 404, { error: "Not found." });
      return;
    }
    try {
      const file = await readFile(filePath);
      const contentType = filePath.toLowerCase().endsWith(".png")
        ? "image/png"
        : filePath.toLowerCase().endsWith(".jpg") || filePath.toLowerCase().endsWith(".jpeg")
          ? "image/jpeg"
          : "application/octet-stream";
      response.writeHead(200, { "Content-Type": contentType, "Cache-Control": "public, max-age=3600" });
      response.end(file);
    } catch (error) {
      if (error.code === "ENOENT") {
        sendJson(response, 404, { error: "Not found." });
        return;
      }
      throw error;
    }
    return;
  }

  sendJson(response, 404, { error: "Not found." });
}

async function initializeStatus() {
  await mkdir(dataDirectory, { recursive: true });
  try {
    const saved = JSON.parse(await readFile(statusPath, "utf8"));
    status = validateStatus(saved, defaultStatus);
  } catch (error) {
    if (error.code !== "ENOENT") throw error;
    await writeStatus(status);
  }
  try {
    const saved = JSON.parse(await readFile(incidentsPath, "utf8"));
    if (!Array.isArray(saved)) throw new Error("Incident data must be an array.");
    incidents = saved.slice(0, 50);
  } catch (error) {
    if (error.code !== "ENOENT") throw error;
    await writeIncidents([]);
  }
}

function addSecurityHeaders(response) {
  response.setHeader("X-Content-Type-Options", "nosniff");
  response.setHeader("X-Frame-Options", "DENY");
  response.setHeader("Referrer-Policy", "no-referrer");
  response.setHeader(
    "Content-Security-Policy",
    "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'self'"
  );
}

async function main() {
  await initializeStatus();
  if (!oauthConfigured) {
    console.warn(
      "Discord OAuth is not configured. Set DISCORD_CLIENT_ID, DISCORD_CLIENT_SECRET, DISCORD_REDIRECT_URI, DISCORD_GUILD_ID, and DISCORD_STAFF_ROLE_IDS in .env."
    );
  } else if (production && callback.protocol !== "https:") {
    console.warn("DISCORD_REDIRECT_URI must use HTTPS in production.");
  }
  if (oauthConfigured) console.log(`Discord OAuth redirect URI: ${redirectUri}`);
  const server = createServer((request, response) => {
    addSecurityHeaders(response);
    handle(request, response).catch((error) => {
      if (response.headersSent) {
        response.destroy(error);
        return;
      }
      const statusCode = Number.isInteger(error.statusCode) ? error.statusCode : 500;
      if (statusCode >= 500) console.error("Request failed:", error);
      sendJson(response, statusCode, { error: statusCode >= 500 ? "Server error." : error.message });
    });
  });
  server.listen(port, host, () => {
    console.log(`Status site listening at http://${host}:${port}`);
  });
}

main().catch((error) => {
  console.error("Could not start status site:", error.message);
  process.exitCode = 1;
});

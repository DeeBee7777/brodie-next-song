const clientId = "3ff3af94ac7d4ff5a649ba5b1166c0bd";
const tokenURL = "https://accounts.spotify.com/api/token";
const nextURL = "https://api.spotify.com/v1/me/player/next";
const random = () => crypto.randomUUID() + crypto.randomUUID();

function page(content) {
  return new Response(`<!doctype html><meta name="viewport" content="width=device-width, initial-scale=1">
    <title>Next song setup</title><style>
    body{margin:8vh auto;padding:20px;max-width:32rem;font:18px/1.5 system-ui;color:#112f34}
    input,button,textarea{font:inherit;padding:12px;border:1px solid #578085;border-radius:10px;box-sizing:border-box;width:100%}
    button{background:#006b59;color:white;margin-top:12px}code{overflow-wrap:anywhere}a{color:#006b59}
    </style><h1>Next song</h1>${content}`, {headers:{
    "Content-Type":"text/html; charset=utf-8","Cache-Control":"no-store",
    "Referrer-Policy":"no-referrer","Content-Security-Policy":"default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'"
  }});
}

function reply(message, status = 200) {
  return Response.json({message}, {status, headers:{"Cache-Control":"no-store"}});
}

async function tokens(params) {
  const response = await fetch(tokenURL, {
    method:"POST", body:new URLSearchParams({client_id:clientId,...params}),
    signal:AbortSignal.timeout(8000)
  });
  const data = await response.json();
  if (!response.ok || !data.access_token) {
    if (data.error === "invalid_grant") return null;
    throw new Error("Spotify unavailable");
  }
  return {access:data.access_token, refresh:data.refresh_token || params.refresh_token,
    expires:Date.now() + data.expires_in * 1000};
}

export default {
  async fetch(request, env) {
    if (!env.SETUP_PASSWORD || env.SETUP_PASSWORD.length < 16) {
      return reply("Set SETUP_PASSWORD to at least 16 characters in Worker secrets.",503);
    }
    const id = env.PLAYER.idFromName("player");
    return env.PLAYER.get(id).fetch(request);
  }
};

export class Player {
  constructor(ctx, env) {
    this.db = ctx.storage;
    this.password = env.SETUP_PASSWORD;
    this.busy = false;
  }

  async fetch(request) {
    const url = new URL(request.url);
    const redirect = url.origin + "/callback";
    try {
      if (url.pathname === "/skip" && request.method === "POST") {
        const body = await request.json().catch(() => null);
        const key = await this.db.get("key");
        if (!key || body?.key !== key) return reply("Check button key",403);
        const until = await this.db.get("until");
        if (this.busy || Date.now() < (until || 0)) {
          return reply("Repeat ignored");
        }
        this.busy = true;
        try {
          await this.db.put("until",Date.now()+1200);
          return await this.skip();
        } finally {
          this.busy = false;
        }
      }
      if (url.pathname === "/" && request.method === "GET") {
        return page(`<p>In the <a href="https://developer.spotify.com/dashboard" target="_blank" rel="noreferrer">Spotify developer dashboard</a>, add this redirect URI to the existing Next Song app and save it.</p>
        <code>${redirect}</code><p>Start a playlist on the device Brodie uses.</p>
        <form method="post" action="/connect"><label>Setup password<input type="password" name="password" required></label>
        <button>Connect Spotify</button></form>`);
      }
      if (url.pathname === "/connect" && request.method === "POST") {
        if (request.headers.get("Origin") !== url.origin) return reply("Forbidden",403);
        const form = await request.formData();
        if (form.get("password") !== this.password) return reply("Check password",403);
        const state = random();
        const verifier = random();
        const digest = await crypto.subtle.digest("SHA-256",new TextEncoder().encode(verifier));
        const challenge = btoa(String.fromCharCode(...new Uint8Array(digest)))
          .replaceAll("+","-").replaceAll("/","_").replaceAll("=","");
        await this.db.put("pending",{state,verifier,expires:Date.now()+600000});
        const params = new URLSearchParams({client_id:clientId,response_type:"code",
          scope:"user-modify-playback-state",redirect_uri:redirect,state,
          code_challenge_method:"S256",code_challenge:challenge,show_dialog:"true"});
        return new Response(null,{status:303,headers:{
          Location:"https://accounts.spotify.com/authorize?"+params,
          "Set-Cookie":"__Host-connect="+state+"; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=600"
        }});
      }
      if (url.pathname === "/callback" && request.method === "GET") {
        const pending = await this.db.get("pending");
        const code = url.searchParams.get("code");
        const cookies = (request.headers.get("Cookie") || "").split(/; */);
        if (!pending || !code || pending.expires < Date.now() ||
            pending.state !== url.searchParams.get("state") ||
            !cookies.includes("__Host-connect="+pending.state)) return reply("Restart setup",403);
        await this.db.delete("pending");
        const auth = await tokens({grant_type:"authorization_code",code,
          redirect_uri:redirect,code_verifier:pending.verifier});
        if (!auth?.refresh) return reply("Reconnect Spotify",401);
        const key = await this.db.get("key") || random();
        await this.db.put({auth,key});
        return page(`<h2>Spotify connected</h2><p>In TouchChat, edit Change Song. Under Button Actions choose Add → WebHook. Paste the address once, including only one https:// prefix.</p>
        <textarea readonly rows="2">${url.origin}/skip</textarea>
        <p>Copy this private JSON into the JSON field.</p>
        <textarea readonly rows="4">${JSON.stringify({key})}</textarea>
        <p>Tap Test Webhook once. When the song changes, tap Done and Save. Remove any speech action if you want a silent tap.</p>`);
      }
      return reply("Unknown action",404);
    } catch {
      return reply("Connection failed. Check Spotify before trying again.",502);
    }
  }

  async skip() {
    let auth = await this.db.get("auth");
    if (!auth) return reply("Reconnect Spotify",401);
    for (let attempt=0; attempt<2; attempt++) {
      if (attempt || auth.expires < Date.now()+30000) {
        const updated = await tokens({grant_type:"refresh_token",refresh_token:auth.refresh});
        if (!updated) {
          await this.db.delete("auth");
          return reply("Reconnect Spotify",401);
        }
        auth = updated;
        await this.db.put("auth",auth);
      }
      const result = await fetch(nextURL,{method:"POST",
        headers:{Authorization:"Bearer "+auth.access},signal:AbortSignal.timeout(8000)});
      if (result.ok) return reply("Skipped");
      if (result.status === 401) continue;
      if (result.status === 404) return reply("Start Spotify playback first",404);
      if (result.status === 403) return reply("Check Premium and device permissions",403);
      if (result.status === 429) {
        const delay = Number(result.headers.get("Retry-After")) || 5;
        await this.db.put("until",Date.now()+delay*1000);
        return reply("Wait before skipping again",429);
      }
      return reply("Spotify could not skip",502);
    }
    return reply("Reconnect Spotify",401);
  }
}

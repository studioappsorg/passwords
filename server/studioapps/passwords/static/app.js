// The Passwords screen (docs/Passwords-Design.md §2): get each person connected to the Bitwarden
// apps, which do the everyday work (filling in passwords). No passwords ever pass through here.
"use strict";

const BASE = window.__BASE__ || "/passwords";

const STORES = {
  chrome: { name: "Chrome", url: "https://chromewebstore.google.com/detail/nngceckbapebfimnlniiiahkandclblb" },
  firefox: { name: "Firefox", url: "https://addons.mozilla.org/firefox/addon/bitwarden-password-manager/" },
  edge: { name: "Edge", url: "https://bitwarden.com/download/microsoft-edge-password-manager/" },
  safari: { name: "Safari", url: "https://bitwarden.com/download/safari-password-manager/" },
  iphone: { name: "iPhone and iPad", url: "https://apps.apple.com/app/bitwarden-password-manager/id1137397744" },
  android: { name: "Android", url: "https://play.google.com/store/apps/details?id=com.x8bit.bitwarden" },
  other: { name: "Everything else", url: "https://bitwarden.com/download/" },
};

function browser() {
  const ua = navigator.userAgent;
  if (/iPhone|iPad|iPod/.test(ua) || (/Macintosh/.test(ua) && navigator.maxTouchPoints > 1)) return "iphone";
  if (/Android/.test(ua)) return "android";
  if (/Edg\//.test(ua)) return "edge";
  if (/Firefox\//.test(ua)) return "firefox";
  if (/Chrome\//.test(ua)) return "chrome";
  if (/Safari\//.test(ua)) return "safari";
  return "other";
}

const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);

async function get(path) {
  const answer = await fetch(`${BASE}${path}`, { headers: { Accept: "application/json" }, credentials: "same-origin" });
  if (!answer.ok) throw new Error(`${answer.status}`);
  return answer.json();
}

function copyField(id, value, label) {
  return `<div class="field"><input id="${id}" readonly value="${esc(value)}" aria-label="${esc(label)}">
    <button class="btn" type="button" data-copy="${id}">Copy</button></div>`;
}

function head(me, on) {
  const owner = me.role === "owner";
  return `<div class="head"><div><h1>Passwords</h1>
    <p class="muted">Your passwords, filled in for you on websites and apps. Only you can read your vault.</p></div>
    ${owner ? `<nav class="tabs"><a href="./" class="${on === "me" ? "on" : ""}">My vault</a>
      <a href="people" class="${on === "people" ? "on" : ""}">People</a></nav>` : ""}</div>`;
}

function mine(me) {
  const here = browser();
  const phone = here === "iphone" || here === "android";
  const madeVault = me.vault.set_up;
  const vaultStep = madeVault
    ? `<p>Your vault is set up${me.vault.last_used ? `, last used ${esc(new Date(me.vault.last_used).toLocaleDateString())}` : ""}.</p>
       <div class="row"><a class="btn" href="${esc(me.open_vault)}" target="_blank" rel="noopener">Open my vault</a></div>`
    : `<p>Choose a <b>master password</b>: it unlocks your vault, and nobody else, not even an owner, can reset it.
         Save the <b>recovery code</b> you're given somewhere safe.</p>
       <div class="row"><a class="btn primary" href="${esc(me.open_vault)}" target="_blank" rel="noopener">Set up my vault</a>
       <span class="muted small">Opens in a new tab, already signed in with StudioHub.</span></div>`;
  const stores = Object.entries(STORES)
    .filter(([key]) => (phone ? ["iphone", "android"].includes(key) : !["iphone", "android"].includes(key)))
    .map(([key, s]) => `<a href="${s.url}" target="_blank" rel="noopener" class="${key === here ? "here" : ""}">${esc(s.name)}${key === here ? " <span class=\"muted small\">(this one)</span>" : ""}</a>`)
    .join("");
  const off = me.vault.made && !me.vault.switched_on
    ? `<div class="note">Your vault is switched off. Ask an owner to give you Passwords again in StudioHub.</div>` : "";
  return `${head(me, "me")}${off}
  <section class="card step ${madeVault ? "done" : ""}"><div class="num">${madeVault ? "✓" : "1"}</div><div>
    <h2>${madeVault ? "Your vault" : "Make your vault"}</h2>${vaultStep}</div></section>

  <section class="card step"><div class="num">2</div><div>
    <h2>Install Bitwarden ${phone ? "on this phone" : "in this browser"}</h2>
    <p class="muted">Bitwarden's free ${phone ? "app" : "extension"} fills in your passwords and saves new ones as you sign up.
      It talks to your business's own server, not Bitwarden's.</p>
    <div class="apps">${stores}</div></div></section>

  <section class="card step"><div class="num">3</div><div>
    <h2>Connect it to your business</h2>
    <p>In Bitwarden, choose <b>Log in to</b> › <b>Self-hosted</b>, and paste this as the <b>Server URL</b>:</p>
    ${copyField("server", me.server, "Server URL")}
    <p>Then choose <b>Use single sign-on</b>. If it asks for an <b>SSO identifier</b>, paste:</p>
    ${copyField("identifier", me.identifier, "SSO identifier")}
    <p class="muted small">You'll be signed in with StudioHub, then asked for your master password. Your email here is <b>${esc(me.vault.email)}</b>.</p>
  </div></section>

  <section class="card"><h2>Your phone</h2>
    <div class="phone"><img src="api/v1/qr.svg" alt="QR code of the server URL">
    <div><p>Install Bitwarden, then scan this for the server URL.</p>
      <div class="row"><a class="btn" href="${STORES.iphone.url}" target="_blank" rel="noopener">iPhone and iPad</a>
      <a class="btn" href="${STORES.android.url}" target="_blank" rel="noopener">Android</a></div></div></div></section>

  <section class="card"><details><summary>Forgot your master password?</summary>
    <p>Nobody can open a vault without its master password: not an owner, not StudioHub, not support. That's what keeps it safe.</p>
    <p>If you saved your <b>recovery code</b>, it lets you turn off two-step sign-in, not open the vault. If you set up an
      <b>emergency contact</b> in your vault (Settings › Emergency access), they can ask for access to it.</p>
    <p>Otherwise, an owner can switch your vault off and you can start a new one. The passwords in the old one can't be recovered.</p>
  </details></section>`;
}

function people(me, list) {
  const rows = list.people.map((p) => `<tr><td>${esc(p.name || p.email)}<div class="muted small">${esc(p.email)}</div></td>
    <td>${p.has_passwords ? (p.vault_set_up ? '<span class="tag yes">Set up</span>' : '<span class="tag">Not yet</span>') : '<span class="tag">No access</span>'}</td>
    <td class="muted small">${p.last_used ? esc(new Date(p.last_used).toLocaleDateString()) : ""}</td></tr>`).join("");
  return `${head(me, "people")}
  <section class="card"><h2>People</h2>
    <p class="muted">Everyone you've given Passwords to in StudioHub. There are no passwords here: only whether each vault is set up.</p>
    <table><thead><tr><th>Person</th><th>Vault</th><th>Last used</th></tr></thead><tbody>${rows || '<tr><td colspan="3" class="muted">Nobody yet.</td></tr>'}</tbody></table>
    <p class="muted small">Give or take away Passwords in StudioHub (People). Taking it away switches their vault off at once; it's kept.</p>
  </section>
  <section class="card"><h2>Sharing passwords</h2>
    <p>Shared logins use Bitwarden's own sharing. In your vault, make an <b>organisation</b> for the business, invite the people
      who share, and put shared logins in <b>collections</b>. Each person sees only the collections they're given.</p>
  </section>`;
}

async function show() {
  const app = document.getElementById("app");
  try {
    const me = await get("/api/v1/me");
    if (!me.installed) {
      app.innerHTML = `${head(me, "me")}<div class="card"><p>Passwords isn't ready on this server yet. Try again in a minute.</p></div>`;
      return;
    }
    const onPeople = location.pathname.replace(/\/$/, "").endsWith("/people") && me.role === "owner";
    app.innerHTML = onPeople ? people(me, await get("/api/v1/people")) : mine(me);
  } catch (error) {
    app.innerHTML = `<h1>Passwords</h1><div class="card"><p>Passwords didn't load (${esc(error.message)}). Open it from StudioHub and try again.</p></div>`;
  }
}

document.addEventListener("click", async (event) => {
  const button = event.target.closest("[data-copy]");
  if (!button) return;
  const input = document.getElementById(button.dataset.copy);
  try {
    await navigator.clipboard.writeText(input.value);
  } catch {
    input.select();
    document.execCommand("copy");
  }
  button.textContent = "Copied";
  setTimeout(() => (button.textContent = "Copy"), 1500);
});

show();

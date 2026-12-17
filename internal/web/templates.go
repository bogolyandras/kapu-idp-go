package web

import "html/template"

const pageHead = `<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>kapu</title>
<meta name="color-scheme" content="light dark">
<style>
:root{--bg:#fff;--fg:#1a1a1a;--field:#fff;--border:#9aa0a6;--accent:#2f6fed;--err:#b00020}
@media (prefers-color-scheme:dark){
:root{--bg:#121316;--fg:#e8e8ea;--field:#1c1e22;--border:#3c4048;--accent:#7aa2ff;--err:#ff8a98}
}
body{background:var(--bg);color:var(--fg);font-family:system-ui,sans-serif;max-width:22rem;margin:4rem auto;padding:0 1rem}
a{color:var(--accent)}
label{display:block;margin:.75rem 0 .25rem}
input{width:100%;box-sizing:border-box;padding:.5rem;font:inherit;color:inherit;background:var(--field);border:1px solid var(--border);border-radius:.25rem}
input:focus-visible,button:focus-visible{outline:2px solid var(--accent);outline-offset:1px}
button{margin-top:1rem;padding:.5rem 1rem;font:inherit;color:var(--bg);background:var(--accent);border:0;border-radius:.25rem;cursor:pointer}
.error{color:var(--err)}
.logo{display:block;width:4rem;height:4rem;margin:0 auto 1rem;color:var(--accent)}
.logo .ring{fill:none;stroke:currentColor;stroke-width:3;stroke-linecap:round;stroke-dasharray:140;stroke-dashoffset:140;transform-origin:32px 32px;animation:draw 1.2s ease-out forwards,spin 12s linear 1.2s infinite}
.logo .dot{fill:currentColor;opacity:0;animation:pop .4s ease-out .9s forwards}
@keyframes draw{to{stroke-dashoffset:0}}
@keyframes spin{to{transform:rotate(360deg)}}
@keyframes pop{from{opacity:0;transform:scale(.3)}to{opacity:1;transform:scale(1)}}
.logo .dot{transform-origin:32px 32px}
@media (prefers-reduced-motion:reduce){
.logo .ring,.logo .dot{animation:none;stroke-dashoffset:0;opacity:1}
}
</style></head><body>`

var loginTmpl = template.Must(template.New("login").Parse(pageHead + `
<svg class="logo" viewBox="0 0 64 64" role="img" aria-label="kapu">
<path class="ring" d="M32 6a26 26 0 1 1-18.4 7.6"/>
<circle class="dot" cx="32" cy="32" r="6"/>
</svg>
<h1>Sign in</h1>
{{if .Error}}<p class="error" role="alert">{{.Error}}</p>{{end}}
<form method="post" action="/login">
<input type="hidden" name="csrf" value="{{.CSRF}}">
<input type="hidden" name="next" value="{{.Next}}">
<label for="username">Username</label>
<input id="username" name="username" autocomplete="username" required autofocus>
<label for="password">Password</label>
<input id="password" name="password" type="password" autocomplete="current-password" required>
<button type="submit">Sign in</button>
</form></body></html>`))

var errorTmpl = template.Must(template.New("error").Parse(pageHead + `
<h1>Request not valid</h1>
<p class="error" role="alert">{{.Message}}</p>
</body></html>`))

var logoutTmpl = template.Must(template.New("logout").Parse(pageHead + `
<h1>Sign out</h1>
<p>Do you want to sign out?</p>
<form method="post" action="/end_session">
<input type="hidden" name="csrf" value="{{.CSRF}}">
<input type="hidden" name="confirm" value="1">
<input type="hidden" name="id_token_hint" value="{{.Hint}}">
<input type="hidden" name="client_id" value="{{.ClientID}}">
<input type="hidden" name="post_logout_redirect_uri" value="{{.Redirect}}">
<input type="hidden" name="state" value="{{.State}}">
<button type="submit">Sign out</button>
</form></body></html>`))

var signedOutTmpl = template.Must(template.New("signedout").Parse(pageHead + `
<h1>Signed out</h1>
<p>You have been signed out. <a href="/login">Sign in again</a></p>
</body></html>`))

var homeTmpl = template.Must(template.New("home").Parse(pageHead + `
<h1>kapu-idp-go</h1>
{{if .User}}
<p>Signed in as <strong>{{.User.Username}}</strong>.</p>
<form method="post" action="/logout">
<input type="hidden" name="csrf" value="{{.CSRF}}">
<button type="submit">Sign out</button>
</form>
{{else}}
<p><a href="/login">Sign in</a></p>
{{end}}
</body></html>`))

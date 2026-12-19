//! The setup page, served over HTTP on the host's network: the tailnet
//! login link (and its QR code) until the node is on a tailnet, then only a
//! link to the console. It has nothing else.

use std::sync::Arc;

use axum::Router;
use axum::extract::State;
use axum::http::{HeaderValue, header};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::get;
use serde_json::json;

use crate::daemon::Daemon;

pub fn router(d: Arc<Daemon>) -> Router {
    Router::new()
        .route("/", get(page))
        .route("/state", get(state))
        .fallback(|| async { axum::http::StatusCode::NOT_FOUND })
        .with_state(d)
        .layer(axum::middleware::map_response(headers))
}

async fn headers(mut resp: Response) -> Response {
    let h = resp.headers_mut();
    for (k, v) in [
        ("x-content-type-options", "nosniff"),
        ("referrer-policy", "no-referrer"),
        ("x-frame-options", "DENY"),
        ("cache-control", "no-store"),
        (
            "content-security-policy",
            "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; \
             img-src data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'",
        ),
    ] {
        h.insert(k, HeaderValue::from_static(v));
    }
    resp
}

/// What the page shows, as JSON (the page polls it).
async fn state(State(d): State<Arc<Daemon>>) -> Response {
    let Some(ts) = d.tailscale.as_ref() else {
        return axum::Json(json!({ "phase": "disabled" })).into_response();
    };
    let st = ts.status();
    let running = st.state.as_deref() == Some("Running");
    let body = if let Some(url) = st.auth_url.as_deref().filter(|_| !running) {
        json!({
            "phase": "login",
            "auth_url": url,
            "qr": qr_svg(url),
        })
    } else if running {
        let site = super::site(&d);
        json!({
            "phase": "joined",
            "node": st.dns_name,
            "console": site.map(|s| s.origin()),
            "error": st.error,
        })
    } else {
        json!({
            "phase": "starting",
            "state": st.state,
            "error": st.error,
        })
    };
    let mut resp = axum::Json(body).into_response();
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

/// A QR code for `text`, as an SVG.
fn qr_svg(text: &str) -> Option<String> {
    let code = qrcode::QrCode::new(text.as_bytes()).ok()?;
    Some(
        code.render::<qrcode::render::svg::Color<'_>>()
            .min_dimensions(240, 240)
            .quiet_zone(true)
            .dark_color(qrcode::render::svg::Color("#0b0f10"))
            .light_color(qrcode::render::svg::Color("#e7ecea"))
            .build(),
    )
}

async fn page() -> Html<&'static str> {
    Html(PAGE)
}

const PAGE: &str = r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>ownlab · setup</title>
<style>
  :root { color-scheme: dark; }
  * { box-sizing: border-box; }
  body {
    margin: 0; min-height: 100vh; display: grid; place-items: center;
    background: #080b0c; color: #c9d1cf;
    font: 14px/1.5 ui-sans-serif, system-ui, -apple-system, "Segoe UI", sans-serif;
  }
  .card {
    width: min(440px, calc(100vw - 32px));
    border: 1px solid #1c2426; background: #0d1214; border-radius: 6px;
  }
  header {
    display: flex; align-items: center; gap: 10px;
    padding: 14px 18px; border-bottom: 1px solid #1c2426;
    font: 500 12px/1 ui-monospace, "SFMono-Regular", Menlo, monospace;
    letter-spacing: .08em; text-transform: uppercase; color: #8b9794;
  }
  header b { color: #e7ecea; letter-spacing: .02em; text-transform: none; font-size: 14px; }
  .dot { width: 8px; height: 8px; border-radius: 50%; background: #4a5553; }
  .dot.ok { background: #3ddc97; box-shadow: 0 0 0 3px #3ddc9722; }
  .dot.wait { background: #e8b44c; box-shadow: 0 0 0 3px #e8b44c22; }
  main { padding: 22px 18px 24px; }
  h1 { margin: 0 0 6px; font-size: 17px; font-weight: 600; color: #e7ecea; }
  p { margin: 0 0 16px; color: #8b9794; }
  .qr { display: grid; place-items: center; padding: 14px; background: #e7ecea; border-radius: 4px; margin-bottom: 16px; }
  .qr svg { width: 220px; height: 220px; display: block; }
  a.button {
    display: block; text-align: center; padding: 10px 14px; border-radius: 4px;
    background: #3ddc97; color: #04140d; font-weight: 600; text-decoration: none;
  }
  a.button:hover { background: #5ce6aa; }
  code {
    display: block; margin-top: 12px; padding: 8px 10px; border-radius: 4px;
    background: #080b0c; border: 1px solid #1c2426; color: #8b9794;
    font: 12px/1.4 ui-monospace, Menlo, monospace; word-break: break-all;
  }
  .err { color: #f07167; }
  footer { padding: 10px 18px; border-top: 1px solid #1c2426; font: 11px ui-monospace, Menlo, monospace; color: #4a5553; }
</style>
</head>
<body>
<div class="card">
  <header><span class="dot" id="dot"></span><b>ownlab</b><span>setup</span></header>
  <main id="main"><p>Loading…</p></main>
  <footer>This page is only served on the local network until the node joins a tailnet.</footer>
</div>
<script>
const main = document.getElementById('main');
const dot = document.getElementById('dot');
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
function render(s) {
  dot.className = 'dot ' + (s.phase === 'joined' ? 'ok' : 'wait');
  if (s.phase === 'login') {
    main.innerHTML = `<h1>Join your tailnet</h1>
      <p>Scan the code or open the link to add this ownlab to your tailnet. The web console is then served over HTTPS on the tailnet, signed in with a passkey.</p>
      ${s.qr ? `<div class="qr">${s.qr}</div>` : ''}
      <a class="button" href="${esc(s.auth_url)}" target="_blank" rel="noopener noreferrer">Log in to Tailscale</a>
      <code>${esc(s.auth_url)}</code>`;
  } else if (s.phase === 'joined') {
    main.innerHTML = `<h1>On the tailnet</h1>
      <p>This ownlab is <b>${esc(s.node)}</b>. Open the console from a device on the same tailnet.</p>
      ${s.console ? `<a class="button" href="${esc(s.console)}">Open the console</a><code>${esc(s.console)}</code>` : ''}
      ${s.error ? `<p class="err">${esc(s.error)}</p>` : ''}`;
  } else if (s.phase === 'disabled') {
    main.innerHTML = `<h1>Tailscale is off</h1><p>Enable <code>[tailscale]</code> in the daemon's config.toml to use the web console.</p>`;
  } else {
    main.innerHTML = `<h1>Starting Tailscale…</h1><p>${esc(s.state || '')}</p>${s.error ? `<p class="err">${esc(s.error)}</p>` : ''}`;
  }
}
let last = '';
async function poll() {
  try {
    const r = await fetch('state', { cache: 'no-store' });
    const t = await r.text();
    if (t !== last) { last = t; render(JSON.parse(t)); }
  } catch (e) {}
  setTimeout(poll, 2000);
}
poll();
</script>
</body>
</html>
"#;

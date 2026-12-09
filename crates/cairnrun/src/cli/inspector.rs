#![forbid(unsafe_code)]

use crate::error::sanitize_diagnostic;
use crate::replay::ExportedTranscript;

pub struct InspectorInput<'a> {
    pub transcript: &'a ExportedTranscript,
    /// `(handle, object_id, digest, size, mutable, preview_text)`
    pub object_summaries: &'a [(u32, String, String, usize, bool, String)],
}

/// Real HTML encoder escaping all 5 HTML-significant characters plus stripping/encoding
/// ASCII control characters so untrusted guest content can never execute or break layout (NFR-003, AC-021).
pub fn html_escape(input: &str) -> String {
    let cleaned = sanitize_diagnostic(input, 4096);
    let mut out = String::with_capacity(cleaned.len() + 16);
    for ch in cleaned.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Generate a static, semantic, accessible, zero-JavaScript, zero-remote-asset HTML inspector
/// strictly escaping every untrusted string (FR-009, NFR-003, AC-009, AC-021).
pub fn render_inspector_html(input: &InspectorInput<'_>) -> String {
    let t = input.transcript;
    let mut grant_rows = String::new();
    for g in &t.grant_lineage {
        let rights = g.rights.join(", ");
        grant_rows.push_str(&format!(
            "<tr><th scope=\"row\"><code>{}</code></th><td>{}</td><td><code>{}</code></td><td>{}</td><td>{} / {}</td><td>{} / {}</td><td><code>{}</code></td></tr>\n",
            html_escape(&g.id),
            html_escape(&g.subject),
            html_escape(g.parent_id.as_deref().unwrap_or("root")),
            if g.active { "active" } else { "revoked" },
            g.used_calls,
            g.max_calls,
            g.used_bytes,
            g.max_bytes,
            html_escape(&rights),
        ));
    }

    let mut obj_rows = String::new();
    for (handle, oid, digest, size, mutable, preview) in input.object_summaries {
        obj_rows.push_str(&format!(
            "<tr><th scope=\"row\">{}</th><td><code>{}</code></td><td>{}</td><td>{} B</td><td><code>{}</code></td><td><pre>{}</pre></td></tr>\n",
            handle,
            html_escape(oid),
            if *mutable { "mutable" } else { "immutable" },
            size,
            html_escape(digest),
            html_escape(preview),
        ));
    }

    let mut call_rows = String::new();
    for c in &t.entries {
        call_rows.push_str(&format!(
            "<tr><th scope=\"row\">{}</th><td><code>{}</code></td><td>{}</td><td><code>{}</code></td><td>{} B</td><td>{}</td><td>gen {}</td><td><code>{}</code></td><td><code>{}</code></td></tr>\n",
            c.ordinal,
            html_escape(&c.operation),
            c.handle,
            html_escape(&c.object_id),
            c.bytes_charged,
            html_escape(&c.status),
            c.generation,
            html_escape(&c.argument_digest),
            html_escape(&c.event_hash),
        ));
    }

    let mut trans_rows = String::new();
    for tr in &t.transitions {
        let gen_s = tr
            .generation
            .map(|g| g.to_string())
            .unwrap_or_else(|| "-".to_string());
        trans_rows.push_str(&format!(
            "<tr><th scope=\"row\">{}</th><td><code>{}</code></td><td>{}</td><td>{}</td></tr>\n",
            tr.seq,
            html_escape(&tr.kind),
            html_escape(&gen_s),
            tr.committed_ms,
        ));
    }

    let exit_str = t
        .exit_code
        .map(|v| v.to_string())
        .unwrap_or_else(|| "none".to_string());
    let err_code = t.error_code.as_deref().unwrap_or("none");
    let err_msg = t.error_message.as_deref().unwrap_or("none");

    format!(
        r##"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src 'none'; script-src 'none'; connect-src 'none'">
<title>CairnRun Offline Inspector - {run_id}</title>
<style>
  :root {{ color-scheme: light dark; }}
  body {{ font-family: system-ui, -apple-system, sans-serif; line-height: 1.5; max-width: 72rem; margin: 0 auto; padding: 1.25rem; color: #111827; background: #ffffff; }}
  a {{ color: #1d4ed8; }}
  a:visited {{ color: #6d28d9; }}
  a:focus-visible, button:focus-visible, summary:focus-visible {{ outline: 3px solid #2563eb; outline-offset: 2px; }}
  nav ul {{ display: flex; flex-wrap: wrap; gap: 1rem; list-style: none; padding: 0; }}
  table {{ width: 100%; border-collapse: collapse; margin: 1rem 0 1.5rem; font-size: 0.92rem; }}
  th, td {{ border: 1px solid #d1d5db; padding: 0.45rem 0.6rem; text-align: left; vertical-align: top; word-break: break-word; }}
  caption {{ font-weight: 700; text-align: left; margin-bottom: 0.4rem; }}
  pre {{ margin: 0; white-space: pre-wrap; max-width: 28rem; padding: 0.25rem 0.4rem; color: #111827; background: #f3f4f6; border-radius: 3px; }}
  code {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.88em; color: #111827; background: #f3f4f6; padding: 0.1rem 0.25rem; border-radius: 3px; }}
  .caveat {{ border-left: 4px solid #b45309; padding: 0.6rem 1rem; background: #fef3c7; color: #111827; }}
  .caveat code {{ color: #111827; background: #fde68a; }}
  @media (prefers-color-scheme: dark) {{
    body {{ color: #f3f4f6; background: #111827; }}
    a {{ color: #93c5fd; }}
    a:visited {{ color: #c4b5fd; }}
    a:focus-visible, button:focus-visible, summary:focus-visible {{ outline-color: #93c5fd; }}
    table, th, td {{ border-color: #4b5563; }}
    pre, code {{ color: #f9fafb; background: #1f2937; }}
    .caveat {{ border-left-color: #f59e0b; background: #451a03; color: #fef3c7; }}
    .caveat code {{ color: #fef3c7; background: #78350f; }}
  }}
</style>
</head>
<body>
<a href="#main-content">Skip to main content</a>
<header>
  <h1>CairnRun Offline Execution Inspector</h1>
  <p>Run <code>{run_id}</code> &middot; State: <strong>{state}</strong> &middot; Profile: <code>{profile}</code> &middot; Scope: <code>{scope}</code></p>
  <nav aria-label="Inspector sections">
    <ul>
      <li><a href="#metadata">Run metadata</a></li>
      <li><a href="#authority">Authority lineage</a></li>
      <li><a href="#objects">Objects and digests</a></li>
      <li><a href="#timeline">Committed effect timeline</a></li>
      <li><a href="#transitions">Lifecycle transitions</a></li>
      <li><a href="#caveats">Limits and caveats</a></li>
    </ul>
  </nav>
</header>
<main id="main-content">
  <section id="metadata" aria-labelledby="h-meta">
    <h2 id="h-meta">Run metadata</h2>
    <table>
      <caption>Immutable run execution provenance</caption>
      <tbody>
        <tr><th scope="row">Run ID</th><td><code>{run_id}</code></td></tr>
        <tr><th scope="row">Subject</th><td>{subject}</td></tr>
        <tr><th scope="row">State</th><td><strong>{state}</strong> (generation {gen}, attempts {attempts})</td></tr>
        <tr><th scope="row">Guest exit code</th><td><code>{exit_code}</code></td></tr>
        <tr><th scope="row">Error</th><td><code>{err_code}</code> &mdash; {err_msg}</td></tr>
        <tr><th scope="row">Module SHA-256</th><td><code>{module_digest}</code></td></tr>
        <tr><th scope="row">Input SHA-256</th><td><code>{input_digest}</code></td></tr>
        <tr><th scope="row">Engine fingerprint</th><td><code>{engine_fp}</code></td></tr>
        <tr><th scope="row">Fuel consumed / limit</th><td>{fuel_used} / {fuel_limit}</td></tr>
        <tr><th scope="row">Memory / wall limits</th><td>{mem_bytes} bytes / {wall_ms} ms</td></tr>
        <tr><th scope="row">Denied/invalid host calls</th><td>{invalid_calls}</td></tr>
        <tr><th scope="row">Transcript head hash</th><td><code>{head_hash}</code></td></tr>
      </tbody>
    </table>
  </section>

  <section id="authority" aria-labelledby="h-auth">
    <h2 id="h-auth">Authority lineage</h2>
    <table>
      <caption>Grant chain evaluated at every effect transaction</caption>
      <thead>
        <tr><th scope="col">Grant ID</th><th scope="col">Subject</th><th scope="col">Parent</th><th scope="col">Status</th><th scope="col">Calls</th><th scope="col">Bytes</th><th scope="col">Rights</th></tr>
      </thead>
      <tbody>
        {grant_rows}
      </tbody>
    </table>
  </section>

  <section id="objects" aria-labelledby="h-obj">
    <h2 id="h-obj">Objects and digests</h2>
    <table>
      <caption>Run-local handle bindings and SHA-256 object digests</caption>
      <thead>
        <tr><th scope="col">Handle</th><th scope="col">Object ID</th><th scope="col">Mutability</th><th scope="col">Size</th><th scope="col">SHA-256</th><th scope="col">Preview (escaped, truncated &le; 256 B)</th></tr>
      </thead>
      <tbody>
        {obj_rows}
      </tbody>
    </table>
  </section>

  <section id="timeline" aria-labelledby="h-time">
    <h2 id="h-time">Committed effect timeline</h2>
    <table>
      <caption>Hash-chained transactional call journal</caption>
      <thead>
        <tr><th scope="col">Ordinal</th><th scope="col">Operation</th><th scope="col">Handle</th><th scope="col">Object ID</th><th scope="col">Charged</th><th scope="col">Status</th><th scope="col">Gen</th><th scope="col">Argument SHA-256</th><th scope="col">Event SHA-256</th></tr>
      </thead>
      <tbody>
        {call_rows}
      </tbody>
    </table>
  </section>

  <section id="transitions" aria-labelledby="h-trans">
    <h2 id="h-trans">Lifecycle transitions</h2>
    <table>
      <caption>Serialized broker state transitions</caption>
      <thead>
        <tr><th scope="col">Seq</th><th scope="col">Transition</th><th scope="col">Generation</th><th scope="col">Timestamp (ms)</th></tr>
      </thead>
      <tbody>
        {trans_rows}
      </tbody>
    </table>
  </section>

  <section id="caveats" aria-labelledby="h-cav">
    <h2 id="h-cav">Limits and caveats</h2>
    <div class="caveat">
      <p><strong>Security &amp; integrity boundary:</strong> Under the pinned Wasmtime and Linux host assumptions, this guest ABI exposes only explicitly granted object operations and enforces fuel, memory, table, quota, and generation limits. Child worker processes isolate lifecycle/failure; they do not by themselves defeat a native Wasmtime engine escape or compromised host root. Hash-chain tamper detection is relative to a separately retained trusted <code>head_hash</code>/manifest; an actor controlling both bundle and verifier can replace the entire history.</p>
    </div>
  </section>
</main>
</body>
</html>
"##,
        run_id = html_escape(&t.run_id),
        state = html_escape(&t.state),
        profile = html_escape(&t.redaction_profile),
        scope = html_escape(&t.scope),
        subject = html_escape(&t.subject),
        gen = t.generation,
        attempts = t.attempts,
        exit_code = html_escape(&exit_str),
        err_code = html_escape(err_code),
        err_msg = html_escape(err_msg),
        module_digest = html_escape(&t.module_digest),
        input_digest = html_escape(&t.input_digest),
        engine_fp = html_escape(&t.engine_fingerprint),
        fuel_used = t.fuel_consumed,
        fuel_limit = t.fuel_limit,
        mem_bytes = t.memory_bytes,
        wall_ms = t.wall_timeout_ms,
        invalid_calls = t.invalid_calls,
        head_hash = html_escape(&t.head_hash),
        grant_rows = grant_rows,
        obj_rows = obj_rows,
        call_rows = call_rows,
        trans_rows = trans_rows,
    )
}

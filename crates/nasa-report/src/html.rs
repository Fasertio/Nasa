//! Original interactive HTML dashboard rendering.
//!
//! The design here is deliberately original: a deep-navy/slate dashboard
//! shell with a blue accent palette for structural and interactive
//! elements, and dedicated (non-blue) badge colors for `Triage` severity
//! so risk still reads at a glance. All scan-derived text (hostnames,
//! paths, principals, snippets) is HTML-escaped before being embedded
//! in static markup.
//!
//! The findings table is interactive: filtering, free-text search,
//! column sorting, pagination, a flag/done review workflow, and
//! clipboard/file:// convenience actions are implemented in
//! hand-written vanilla JavaScript inlined in a script tag below,
//! inspired by the analyst workflow in SnafflerParser
//! (https://github.com/zh54321/SnafflerParser) but written from
//! scratch against our own ReportModel -- no code or markup is ported
//! from that project. The finding rows themselves are never embedded
//! as static HTML: they are serialized to JSON inside a
//! script type="application/json" element and the page script builds
//! table rows from that data using document.createElement / textContent,
//! never innerHTML with untrusted content, so a finding whose path or
//! description contains markup cannot execute as HTML in the rendered
//! page. The one byte sequence that would be dangerous inside that
//! JSON -- a literal closing script tag -- is defused by
//! escape_closing_script_tag before the JSON is written into the page,
//! so it can never prematurely close the data script element and let
//! the next bytes be parsed as a new, executable script.

use std::time::{SystemTime, UNIX_EPOCH};

use serde::Serialize;

use crate::model::{AclSource, ExcessivePrivilegeShareRow, FindingRow, HostBreakdown};
use crate::ReportModel;

/// Escapes the five HTML-significant characters in `text` so it can be
/// embedded as element content or inside a double-quoted attribute
/// without being interpreted as markup.
pub(crate) fn escape_html(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            other => out.push(other),
        }
    }
    out
}

/// Defuses every case-insensitive occurrence of the literal byte
/// sequence `</script` in `text` by inserting a backslash before the
/// `/`, turning it into `<\/script`.
///
/// This is the standard mitigation for embedding arbitrary data inside
/// a `<script>` element: an HTML tokenizer ends a script element's text
/// content as soon as it sees `</script` (case-insensitively), no
/// matter what kind of content the script holds or how deeply nested in
/// a string literal that sequence appears. A finding whose `path` or
/// `description` happens to contain that sequence must not be able to
/// close our data `<script>` tag early and have the browser parse
/// whatever text immediately follows as new, executable markup. The
/// substitution does not change the meaning of the JSON once parsed
/// with `JSON.parse`, because `\/` inside a JSON string is just an
/// escaped `/`.
pub(crate) fn escape_closing_script_tag(text: &str) -> String {
    const PATTERN: &[u8] = b"</script";
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len() + 16);
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'<'
            && i + PATTERN.len() <= bytes.len()
            && bytes[i..i + PATTERN.len()].eq_ignore_ascii_case(PATTERN)
        {
            out.push_str("<\\/script");
            i += PATTERN.len();
            continue;
        }
        // `text` is valid UTF-8 and `bytes[i]` here is never the
        // continuation byte of a multi-byte character (the pattern
        // check above only matched on the ASCII byte '<'), so decoding
        // the next full `char` from this position is always safe.
        let ch = text[i..].chars().next().unwrap_or(
            '\u{fffd}', /* unreachable: i < bytes.len() guarantees a char */
        );
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// The JSON payload embedded in the page for the client-side findings
/// table: the finding rows themselves, plus a generation timestamp used
/// to namespace this report's review state in `localStorage` so two
/// different reports opened in the same browser don't share flag/done
/// state.
#[derive(Serialize)]
struct FindingsPayload<'a> {
    findings: &'a [FindingRow],
    generated_at: String,
}

/// Renders a full, self-contained HTML document for `model`.
pub fn render(model: &ReportModel) -> String {
    // Used only to namespace this report's browser-local review state
    // (see `FindingsPayload`); it is never part of `ReportModel` and so
    // never affects the CSV/JSON report output.
    let generated_at_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis();

    let body = format!(
        "{}{}{}{}",
        render_summary_section(model),
        render_excessive_table(model.excessive_privilege_shares()),
        render_findings_table(model.findings(), generated_at_ms),
        render_host_breakdown(model.hosts()),
    );
    wrap_page(&body)
}

fn wrap_page(body: &str) -> String {
    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>nasa report</title>
<style>{css}</style>
</head>
<body>
<header class="sh-header">
  <div class="sh-header-inner">
    <span class="sh-logo">nasa</span>
    <span class="sh-subtitle">SMB share &amp; findings report</span>
  </div>
</header>
<main class="sh-main">
{body}
</main>
<footer class="sh-footer">Generated by nasa-report</footer>
</body>
</html>
"#,
        css = STYLESHEET,
        body = body,
    )
}

fn render_summary_section(model: &ReportModel) -> String {
    let summary = model.summary();
    let sc = &summary.findings_by_severity;
    format!(
        r#"<section class="sh-section">
  <h2>Executive summary</h2>
  <div class="sh-cards">
    <div class="sh-card"><span class="sh-card-value">{hosts}</span><span class="sh-card-label">Hosts scanned</span></div>
    <div class="sh-card"><span class="sh-card-value">{shares}</span><span class="sh-card-label">Shares discovered</span></div>
    <div class="sh-card"><span class="sh-card-value">{excessive}</span><span class="sh-card-label">Shares w/ excessive privileges</span></div>
    <div class="sh-card"><span class="sh-card-value">{total}</span><span class="sh-card-label">Total findings</span></div>
  </div>
  <div class="sh-badges">
    <span class="sh-badge sh-badge-black">Black {black}</span>
    <span class="sh-badge sh-badge-red">Red {red}</span>
    <span class="sh-badge sh-badge-yellow">Yellow {yellow}</span>
    <span class="sh-badge sh-badge-green">Green {green}</span>
  </div>
  <details class="sh-legend">
    <summary>What do the triage colors mean?</summary>
    <ul>
      <li><strong>Black</strong> findings are the ones you act on immediately and report up &mdash; they represent a credential or secret that, if real, is an immediate path to further compromise (a private key, an NTDS.DIT dump, a password-manager vault file). Pull the actual file and confirm by hand; nasa tells you where to look, it doesn't validate the secret for you.</li>
      <li><strong>Red</strong> findings need a human to read them &mdash; they're often real but sometimes a false positive (a <code>password=</code> pattern in a comment, a test fixture, a certificate that legitimately shouldn't have a private key bundled but sometimes does for internal tooling reasons).</li>
      <li><strong>Yellow</strong> findings are worth a pass once you've cleared the Black/Red queue &mdash; they tend to be high-volume and low-hit-rate (every <code>.bak</code> file on a file server, for instance), so triage them in bulk rather than one at a time.</li>
      <li><strong>Green</strong> findings generally aren't emitted at all in the default rule set &mdash; they only show up if a custom rule set chose to flag something at that level.</li>
    </ul>
  </details>
</section>
"#,
        hosts = summary.hosts_scanned,
        shares = summary.shares_discovered,
        excessive = summary.shares_with_excessive_privileges,
        total = sc.total(),
        black = sc.black,
        red = sc.red,
        yellow = sc.yellow,
        green = sc.green,
    )
}

fn acl_source_class(source: AclSource) -> &'static str {
    match source {
        AclSource::Share => "sh-pill-share",
        AclSource::Ntfs => "sh-pill-ntfs",
    }
}

fn render_excessive_table(rows: &[ExcessivePrivilegeShareRow]) -> String {
    if rows.is_empty() {
        return section_with_empty_state(
            "Excessive-privilege shares",
            "No shares with excessive privileges were found.",
        );
    }
    let body_rows: String = rows
        .iter()
        .map(|row| {
            format!(
                r#"<tr>
  <td>{host}</td>
  <td>{share}</td>
  <td class="sh-cell-path">{path}</td>
  <td>{principal}</td>
  <td>{read}</td>
  <td>{write}</td>
  <td><span class="sh-pill {source_class}">{source}</span></td>
</tr>
"#,
                host = escape_html(&row.host),
                share = escape_html(&row.share),
                path = escape_html(&row.path),
                principal = escape_html(&row.principal),
                read = yes_no(row.read),
                write = yes_no(row.write),
                source_class = acl_source_class(row.acl_source),
                source = row.acl_source.label(),
            )
        })
        .collect();

    format!(
        r#"<section class="sh-section">
  <h2>Excessive-privilege share inventory</h2>
  <div class="sh-table-wrap">
  <table class="sh-table">
    <thead><tr>
      <th>Host</th><th>Share</th><th>Path</th><th>Principal</th>
      <th>Read</th><th>Write</th><th>ACL source</th>
    </tr></thead>
    <tbody>
{rows}    </tbody>
  </table>
  </div>
</section>
"#,
        rows = body_rows,
    )
}

fn render_findings_table(rows: &[FindingRow], generated_at_ms: u128) -> String {
    if rows.is_empty() {
        return section_with_empty_state("Findings", "No findings were produced for this scan.");
    }

    let payload = FindingsPayload {
        findings: rows,
        generated_at: generated_at_ms.to_string(),
    };
    // `FindingRow` holds only strings and an enum-derived string label,
    // so serialization is infallible in practice; fall back to an empty
    // payload rather than panicking if that ever stops being true.
    let json = serde_json::to_string(&payload)
        .unwrap_or_else(|_| r#"{"findings":[],"generated_at":"0"}"#.to_string());
    let json = escape_closing_script_tag(&json);

    format!(
        r#"<section class="sh-section">
  <h2>Findings</h2>
  {controls}
  <div class="sh-table-wrap">
  <table class="sh-table sh-findings-table" id="sh-findings-table">
    <thead><tr>
      <th data-sort="host">Host</th>
      <th data-sort="share">Share</th>
      <th data-sort="path">Path</th>
      <th data-sort="rule_name">Rule</th>
      <th data-sort="triage">Triage</th>
      <th>Matched content</th>
      <th>Review</th>
      <th>Actions</th>
    </tr></thead>
    <tbody id="sh-findings-body"></tbody>
  </table>
  </div>
  <p class="sh-review-note">Flag/Done state is stored in this browser's local storage only &mdash; it is not shared between machines or browsers, and a different scan's report keeps its own, separate state.</p>
  <noscript><p class="sh-empty">Enable JavaScript to filter, search, sort, paginate, and triage findings. Without it, the findings table above stays empty.</p></noscript>
  <script type="application/json" id="nasa-report-data">{json}</script>
  <script>{js}</script>
</section>
"#,
        controls = FINDINGS_CONTROLS,
        json = json,
        js = FINDINGS_SCRIPT,
    )
}

fn render_host_breakdown(hosts: &[HostBreakdown]) -> String {
    if hosts.is_empty() {
        return section_with_empty_state("Per-host breakdown", "No hosts were scanned.");
    }
    let body_rows: String = hosts
        .iter()
        .map(|host| {
            format!(
                r#"<tr>
  <td>{hostname}</td>
  <td>{dns}</td>
  <td>{os}</td>
  <td>{shares}</td>
  <td>{excessive}</td>
  <td>{findings}</td>
</tr>
"#,
                hostname = escape_html(&host.host),
                dns = escape_html(host.dns_name.as_deref().unwrap_or("-")),
                os = escape_html(host.operating_system.as_deref().unwrap_or("-")),
                shares = host.share_count,
                excessive = host.excessive_share_count,
                findings = host.finding_count,
            )
        })
        .collect();

    format!(
        r#"<section class="sh-section">
  <h2>Per-host breakdown</h2>
  <details class="sh-details">
  <summary>Show {count} host(s)</summary>
  <div class="sh-table-wrap">
  <table class="sh-table">
    <thead><tr>
      <th>Host</th><th>DNS name</th><th>Operating system</th>
      <th>Shares</th><th>Excessive shares</th><th>Findings</th>
    </tr></thead>
    <tbody>
{rows}    </tbody>
  </table>
  </div>
  </details>
</section>
"#,
        count = hosts.len(),
        rows = body_rows,
    )
}

fn section_with_empty_state(title: &str, message: &str) -> String {
    format!(
        r#"<section class="sh-section">
  <h2>{title}</h2>
  <p class="sh-empty">{message}</p>
</section>
"#,
        title = escape_html(title),
        message = escape_html(message),
    )
}

fn yes_no(value: bool) -> &'static str {
    if value {
        "Yes"
    } else {
        "No"
    }
}

/// Static (non-data-dependent) toolbar markup above the findings table:
/// search box, severity/extension/host/share filters, reset button,
/// page-size selector and pager. Populated/driven entirely by
/// `FINDINGS_SCRIPT` at load time.
const FINDINGS_CONTROLS: &str = r#"<div class="sh-controls">
  <div class="sh-control-row">
    <input type="text" id="sh-search" class="sh-search-input" placeholder="Search path, rule, or matched content...">
  </div>
  <div class="sh-control-row sh-filter-row">
    <fieldset class="sh-severity-filter">
      <legend>Severity</legend>
      <label><input type="checkbox" class="sh-filter-severity" value="Black" checked> Black</label>
      <label><input type="checkbox" class="sh-filter-severity" value="Red" checked> Red</label>
      <label><input type="checkbox" class="sh-filter-severity" value="Yellow" checked> Yellow</label>
      <label><input type="checkbox" class="sh-filter-severity" value="Green" checked> Green</label>
    </fieldset>
    <label class="sh-select-label">Extension
      <select id="sh-filter-ext"><option value="">All</option></select>
    </label>
    <label class="sh-select-label">Host
      <select id="sh-filter-host"><option value="">All</option></select>
    </label>
    <label class="sh-select-label">Share
      <select id="sh-filter-share"><option value="">All</option></select>
    </label>
    <button type="button" id="sh-reset-filters" class="sh-btn-secondary">Reset filters</button>
  </div>
  <div class="sh-control-row sh-page-row">
    <span id="sh-result-count"></span>
    <label class="sh-select-label">Rows per page
      <select id="sh-page-size">
        <option value="25">25</option>
        <option value="50" selected>50</option>
        <option value="100">100</option>
        <option value="all">All</option>
      </select>
    </label>
    <div class="sh-pager">
      <button type="button" id="sh-page-prev" class="sh-btn-secondary">&laquo; Prev</button>
      <span id="sh-page-indicator"></span>
      <button type="button" id="sh-page-next" class="sh-btn-secondary">Next &raquo;</button>
    </div>
  </div>
</div>"#;

/// The findings table's client-side behavior: hand-written vanilla
/// JavaScript, no build step, no external libraries. Reads the dataset
/// out of `#nasa-report-data`, then owns filtering, search, sorting,
/// pagination, the flag/done review workflow (persisted to
/// `localStorage`), and the copy/open-folder row actions. Builds all
/// row content via `document.createElement` / `textContent` /
/// `document.createTextNode`, never via `innerHTML` with finding data,
/// so nothing in a finding's path/rule/description can be parsed as
/// markup no matter what characters it contains.
const FINDINGS_SCRIPT: &str = r#"(function () {
  var dataEl = document.getElementById('nasa-report-data');
  if (!dataEl) { return; }
  var payload;
  try {
    payload = JSON.parse(dataEl.textContent);
  } catch (err) {
    return;
  }
  var findings = payload.findings || [];
  var generatedAt = payload.generated_at || '0';
  var storageKey = 'nasa-report-review:' + generatedAt;

  var severityRank = { Black: 0, Red: 1, Yellow: 2, Green: 3 };

  function findingId(f) {
    return f.host + '|' + f.share + '|' + f.path + '|' + f.rule_name;
  }

  function loadReview() {
    try {
      var raw = window.localStorage.getItem(storageKey);
      return raw ? JSON.parse(raw) : {};
    } catch (err) {
      return {};
    }
  }
  function saveReview(reviewState) {
    try {
      window.localStorage.setItem(storageKey, JSON.stringify(reviewState));
    } catch (err) {
      // localStorage unavailable (private browsing, quota, disabled) --
      // the toggle still updates on screen, it just won't persist.
    }
  }
  var reviewState = loadReview();

  function extensionOf(path) {
    var segments = path.split(/[\\/]/);
    var name = segments[segments.length - 1] || '';
    var dot = name.lastIndexOf('.');
    if (dot <= 0) { return '(none)'; }
    return name.slice(dot + 1).toLowerCase();
  }

  function parentOf(path) {
    var idx = Math.max(path.lastIndexOf('\\'), path.lastIndexOf('/'));
    if (idx <= 0) { return path; }
    return path.slice(0, idx);
  }

  function fileUriFor(path) {
    var normalized = path.replace(/\\/g, '/');
    if (normalized.indexOf('//') === 0) {
      return 'file:' + normalized;
    }
    if (/^[a-zA-Z]:\//.test(normalized)) {
      return 'file:///' + normalized;
    }
    return 'file://' + normalized;
  }

  function triageClass(triage) {
    switch (triage) {
      case 'Black': return 'sh-badge-black';
      case 'Red': return 'sh-badge-red';
      case 'Yellow': return 'sh-badge-yellow';
      default: return 'sh-badge-green';
    }
  }

  var state = {
    search: '',
    severities: { Black: true, Red: true, Yellow: true, Green: true },
    ext: '',
    host: '',
    share: '',
    sortKey: 'triage',
    sortDir: 'asc',
    page: 1,
    pageSize: 50
  };

  var els = {
    search: document.getElementById('sh-search'),
    ext: document.getElementById('sh-filter-ext'),
    host: document.getElementById('sh-filter-host'),
    share: document.getElementById('sh-filter-share'),
    reset: document.getElementById('sh-reset-filters'),
    pageSize: document.getElementById('sh-page-size'),
    pagePrev: document.getElementById('sh-page-prev'),
    pageNext: document.getElementById('sh-page-next'),
    pageIndicator: document.getElementById('sh-page-indicator'),
    resultCount: document.getElementById('sh-result-count'),
    body: document.getElementById('sh-findings-body'),
    table: document.getElementById('sh-findings-table'),
    severityBoxes: document.querySelectorAll('.sh-filter-severity')
  };

  function populateSelect(selectEl, values) {
    var sorted = values.slice().sort();
    for (var i = 0; i < sorted.length; i++) {
      var opt = document.createElement('option');
      opt.value = sorted[i];
      opt.textContent = sorted[i];
      selectEl.appendChild(opt);
    }
  }

  (function initFilterOptions() {
    var exts = {};
    var hosts = {};
    var shares = {};
    findings.forEach(function (f) {
      exts[extensionOf(f.path)] = true;
      hosts[f.host] = true;
      shares[f.share] = true;
    });
    populateSelect(els.ext, Object.keys(exts));
    populateSelect(els.host, Object.keys(hosts));
    populateSelect(els.share, Object.keys(shares));
  })();

  function matchesFilters(f) {
    if (!state.severities[f.triage]) { return false; }
    if (state.ext && extensionOf(f.path) !== state.ext) { return false; }
    if (state.host && f.host !== state.host) { return false; }
    if (state.share && f.share !== state.share) { return false; }
    if (state.search) {
      var needle = state.search.toLowerCase();
      var haystack = (f.path + ' ' + f.rule_name + ' ' + f.snippet).toLowerCase();
      if (haystack.indexOf(needle) === -1) { return false; }
    }
    return true;
  }

  function compareBy(key) {
    return function (a, b) {
      if (key === 'triage') {
        var ra = severityRank[a.triage] !== undefined ? severityRank[a.triage] : 4;
        var rb = severityRank[b.triage] !== undefined ? severityRank[b.triage] : 4;
        return ra - rb;
      }
      var av = (a[key] || '').toString().toLowerCase();
      var bv = (b[key] || '').toString().toLowerCase();
      if (av < bv) { return -1; }
      if (av > bv) { return 1; }
      return 0;
    };
  }

  function sortedFiltered() {
    var filtered = findings.filter(matchesFilters);
    var primaryCmp = compareBy(state.sortKey);
    var hostCmp = compareBy('host');
    filtered.sort(function (a, b) {
      var primary = primaryCmp(a, b);
      if (primary !== 0) { return primary; }
      return hostCmp(a, b);
    });
    if (state.sortDir === 'desc') { filtered.reverse(); }
    return filtered;
  }

  function highlightInto(container, text, term) {
    container.textContent = '';
    if (!term) {
      container.appendChild(document.createTextNode(text));
      return;
    }
    var lower = text.toLowerCase();
    var needle = term.toLowerCase();
    var i = 0;
    while (i < text.length) {
      var idx = lower.indexOf(needle, i);
      if (idx === -1) {
        container.appendChild(document.createTextNode(text.slice(i)));
        break;
      }
      if (idx > i) {
        container.appendChild(document.createTextNode(text.slice(i, idx)));
      }
      var mark = document.createElement('mark');
      mark.appendChild(document.createTextNode(text.slice(idx, idx + needle.length)));
      container.appendChild(mark);
      i = idx + needle.length;
    }
  }

  function makeToggleButton(label, active, onToggle) {
    var btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'sh-toggle-btn' + (active ? ' active' : '');
    btn.textContent = label;
    btn.addEventListener('click', function () {
      onToggle(btn);
    });
    return btn;
  }

  function makeCopyButton(label, value) {
    var btn = document.createElement('button');
    btn.type = 'button';
    btn.textContent = label;
    btn.addEventListener('click', function () {
      if (!navigator.clipboard || !navigator.clipboard.writeText) { return; }
      navigator.clipboard.writeText(value).then(function () {
        var original = btn.textContent;
        btn.textContent = 'Copied!';
        setTimeout(function () {
          btn.textContent = original;
        }, 1200);
      }, function () {
        // Clipboard write rejected (permissions / insecure context) --
        // leave the button unchanged rather than claim it worked.
      });
    });
    return btn;
  }

  function renderRows(pageItems) {
    els.body.textContent = '';
    if (pageItems.length === 0) {
      var emptyRow = document.createElement('tr');
      var emptyCell = document.createElement('td');
      emptyCell.colSpan = 8;
      emptyCell.className = 'sh-empty';
      emptyCell.textContent = 'No findings match the current filters.';
      emptyRow.appendChild(emptyCell);
      els.body.appendChild(emptyRow);
      return;
    }
    pageItems.forEach(function (f) {
      var id = findingId(f);
      var review = reviewState[id] || { flagged: false, done: false };
      var tr = document.createElement('tr');

      var tdHost = document.createElement('td');
      tdHost.textContent = f.host;
      tr.appendChild(tdHost);

      var tdShare = document.createElement('td');
      tdShare.textContent = f.share;
      tr.appendChild(tdShare);

      var tdPath = document.createElement('td');
      tdPath.className = 'sh-cell-path';
      highlightInto(tdPath, f.path, state.search);
      tr.appendChild(tdPath);

      var tdRule = document.createElement('td');
      tdRule.textContent = f.rule_name;
      tr.appendChild(tdRule);

      var tdTriage = document.createElement('td');
      var badge = document.createElement('span');
      badge.className = 'sh-badge ' + triageClass(f.triage);
      badge.textContent = f.triage;
      tdTriage.appendChild(badge);
      tr.appendChild(tdTriage);

      var tdSnippet = document.createElement('td');
      tdSnippet.className = 'sh-cell-snippet';
      var code = document.createElement('code');
      highlightInto(code, f.snippet, state.search);
      tdSnippet.appendChild(code);
      tr.appendChild(tdSnippet);

      var tdReview = document.createElement('td');
      tdReview.className = 'sh-review-cell';
      var flagBtn = makeToggleButton('\u2605 Flagged', review.flagged, function (btn) {
        review.flagged = !review.flagged;
        btn.classList.toggle('active', review.flagged);
        reviewState[id] = review;
        saveReview(reviewState);
      });
      flagBtn.classList.add('sh-toggle-flag');
      if (review.flagged) { flagBtn.classList.add('active'); }
      var doneBtn = makeToggleButton('\u2713 Done', review.done, function (btn) {
        review.done = !review.done;
        btn.classList.toggle('active', review.done);
        reviewState[id] = review;
        saveReview(reviewState);
      });
      doneBtn.classList.add('sh-toggle-done');
      if (review.done) { doneBtn.classList.add('active'); }
      tdReview.appendChild(flagBtn);
      tdReview.appendChild(doneBtn);
      tr.appendChild(tdReview);

      var tdActions = document.createElement('td');
      tdActions.className = 'sh-actions-cell';
      tdActions.appendChild(makeCopyButton('Copy UNC path', f.path));
      tdActions.appendChild(makeCopyButton('Copy parent path', parentOf(f.path)));
      var openLink = document.createElement('a');
      openLink.href = fileUriFor(parentOf(f.path));
      openLink.target = '_blank';
      openLink.rel = 'noopener noreferrer';
      openLink.textContent = 'Open parent folder';
      openLink.title = 'Best-effort only: depends on the browser/OS allowing file:// UNC navigation, and may be blocked.';
      tdActions.appendChild(openLink);
      tr.appendChild(tdActions);

      els.body.appendChild(tr);
    });
  }

  function updatePager(total, totalPages) {
    els.resultCount.textContent = total + ' finding(s)';
    els.pageIndicator.textContent = 'Page ' + state.page + ' of ' + totalPages;
    els.pagePrev.disabled = state.page <= 1;
    els.pageNext.disabled = state.page >= totalPages;
  }

  function renderSortIndicators() {
    var headers = els.table.querySelectorAll('th[data-sort]');
    headers.forEach(function (th) {
      th.classList.remove('sh-sort-asc', 'sh-sort-desc');
      if (th.getAttribute('data-sort') === state.sortKey) {
        th.classList.add(state.sortDir === 'asc' ? 'sh-sort-asc' : 'sh-sort-desc');
      }
    });
  }

  function render() {
    var filtered = sortedFiltered();
    var pageSize = state.pageSize === 'all' ? (filtered.length || 1) : state.pageSize;
    var totalPages = Math.max(1, Math.ceil(filtered.length / pageSize));
    if (state.page > totalPages) { state.page = totalPages; }
    if (state.page < 1) { state.page = 1; }
    var start = (state.page - 1) * pageSize;
    var pageItems = state.pageSize === 'all' ? filtered : filtered.slice(start, start + pageSize);
    renderRows(pageItems);
    updatePager(filtered.length, totalPages);
    renderSortIndicators();
  }

  els.search.addEventListener('input', function () {
    state.search = els.search.value;
    state.page = 1;
    render();
  });
  els.severityBoxes.forEach(function (box) {
    box.addEventListener('change', function () {
      state.severities[box.value] = box.checked;
      state.page = 1;
      render();
    });
  });
  els.ext.addEventListener('change', function () {
    state.ext = els.ext.value;
    state.page = 1;
    render();
  });
  els.host.addEventListener('change', function () {
    state.host = els.host.value;
    state.page = 1;
    render();
  });
  els.share.addEventListener('change', function () {
    state.share = els.share.value;
    state.page = 1;
    render();
  });
  els.reset.addEventListener('click', function () {
    state.search = '';
    state.ext = '';
    state.host = '';
    state.share = '';
    state.severities = { Black: true, Red: true, Yellow: true, Green: true };
    els.search.value = '';
    els.ext.value = '';
    els.host.value = '';
    els.share.value = '';
    els.severityBoxes.forEach(function (box) { box.checked = true; });
    state.page = 1;
    render();
  });
  els.pageSize.addEventListener('change', function () {
    state.pageSize = els.pageSize.value === 'all' ? 'all' : parseInt(els.pageSize.value, 10);
    state.page = 1;
    render();
  });
  els.pagePrev.addEventListener('click', function () {
    state.page -= 1;
    render();
  });
  els.pageNext.addEventListener('click', function () {
    state.page += 1;
    render();
  });
  els.table.querySelectorAll('th[data-sort]').forEach(function (th) {
    th.addEventListener('click', function () {
      var key = th.getAttribute('data-sort');
      if (state.sortKey === key) {
        state.sortDir = state.sortDir === 'asc' ? 'desc' : 'asc';
      } else {
        state.sortKey = key;
        state.sortDir = 'asc';
      }
      render();
    });
  });

  render();
})();"#;

const STYLESHEET: &str = r#"
:root {
  --sh-bg: #0b1220;
  --sh-panel: #121c30;
  --sh-panel-alt: #16233c;
  --sh-border: #223253;
  --sh-text: #e6edf7;
  --sh-text-dim: #93a4c3;
  --sh-accent: #4f8cff;
  --sh-accent-dim: #2d5fc4;
}
* { box-sizing: border-box; }
body {
  margin: 0;
  font-family: "Segoe UI", Helvetica, Arial, sans-serif;
  background: var(--sh-bg);
  color: var(--sh-text);
  line-height: 1.45;
}
.sh-header {
  background: linear-gradient(90deg, #0d1830, #16255066);
  border-bottom: 1px solid var(--sh-border);
  padding: 1.25rem 2rem;
}
.sh-header-inner { display: flex; align-items: baseline; gap: 0.75rem; }
.sh-logo { font-size: 1.4rem; font-weight: 700; color: var(--sh-accent); letter-spacing: 0.02em; }
.sh-subtitle { color: var(--sh-text-dim); font-size: 0.95rem; }
.sh-main { max-width: 1200px; margin: 0 auto; padding: 1.5rem 2rem 3rem; }
.sh-section { margin-bottom: 2rem; }
.sh-section h2 {
  font-size: 1.1rem;
  text-transform: uppercase;
  letter-spacing: 0.06em;
  color: var(--sh-accent);
  border-bottom: 1px solid var(--sh-border);
  padding-bottom: 0.4rem;
  margin-bottom: 1rem;
}
.sh-cards { display: flex; flex-wrap: wrap; gap: 1rem; margin-bottom: 1rem; }
.sh-card {
  background: var(--sh-panel);
  border: 1px solid var(--sh-border);
  border-radius: 8px;
  padding: 1rem 1.25rem;
  min-width: 170px;
  display: flex;
  flex-direction: column;
  gap: 0.25rem;
}
.sh-card-value { font-size: 1.8rem; font-weight: 700; color: var(--sh-text); }
.sh-card-label { font-size: 0.8rem; color: var(--sh-text-dim); }
.sh-badges { display: flex; flex-wrap: wrap; gap: 0.5rem; }
.sh-badge {
  display: inline-block;
  padding: 0.2rem 0.6rem;
  border-radius: 999px;
  font-size: 0.8rem;
  font-weight: 600;
  color: #0b1220;
}
.sh-badge-black { background: #c9cedb; color: #0b1220; border: 1px solid #0b1220; }
.sh-badge-red { background: #ff5c6c; }
.sh-badge-yellow { background: #ffcc4d; }
.sh-badge-green { background: #4ddba0; }
.sh-legend { margin-top: 0.75rem; color: var(--sh-text-dim); font-size: 0.85rem; }
.sh-legend summary { cursor: pointer; color: var(--sh-accent); }
.sh-legend ul { margin: 0.5rem 0 0; padding-left: 1.25rem; }
.sh-legend li { margin-bottom: 0.3rem; }
.sh-table-wrap { overflow-x: auto; border: 1px solid var(--sh-border); border-radius: 8px; }
.sh-table { width: 100%; border-collapse: collapse; font-size: 0.9rem; background: var(--sh-panel); }
.sh-table th, .sh-table td {
  padding: 0.55rem 0.75rem;
  border-bottom: 1px solid var(--sh-border);
  text-align: left;
  vertical-align: top;
}
.sh-table thead th {
  background: var(--sh-panel-alt);
  color: var(--sh-text-dim);
  font-size: 0.78rem;
  text-transform: uppercase;
  letter-spacing: 0.04em;
  position: sticky;
  top: 0;
}
.sh-table tbody tr:hover { background: #18284580; }
.sh-cell-path { font-family: Consolas, "Courier New", monospace; word-break: break-all; max-width: 320px; }
.sh-cell-snippet { font-family: Consolas, "Courier New", monospace; max-width: 420px; }
.sh-cell-snippet code { white-space: pre-wrap; word-break: break-word; color: var(--sh-text-dim); }
.sh-pill { padding: 0.1rem 0.5rem; border-radius: 4px; font-size: 0.75rem; font-weight: 600; }
.sh-pill-share { background: var(--sh-accent-dim); color: #eaf1ff; }
.sh-pill-ntfs { background: #27406e; color: #cfe0ff; border: 1px solid var(--sh-accent); }
.sh-empty { color: var(--sh-text-dim); font-style: italic; }
.sh-details summary {
  cursor: pointer;
  color: var(--sh-accent);
  font-weight: 600;
  margin-bottom: 0.75rem;
}
.sh-footer {
  text-align: center;
  color: var(--sh-text-dim);
  font-size: 0.8rem;
  padding: 1.5rem;
  border-top: 1px solid var(--sh-border);
}
.sh-controls { display: flex; flex-direction: column; gap: 0.75rem; margin-bottom: 1rem; }
.sh-control-row { display: flex; flex-wrap: wrap; align-items: center; gap: 0.75rem; }
.sh-search-input {
  flex: 1;
  min-width: 220px;
  padding: 0.5rem 0.75rem;
  border-radius: 6px;
  border: 1px solid var(--sh-border);
  background: var(--sh-panel);
  color: var(--sh-text);
  font-size: 0.9rem;
}
.sh-severity-filter {
  display: flex;
  align-items: center;
  gap: 0.75rem;
  border: 1px solid var(--sh-border);
  border-radius: 6px;
  padding: 0.35rem 0.75rem;
  margin: 0;
}
.sh-severity-filter legend { padding: 0 0.35rem; color: var(--sh-text-dim); font-size: 0.75rem; text-transform: uppercase; }
.sh-severity-filter label { display: flex; align-items: center; gap: 0.3rem; font-size: 0.85rem; }
.sh-select-label { display: flex; align-items: center; gap: 0.4rem; font-size: 0.85rem; color: var(--sh-text-dim); }
.sh-select-label select {
  background: var(--sh-panel);
  color: var(--sh-text);
  border: 1px solid var(--sh-border);
  border-radius: 6px;
  padding: 0.3rem 0.5rem;
}
.sh-btn-secondary {
  background: var(--sh-panel-alt);
  color: var(--sh-text);
  border: 1px solid var(--sh-border);
  border-radius: 6px;
  padding: 0.35rem 0.75rem;
  font-size: 0.82rem;
  cursor: pointer;
}
.sh-btn-secondary:hover { border-color: var(--sh-accent); }
.sh-btn-secondary:disabled { opacity: 0.5; cursor: default; }
.sh-page-row { justify-content: space-between; }
.sh-pager { display: flex; align-items: center; gap: 0.6rem; }
#sh-result-count, #sh-page-indicator { color: var(--sh-text-dim); font-size: 0.82rem; }
.sh-findings-table th[data-sort] { cursor: pointer; user-select: none; }
.sh-findings-table th[data-sort]::after { content: ""; margin-left: 0.3rem; opacity: 0.5; }
.sh-findings-table th[data-sort].sh-sort-asc::after { content: "\25B2"; opacity: 1; }
.sh-findings-table th[data-sort].sh-sort-desc::after { content: "\25BC"; opacity: 1; }
mark { background: var(--sh-accent); color: #0b1220; padding: 0 0.1rem; border-radius: 2px; }
.sh-review-cell { display: flex; flex-direction: column; gap: 0.3rem; }
.sh-toggle-btn {
  background: var(--sh-panel-alt);
  border: 1px solid var(--sh-border);
  color: var(--sh-text-dim);
  border-radius: 6px;
  padding: 0.2rem 0.5rem;
  font-size: 0.78rem;
  cursor: pointer;
  text-align: left;
}
.sh-toggle-btn.active { border-color: var(--sh-accent); color: var(--sh-text); background: #1b2b4d; }
.sh-toggle-flag.active { color: #ffcc4d; border-color: #ffcc4d; }
.sh-toggle-done.active { color: #4ddba0; border-color: #4ddba0; }
.sh-actions-cell { display: flex; flex-direction: column; gap: 0.3rem; }
.sh-actions-cell button, .sh-actions-cell a {
  background: var(--sh-panel-alt);
  border: 1px solid var(--sh-border);
  color: var(--sh-text-dim);
  border-radius: 6px;
  padding: 0.2rem 0.5rem;
  font-size: 0.76rem;
  cursor: pointer;
  text-decoration: none;
  text-align: center;
}
.sh-actions-cell button:hover, .sh-actions-cell a:hover { border-color: var(--sh-accent); color: var(--sh-text); }
.sh-review-note { color: var(--sh-text-dim); font-size: 0.8rem; font-style: italic; margin-top: 0.5rem; }
"#;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escape_html_neutralizes_script_tags() {
        let escaped = escape_html(r#"<script>alert('x')</script>"#);
        assert!(!escaped.contains("<script>"));
        assert_eq!(escaped, "&lt;script&gt;alert(&#39;x&#39;)&lt;/script&gt;");
    }

    #[test]
    fn escape_html_handles_ampersand_and_quotes() {
        assert_eq!(escape_html(r#"a & "b""#), "a &amp; &quot;b&quot;");
    }

    #[test]
    fn escape_closing_script_tag_breaks_every_case_variant() {
        let input = "a</script>b</SCRIPT>c</ScRiPt d";
        let escaped = escape_closing_script_tag(input);
        assert!(!escaped.to_ascii_lowercase().contains("</script"));
        assert!(escaped.contains("<\\/script"));
    }

    #[test]
    fn escape_closing_script_tag_leaves_unrelated_text_untouched() {
        let input = "no closing tag here, just </scri and <scrip and </ div";
        assert_eq!(escape_closing_script_tag(input), input);
    }

    #[test]
    fn render_embeds_escaped_malicious_share_host_and_path() {
        use nasa_core::{
            AceEntry, AcePermissions, AcePrincipal, ComputerInfo, ShareAcl, ShareInfo,
        };

        // The excessive-privilege share table is still rendered as
        // static HTML (unlike findings, which move to a JSON data
        // island -- see the `escape_closing_script_tag` tests for that
        // path's XSS defenses), so it must still escape every
        // scan-derived string through `escape_html`.
        let shares = vec![ShareInfo {
            host: r#"<script>alert(1)</script>"#.to_string(),
            name: "Evil$".to_string(),
            local_path: Some(r#"C:\<img src=x onerror=alert(1)>"#.to_string()),
            remark: None,
            acl: ShareAcl {
                share_aces: vec![AceEntry {
                    principal: AcePrincipal::Everyone,
                    permissions: AcePermissions {
                        read: true,
                        write: false,
                        full_control: false,
                    },
                }],
                ntfs_aces: Vec::new(),
            },
        }];
        let model = ReportModel::from_scan(Vec::<ComputerInfo>::new(), shares, Vec::new());

        let html = render(&model);

        assert!(!html.contains("<script>alert(1)</script>"));
        assert!(!html.contains("<img src=x onerror=alert(1)>"));
        assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
    }

    #[test]
    fn render_defuses_closing_script_tag_inside_embedded_finding_json() {
        use nasa_core::{ComputerInfo, Finding, Severity};

        let findings = vec![Finding {
            host: "FILESRV01".to_string(),
            share: "Evil$".to_string(),
            path: r"\\FILESRV01\Evil$\file.txt".to_string(),
            rule_name: "xss-probe".to_string(),
            triage: Severity::Red,
            description: "foo</script><script>evil()</script>bar".to_string(),
        }];
        let model = ReportModel::from_scan(Vec::<ComputerInfo>::new(), Vec::new(), findings);

        let html = render(&model);

        // The page's own real <script> tags (data payload, behavior
        // script) still close normally...
        assert!(html.contains("</script>"));
        // ...but the malicious description can't inject a *new* one:
        // every `</script` that came from finding data must have been
        // defused before reaching this point.
        assert!(!html.contains("<script>evil()</script>"));
        let data_section = extract_data_script_text(&html);
        assert!(!data_section.to_ascii_lowercase().contains("</script"));
    }

    #[test]
    fn embedded_findings_json_round_trips_through_the_dom_data_script() {
        use nasa_core::{ComputerInfo, Finding, Severity};

        let findings = vec![
            Finding {
                host: "FILESRV01".to_string(),
                share: "Finance$".to_string(),
                path: r"\\FILESRV01\Finance$\budget.xlsx".to_string(),
                rule_name: "plaintext-credentials".to_string(),
                triage: Severity::Black,
                description: "svc_backup_pw = hunter2".to_string(),
            },
            Finding {
                host: "FILESRV02".to_string(),
                share: "Public".to_string(),
                path: r"\\FILESRV02\Public\readme.txt".to_string(),
                rule_name: "informational-readme".to_string(),
                triage: Severity::Green,
                description: "contains a </script> literal to prove escaping round-trips"
                    .to_string(),
            },
        ];
        let model = ReportModel::from_scan(Vec::<ComputerInfo>::new(), Vec::new(), findings);

        let html = render(&model);
        let escaped_json = extract_data_script_text(&html);
        // Reverse exactly the substitution `escape_closing_script_tag`
        // performs, so the recovered text is the JSON `html::render`
        // originally serialized, before embedding.
        let json = escaped_json.replace("<\\/script", "</script");

        let round_tripped: FindingsPayloadForTest =
            serde_json::from_str(&json).expect("embedded payload must be valid JSON");

        assert_eq!(round_tripped.findings, model.findings().to_vec());
    }

    /// Mirrors `FindingsPayload` but owns its data so it can be the
    /// target of `serde_json::from_str` in tests (the real type borrows
    /// `findings` for zero-copy serialization and has no `Deserialize`
    /// impl, since the application never needs to parse its own
    /// embedded payload back in Rust -- only the browser does).
    #[derive(Debug, serde::Deserialize)]
    struct FindingsPayloadForTest {
        findings: Vec<FindingRow>,
        #[allow(dead_code)]
        generated_at: String,
    }

    /// Extracts the raw text content of the `#nasa-report-data`
    /// `<script>` element from a rendered page. Relies on
    /// `escape_closing_script_tag` having already defused every
    /// `</script` that came from finding data, so the first
    /// `</script>` encountered after the opening tag is guaranteed to
    /// be the real, well-formed closing tag.
    fn extract_data_script_text(html: &str) -> String {
        const START_MARKER: &str = r#"<script type="application/json" id="nasa-report-data">"#;
        let start = html.find(START_MARKER).expect("data script tag present") + START_MARKER.len();
        let rest = &html[start..];
        let end = rest.find("</script>").expect("data script tag closes");
        rest[..end].to_string()
    }

    #[test]
    fn render_is_a_complete_html_document() {
        let model = ReportModel::from_scan(Vec::new(), Vec::new(), Vec::new());
        let html = render(&model);
        assert!(html.starts_with("<!DOCTYPE html>"));
        assert!(html.contains("<title>nasa report</title>"));
        assert!(html.contains("No findings were produced"));
    }

    #[test]
    fn render_includes_interactive_findings_controls_when_findings_exist() {
        use nasa_core::{ComputerInfo, Finding, Severity};

        let findings = vec![Finding {
            host: "FILESRV01".to_string(),
            share: "Finance$".to_string(),
            path: r"\\FILESRV01\Finance$\budget.xlsx".to_string(),
            rule_name: "plaintext-credentials".to_string(),
            triage: Severity::Black,
            description: "svc_backup_pw = hunter2".to_string(),
        }];
        let model = ReportModel::from_scan(Vec::<ComputerInfo>::new(), Vec::new(), findings);
        let html = render(&model);

        assert!(html.contains(r#"id="sh-search""#));
        assert!(html.contains(r#"class="sh-filter-severity""#));
        assert!(html.contains(r#"id="sh-findings-body""#));
        assert!(html.contains("Flag/Done state is stored in this browser's local storage only"));
    }
}

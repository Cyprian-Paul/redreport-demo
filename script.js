// ── Sample report data ────────────────────────────────────────────────────
const reports = [
  {
    id: 1,
    title: "DVWA Web Application Penetration Test",
    tester_name: "Cyprian Paul",
    target: "DVWA (localhost:80)",
    date: "2026-05-12",
    methodology: "OWASP Testing Guide v4.2",
    risk_rating: "Critical",
    status: "final",
    shared: true,
    scope: "Testing covered the Damn Vulnerable Web Application (DVWA) running in a local Docker container. In-scope areas included the SQL Injection, Cross-Site Scripting, and IDOR modules, the underlying MySQL database, and the authenticated user session. Testing was performed from a lab environment only, with no external targets in scope.",
    executive_summary: "A web application penetration test was performed against DVWA following the OWASP Testing Guide. Three vulnerabilities were identified, including a critical SQL injection that allows full extraction of the user database. An attacker exploiting this chain could move from a single vulnerable input field to extracting credentials, accessing another user's account, and potentially compromising the underlying server. Immediate remediation is recommended for the SQL injection finding before any further deployment.",
    remediation: "Replace all raw SQL string concatenation with parameterized queries across the application. Apply output encoding to every field that reflects user input back into HTML. Add server-side authorization checks on every endpoint that accepts a user or object identifier, rather than relying on the value supplied in the request. Re-test all three findings after fixes are applied.",
    findings: [
      {
        title: "SQL Injection in User ID Parameter",
        type: "SQL Injection",
        severity: "Critical",
        affected_component: "/dvwa/vulnerabilities/sqli/?id=",
        cvss: "9.8",
        description: "The 'id' parameter on the SQL Injection page accepts unsanitized input and passes it directly into a SQL query. Submitting a single quote character triggers a MySQL syntax error, confirming the input reaches the database without validation or escaping.",
        evidence: "Payload: ' OR '1'='1\nResponse returned all rows from the users table instead of a single matching record. The error message for a malformed payload disclosed the underlying query: SELECT * FROM users WHERE user_id = ''",
        impact: "An attacker can extract the entire users table, including stored password hashes for every account, bypass authentication entirely, and use the same injection point to read other tables on the same database server.",
        kill_chain: {
          input_weakness: "The 'id' GET parameter on the SQLi page is concatenated directly into a SQL query with no parameterization or input validation.",
          database_exposure: "A UNION-based payload returns every row from the users table, exposing usernames and password hashes for all accounts.",
          privilege_access: "Cracking the exposed administrator password hash grants full administrator access to the application.",
          server_impact: "With administrator access and the file upload module enabled, an attacker could upload a web shell and achieve code execution on the underlying server."
        }
      },
      {
        title: "Reflected Cross-Site Scripting in Search Field",
        type: "XSS (Cross-Site Scripting)",
        severity: "Medium",
        affected_component: "/dvwa/vulnerabilities/xss_r/?name=",
        cvss: "6.1",
        description: "The 'name' parameter on the reflected XSS page is written back into the page without any output encoding, allowing arbitrary HTML and JavaScript to execute in the victim's browser.",
        evidence: "Payload: <script>alert(document.cookie)</script>\nThe script executed immediately on page load, displaying the current session cookie in an alert box.",
        impact: "An attacker can send a crafted link to a logged-in user. Opening the link steals the victim's session cookie and allows the attacker to impersonate that user without knowing their password.",
        kill_chain: {
          input_weakness: "The 'name' parameter is reflected directly into the HTML response with no output encoding.",
          database_exposure: "",
          privilege_access: "A stolen session cookie lets the attacker act as the victim without needing their credentials.",
          server_impact: ""
        }
      },
      {
        title: "Insecure Direct Object Reference on User Profile",
        type: "IDOR",
        severity: "High",
        affected_component: "/dvwa/vulnerabilities/idor/?user_id=",
        cvss: "8.1",
        description: "The user profile page loads account data based on a 'user_id' value taken directly from the URL. Changing this value to another user's ID returns that user's private profile data with no authorization check.",
        evidence: "While logged in as user_id=5, changing the URL parameter to user_id=1 returned the administrator's full profile, including email address and account creation date.",
        impact: "Any authenticated user can view the private profile data of any other account by changing a single number in the URL, exposing personal information across the entire user base.",
        kill_chain: {
          input_weakness: "The 'user_id' parameter is trusted from the URL with no check that it matches the logged-in session.",
          database_exposure: "Sequential, predictable user IDs allow enumeration of every account's profile data.",
          privilege_access: "Viewing the administrator account profile reveals information useful for further targeted attacks.",
          server_impact: ""
        }
      }
    ]
  },
  {
    id: 2,
    title: "E-Commerce Platform Security Audit",
    tester_name: "Cyprian Paul",
    target: "shop.example-store.com",
    date: "2026-04-28",
    methodology: "Penetration Testing Execution Standard (PTES)",
    risk_rating: "High",
    status: "final",
    shared: false,
    scope: "The assessment covered the public-facing storefront, customer account area, and the authentication API. Testing was performed against a staging environment that mirrors production. Payment processing was excluded from scope as it is handled entirely by a third-party provider.",
    executive_summary: "A security audit of the e-commerce platform identified a stored cross-site scripting vulnerability in the product review feature and a missing rate limit on the login endpoint. The stored XSS issue is the higher priority, as it can execute against both customers and staff who moderate reviews. Both issues should be remediated before the next release.",
    remediation: "Sanitize and encode all user-generated content before storing and again before rendering, particularly within the product review system. Add rate limiting and a temporary account lockout after repeated failed login attempts on the authentication API, and introduce a CAPTCHA challenge after three failed attempts.",
    findings: [
      {
        title: "Stored XSS in Product Review Comments",
        type: "XSS (Cross-Site Scripting)",
        severity: "High",
        affected_component: "/products/{id}/reviews",
        cvss: "7.4",
        description: "The product review comment field does not sanitize HTML input before storing it, and the stored value is later rendered without encoding on the product page.",
        evidence: "Submitted a review containing <img src=x onerror=alert(1)>. The script executed for every visitor who viewed the product page afterward, including staff accounts used to moderate reviews.",
        impact: "A malicious script embedded in a review executes for every customer viewing the product and for staff moderating reviews, enabling session theft and potential compromise of staff accounts.",
        kill_chain: {
          input_weakness: "The review submission form accepts raw HTML with no sanitization on input or encoding on output.",
          database_exposure: "The malicious payload is stored permanently in the reviews table and served to every future visitor.",
          privilege_access: "A staff member moderating the review triggers the script inside an authenticated admin session.",
          server_impact: "Compromising a staff session could allow an attacker to modify product listings, prices, or order records."
        }
      },
      {
        title: "Missing Rate Limiting on Login Endpoint",
        type: "Broken Authentication",
        severity: "Medium",
        affected_component: "/api/auth/login",
        cvss: "5.3",
        description: "The login endpoint accepts an unlimited number of authentication attempts from a single IP address with no delay, lockout, or CAPTCHA challenge.",
        evidence: "Sent 500 login requests with varying passwords for a known username over a 60 second window. Every request returned a normal 401 response with no blocking behavior observed.",
        impact: "Attackers can run automated password-guessing attacks against customer accounts without restriction, increasing the risk of account takeover for customers with weak passwords.",
        kill_chain: {
          input_weakness: "The login endpoint processes every request identically regardless of attempt frequency or origin.",
          database_exposure: "",
          privilege_access: "A successfully guessed password grants full access to a customer account, including saved addresses and order history.",
          server_impact: ""
        }
      }
    ]
  },
  {
    id: 3,
    title: "Acme Corp Internal Network Assessment",
    tester_name: "Cyprian Paul",
    target: "10.10.20.0/24 (Internal VLAN)",
    date: "2026-06-02",
    methodology: "Internal Network Penetration Test",
    risk_rating: "Medium",
    status: "draft",
    shared: false,
    scope: "Internal network assessment covering 12 workstations and 2 file servers on the 10.10.20.0/24 subnet. Testing was performed from an assumed-breach position on the internal VLAN, simulating an attacker who has already gained a foothold on the network.",
    executive_summary: "An internal network assessment identified a weak SMB signing configuration affecting both file servers. While no critical vulnerabilities were identified during this phase, the SMB signing issue could allow relay-based attacks under certain conditions and should be addressed as part of routine hardening.",
    remediation: "Enable SMB signing enforcement through Group Policy on all domain file servers. Apply the policy to a test organizational unit first to confirm there is no impact on legacy applications before rolling it out domain-wide.",
    findings: [
      {
        title: "SMB Signing Not Enforced on File Servers",
        type: "Security Misconfiguration",
        severity: "Medium",
        affected_component: "FS01.acme.local, FS02.acme.local",
        cvss: "5.9",
        description: "Both file servers accept SMB connections without requiring message signing, allowing a potential NTLM relay attack from an attacker positioned on the same network segment.",
        evidence: "nmap --script smb-security-mode -p445 10.10.20.11,10.10.20.12\nResult: message_signing: disabled (on both hosts)",
        impact: "An attacker with internal network access could relay captured authentication attempts to these servers, potentially gaining unauthorized access to shared files containing sensitive business documents.",
        kill_chain: {
          input_weakness: "SMB signing is disabled, so authentication exchanges with these servers are not cryptographically protected against relay.",
          database_exposure: "",
          privilege_access: "Relayed credentials could grant access to file shares containing internal business documents.",
          server_impact: ""
        }
      }
    ]
  }
];

const riskColor = { Critical:"#e63946", High:"#f39c12", Medium:"#3498db", Low:"#2ecc71", Info:"#888" };
const riskOrder = ["Critical","High","Medium","Low","Info"];
const riskBadgeClass = r => ({Critical:"critical",High:"high",Medium:"medium",Low:"low",Info:"info"}[r] || "info");

let state = { search: "", risk: "", status: "", sort: "newest" };

// ── Dashboard rendering ──────────────────────────────────────────────────
function renderStats() {
  const stats = {
    total: reports.length,
    critical: reports.filter(r => r.risk_rating === "Critical").length,
    final: reports.filter(r => r.status === "final").length,
    draft: reports.filter(r => r.status === "draft").length,
  };
  document.getElementById("stats-grid").innerHTML = `
    <div class="stat-card"><div class="stat-value">${stats.total}</div><div class="stat-label">Total Reports</div></div>
    <div class="stat-card stat-card-red"><div class="stat-value text-red">${stats.critical}</div><div class="stat-label">Critical</div></div>
    <div class="stat-card"><div class="stat-value" style="color:#2ecc71">${stats.final}</div><div class="stat-label">Final</div></div>
    <div class="stat-card"><div class="stat-value" style="color:#888">${stats.draft}</div><div class="stat-label">Drafts</div></div>
  `;
}

function renderRiskChart() {
  const counts = { Critical:0, High:0, Medium:0, Low:0, Info:0 };
  reports.forEach(r => { if (counts[r.risk_rating] !== undefined) counts[r.risk_rating]++; });
  const max = Math.max(...Object.values(counts), 1);
  document.getElementById("risk-chart").innerHTML = riskOrder.map(sev => `
    <div class="risk-bar-wrap">
      <div class="risk-bar-track">
        <div class="risk-bar-fill" style="height:${(counts[sev]/max)*100}%; background:${riskColor[sev]}; min-height:${counts[sev]>0?'4px':'0'}"></div>
      </div>
      <div class="risk-bar-count" style="color:${riskColor[sev]}">${counts[sev]}</div>
      <div class="risk-bar-label">${sev.slice(0,4)}</div>
    </div>
  `).join("");
}

function getFilteredReports() {
  let list = [...reports];
  if (state.search) {
    const q = state.search.toLowerCase();
    list = list.filter(r => r.title.toLowerCase().includes(q) || r.target.toLowerCase().includes(q));
  }
  if (state.risk) list = list.filter(r => r.risk_rating === state.risk);
  if (state.status) list = list.filter(r => r.status === state.status);

  switch (state.sort) {
    case "oldest": list.reverse(); break;
    case "risk": list.sort((a,b) => riskOrder.indexOf(a.risk_rating) - riskOrder.indexOf(b.risk_rating)); break;
    case "title": list.sort((a,b) => a.title.localeCompare(b.title)); break;
    default: break; // newest = original order
  }
  return list;
}

function renderTable() {
  const list = getFilteredReports();
  const tbody = document.getElementById("reports-tbody");
  if (list.length === 0) {
    tbody.innerHTML = `<tr class="empty-row"><td colspan="6">No reports match your filters.</td></tr>`;
    return;
  }
  tbody.innerHTML = list.map(r => `
    <tr class="report-row" data-id="${r.id}">
      <td class="report-title-cell">${r.title}</td>
      <td class="text-muted">${r.target}</td>
      <td class="text-muted">${r.date}</td>
      <td><span class="badge badge-${riskBadgeClass(r.risk_rating)}">${r.risk_rating}</span></td>
      <td><span class="status-${r.status}">${r.status === "final" ? "Final" : "Draft"}</span></td>
      <td>${r.shared ? '<span style="color:#2ecc71;font-size:12px;font-weight:600">Public</span>' : '<span style="color:#555;font-size:12px">Private</span>'}</td>
    </tr>
  `).join("");

  tbody.querySelectorAll(".report-row").forEach(row => {
    row.addEventListener("click", () => openReport(parseInt(row.dataset.id)));
  });
}

// ── Report view rendering ────────────────────────────────────────────────
const killChainSteps = [
  ["input_weakness", "Input Weakness"],
  ["database_exposure", "Database Exposure"],
  ["privilege_access", "Privilege / Access Risk"],
  ["server_impact", "Potential Server Impact"],
];

function renderKillChain(kc) {
  const steps = killChainSteps.filter(([key]) => kc[key]);
  if (steps.length === 0) return "";
  return `
    <div class="fv-row fv-block">
      <span class="fv-label">Kill Chain</span>
      <div class="kill-chain-view">
        ${steps.map(([key, label], i) => `
          <div class="kcv-step">
            <div class="kcv-num">${i+1}</div>
            <div class="kcv-content">
              <div class="kcv-label">${label}</div>
              <div class="kcv-value">${kc[key]}</div>
            </div>
          </div>
          ${i < steps.length - 1 ? '<div class="kcv-arrow">↓</div>' : ''}
        `).join("")}
      </div>
    </div>
  `;
}

function renderFinding(f, i) {
  return `
    <div class="finding-view-card" style="--sev-color:${riskColor[f.severity] || '#888'}">
      <div class="finding-view-header">
        <div class="finding-view-title">
          <span class="finding-idx">#${i+1}</span>
          <span>${f.title}</span>
        </div>
        <div class="flex-center gap-2">
          ${f.cvss ? `<span class="cvss-badge">CVSS ${f.cvss}</span>` : ""}
          <span class="badge badge-${riskBadgeClass(f.severity)}">${f.severity}</span>
        </div>
      </div>
      <div class="finding-view-body">
        ${f.type ? `<div class="fv-row"><span class="fv-label">Type</span><span class="fv-value">${f.type}</span></div>` : ""}
        ${f.affected_component ? `<div class="fv-row"><span class="fv-label">Component</span><code class="fv-code">${f.affected_component}</code></div>` : ""}
        ${f.description ? `<div class="fv-row fv-block"><span class="fv-label">Description</span><p class="fv-value">${f.description}</p></div>` : ""}
        ${f.evidence ? `<div class="fv-row fv-block"><span class="fv-label">Evidence</span><p class="fv-value fv-evidence">${f.evidence}</p></div>` : ""}
        ${f.impact ? `<div class="fv-row fv-block"><span class="fv-label">Impact</span><p class="fv-value">${f.impact}</p></div>` : ""}
        ${f.kill_chain ? renderKillChain(f.kill_chain) : ""}
      </div>
    </div>
  `;
}

function openReport(id) {
  const r = reports.find(rep => rep.id === id);
  if (!r) return;

  document.getElementById("rv-title").textContent = r.title;
  const badge = document.getElementById("rv-risk-badge");
  badge.textContent = r.risk_rating;
  badge.className = `badge badge-${riskBadgeClass(r.risk_rating)}`;
  document.getElementById("rv-status").innerHTML = `<span class="status-${r.status}">${r.status === "final" ? "Final" : "Draft"}</span>`;

  const counts = { Critical:0, High:0, Medium:0, Low:0, Info:0 };
  r.findings.forEach(f => { if (counts[f.severity] !== undefined) counts[f.severity]++; });

  const body = document.getElementById("report-body");
  body.innerHTML = `
    <div class="view-meta-grid">
      <div class="meta-item"><div class="meta-label">Tester</div><div class="meta-value">${r.tester_name}</div></div>
      <div class="meta-item"><div class="meta-label">Target</div><div class="meta-value">${r.target}</div></div>
      <div class="meta-item"><div class="meta-label">Date</div><div class="meta-value">${r.date}</div></div>
      <div class="meta-item"><div class="meta-label">Methodology</div><div class="meta-value">${r.methodology}</div></div>
    </div>

    <div class="severity-chart">
      ${riskOrder.map(sev => `
        <div class="sev-bar-item">
          <div class="sev-bar-count" style="color:${riskColor[sev]}">${counts[sev]}</div>
          <div class="sev-bar-label">${sev}</div>
        </div>
      `).join("")}
    </div>

    <div class="view-section">
      <h2 class="section-title">Scope</h2>
      <p class="section-content">${r.scope}</p>
    </div>

    <div class="view-section">
      <h2 class="section-title">Executive Summary</h2>
      <p class="section-content">${r.executive_summary}</p>
    </div>

    <div class="view-section">
      <h2 class="section-title">Technical Findings <span class="section-count">${r.findings.length}</span></h2>
      ${r.findings.map((f,i) => renderFinding(f,i)).join("")}
    </div>

    <div class="view-section">
      <h2 class="section-title">Remediation Recommendations</h2>
      <p class="section-content">${r.remediation}</p>
    </div>
  `;

  document.getElementById("dashboard-view").classList.add("hidden");
  document.getElementById("report-view").classList.remove("hidden");
  window.scrollTo(0, 0);
}

function showDashboard() {
  document.getElementById("report-view").classList.add("hidden");
  document.getElementById("dashboard-view").classList.remove("hidden");
  window.scrollTo(0, 0);
}

// ── Toast for disabled demo actions ──────────────────────────────────────
let toastTimer;
function showToast() {
  const toast = document.getElementById("demo-toast");
  toast.classList.add("show");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => toast.classList.remove("show"), 2200);
}

// ── Auth view logic ───────────────────────────────────────────────────────
function setupAuthView() {
  const loginTab = document.getElementById("tab-login");
  const signupTab = document.getElementById("tab-signup");
  const loginForm = document.getElementById("login-form");
  const signupForm = document.getElementById("signup-form");
  const switchText = document.getElementById("auth-switch-text");

  function showLoginForm() {
    loginTab.classList.add("active");
    signupTab.classList.remove("active");
    loginForm.classList.remove("hidden");
    signupForm.classList.add("hidden");
    switchText.innerHTML = `Don't have an account? <button class="link-btn" id="switch-to-signup">Create one</button>`;
    document.getElementById("switch-to-signup").addEventListener("click", showSignupForm);
  }

  function showSignupForm() {
    signupTab.classList.add("active");
    loginTab.classList.remove("active");
    signupForm.classList.remove("hidden");
    loginForm.classList.add("hidden");
    switchText.innerHTML = `Already have an account? <button class="link-btn" id="switch-to-login">Sign in</button>`;
    document.getElementById("switch-to-login").addEventListener("click", showLoginForm);
  }

  loginTab.addEventListener("click", showLoginForm);
  signupTab.addEventListener("click", showSignupForm);
  document.getElementById("switch-to-signup").addEventListener("click", showSignupForm);

  // Password show/hide toggles
  document.querySelectorAll(".pw-toggle").forEach(btn => {
    btn.addEventListener("click", () => {
      const input = document.getElementById(btn.dataset.toggle);
      const isPassword = input.type === "password";
      input.type = isPassword ? "text" : "password";
      btn.innerHTML = isPassword
        ? `<svg width="16" height="16" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2"><path stroke-linecap="round" stroke-linejoin="round" d="M13.875 18.825A10.05 10.05 0 0112 19c-4.478 0-8.268-2.943-9.543-7a9.97 9.97 0 011.563-3.029m5.858.908a3 3 0 114.243 4.243M9.878 9.878l4.242 4.242M9.88 9.88L6.59 6.59m7.532 7.532l3.29 3.29M3 3l3.59 3.59m0 0A9.953 9.953 0 0112 5c4.478 0 8.268 2.943 9.543 7a10.025 10.025 0 01-4.132 5.411m0 0L21 21"/></svg>`
        : `<svg width="16" height="16" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2"><path stroke-linecap="round" stroke-linejoin="round" d="M15 12a3 3 0 11-6 0 3 3 0 016 0z"/><path stroke-linecap="round" stroke-linejoin="round" d="M2.458 12C3.732 7.943 7.523 5 12 5c4.478 0 8.268 2.943 9.542 7-1.274 4.057-5.064 7-9.542 7-4.477 0-8.268-2.943-9.542-7z"/></svg>`;
    });
  });

  // Submit handlers -> go straight to dashboard (this is a demo)
  loginForm.addEventListener("submit", e => { e.preventDefault(); enterDashboard(); });
  signupForm.addEventListener("submit", e => { e.preventDefault(); enterDashboard(); });
}

function enterDashboard() {
  document.getElementById("login-view").classList.add("hidden");
  document.getElementById("dashboard-view").classList.remove("hidden");
  document.getElementById("report-view").classList.add("hidden");
  window.scrollTo(0, 0);
}

function signOut() {
  document.getElementById("dashboard-view").classList.add("hidden");
  document.getElementById("report-view").classList.add("hidden");
  document.getElementById("login-view").classList.remove("hidden");
  window.scrollTo(0, 0);
}

// ── Init ──────────────────────────────────────────────────────────────────
function init() {
  renderStats();
  renderRiskChart();
  renderTable();
  setupAuthView();

  document.getElementById("search-input").addEventListener("input", e => { state.search = e.target.value; renderTable(); });
  document.getElementById("risk-filter").addEventListener("change", e => { state.risk = e.target.value; renderTable(); });
  document.getElementById("status-filter").addEventListener("change", e => { state.status = e.target.value; renderTable(); });
  document.getElementById("sort-select").addEventListener("change", e => { state.sort = e.target.value; renderTable(); });

  document.getElementById("back-btn").addEventListener("click", showDashboard);
  document.getElementById("new-report-btn").addEventListener("click", showToast);
  document.getElementById("signout-btn").addEventListener("click", signOut);
  document.querySelectorAll("[data-demo-action]").forEach(btn => btn.addEventListener("click", showToast));
}

document.addEventListener("DOMContentLoaded", init);

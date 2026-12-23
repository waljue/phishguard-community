// PhishGuard – Shared Detection Engine
// Detects pages that mimic Microsoft 365 / Azure login.
// All functions are prefixed "aitm_" to avoid collisions with page globals.

const MSFT_LEGIT_DOMAINS = [
    "login.microsoftonline.com",
    "login.live.com",
    "login.microsoft.com",
    "login.windows.net",
    "microsoftonline.com",
    "microsoft.com",
    "live.com",
    "office.com",
    "msauth.net",
    "office365.com",
    "office.net",
    "microsoftonline.us",
    "microsoftonline.cn",
    "account.microsoft.com",
    "account.live.com",
    "signup.live.com",
    "login.microsoftonline.us",
    "login.partner.microsoftonline.cn",
    "sts.windows.net",
    "aadcdn.msftauth.net",
    "aadcdn.msauth.net",
    // Entra External ID (customer sign-in). <tenant>.ciamlogin.com serves the same
    // Microsoft sign-in code as login.microsoftonline.com and would otherwise be
    // reported on every sign-in.
    "ciamlogin.com",
    // Deliberately absent: b2clogin.com. Azure AD B2C tenants can serve their own
    // page HTML there, so a page on that domain is not necessarily Microsoft's.
];

// Signal weights — sum must exceed DETECT_THRESHOLD to trigger warning.
const DETECT_WEIGHTS = {
    jsGlobals:         4, // $Config / ServerData / inline script markers (MS runtime)
    tenantBranding:    3, // MS tenant branding data (aTenantBranding / TenantId) embedded in page
    pageId:            3, // <meta name="PageID" content="ConvergedSignIn">
    msCdn:             3, // Resources from known MS auth CDNs
    domIds:            3, // ≥2 MS-specific DOM IDs/selectors present
    bodyClass:         2, // body.win10 / body.win7 / body.mac / data-bind on body
    msButtonColor:     2, // Submit button close to Microsoft blue (#0067b8)
    logoHint:          2, // img alt/src/class matching MS branding
    oauthHiddenInputs: 2, // ≥2 hidden inputs with OAuth/MSAL-specific names
    formStructure:     1, // Password or email field present (generic signal)
    titleMatch:        1, // "Sign in" / "Microsoft" in document.title
    buttonText:        1, // Sign-in-like button labels
};

const DETECT_THRESHOLD = 7;

// Signals that only Microsoft's own login code produces. A page is reported only
// if at least one of them fired. The remaining signals (logo, form, title, button,
// generic OAuth inputs) also appear on any third-party login page that offers
// "Sign in with Microsoft" and must never trigger the warning on their own.
const DETECT_STRONG_SIGNALS = ["jsGlobals", "tenantBranding", "pageId", "msCdn", "domIds"];

// Lower case, without the trailing dot of a fully qualified name
// ("login.microsoftonline.com." is the same host).
function aitm_normalizeHost(hostname) {
    return String(hostname || "").trim().toLowerCase().replace(/\.$/, "");
}

// Host this document belongs to. A frame without a URL of its own (about:blank,
// srcdoc, blob:) has an empty location.hostname but inherits the origin of the
// document that created it; that origin decides whom the frame belongs to.
// Returns "" if there is none (sandboxed frame, data: URL).
function aitm_effectiveHost() {
    let host = window.location.hostname;
    if (!host) {
        try { host = new URL(window.origin).hostname; } catch { host = ""; }
    }
    return aitm_normalizeHost(host);
}

// True if `hostname` is one of the listed domains or a subdomain of one.
// Entries may be plain domains, "*.example.com", ".example.com" or full URLs.
function aitm_hostInList(hostname, list) {
    const h = aitm_normalizeHost(hostname);
    if (!h) return false;
    return (list || []).some(entry => {
        let d = String(entry || "").trim().toLowerCase();
        if (d.startsWith("http://") || d.startsWith("https://")) {
            try { d = new URL(d).hostname; } catch { return false; }
        }
        d = aitm_normalizeHost(d.replace(/^\*\./, "").replace(/^\./, ""));
        return d !== "" && (h === d || h.endsWith("." + d));
    });
}

// Returns true if hostname is a known-legitimate Microsoft domain.
function aitm_isLegitDomain(hostname) {
    return aitm_hostInList(hostname, MSFT_LEGIT_DOMAINS);
}

// Returns true if hostname is a Microsoft sign-in host (login.microsoftonline.com,
// login.live.com, login.microsoft.com, login.windows.net and the sovereign-cloud
// variants). Narrower than aitm_isLegitDomain, which also covers content sites
// such as forms.office.com: only these hosts get the "verified login" badge.
function aitm_isLoginHost(hostname) {
    const h = aitm_normalizeHost(hostname);
    return h.startsWith("login.") && aitm_isLegitDomain(h);
}

// For content scripts running inside a frame: true if the frame is too small to
// hold a sign-in form (tracking pixels, hidden helper frames). Such a frame gets
// no warning; it is checked again when it changes or is resized.
function aitm_frameTooSmall() {
    return window.innerWidth < 200 || window.innerHeight < 120;
}

// Main entry point. Returns { score, breakdown, threshold, hasStrong, detected }.
// detected = score reached the threshold AND at least one strong signal fired.
function aitm_getScore() {
    const breakdown = {};
    let score = 0;

    function add(key, result) {
        const pts = typeof result === "number" ? result : (result ? DETECT_WEIGHTS[key] : 0);
        if (pts > 0) {
            breakdown[key] = pts;
            score += pts;
        }
    }

    add("jsGlobals",         aitm_checkJsGlobals());
    add("tenantBranding",    aitm_checkTenantBranding());
    add("pageId",            aitm_checkPageId());
    add("msCdn",             aitm_checkMsCdn());
    add("domIds",            aitm_checkDomIds());

    const hasStrong = DETECT_STRONG_SIGNALS.some(k => breakdown[k] > 0);

    // Without a strong signal the page cannot be reported, so the weak checks
    // (one of them reads the computed style of every button) are skipped.
    if (hasStrong) {
        add("bodyClass",         aitm_checkBodyClass());
        add("msButtonColor",     aitm_checkButtonColor());
        add("logoHint",          aitm_checkLogoHints());
        add("oauthHiddenInputs", aitm_checkOauthHiddenInputs());
        add("formStructure",     aitm_checkFormStructure());
        add("titleMatch",        aitm_checkTitleMatch());
        add("buttonText",        aitm_checkButtonText());
    }

    return {
        score, breakdown, threshold: DETECT_THRESHOLD,
        hasStrong, detected: hasStrong && score >= DETECT_THRESHOLD,
    };
}

// Scans the page now and again whenever its DOM changes, until `onResult` returns
// true (page reported, stop) or the returned stop() function is called.
// Replaces the former background-triggered scan with fixed delays: a sign-in form
// rendered late (after a captcha, a click, a delay) is still seen.
//
// Scans are throttled: at most one every 500 ms, after the first ten at most one
// every 3 s. Hidden tabs are not scanned until they become visible.
function aitm_watchPage(onResult) {
    let stopped = false;
    let scans = 0;
    let lastScan = 0;
    let timer = null;

    const stop = () => {
        stopped = true;
        clearTimeout(timer);
        observer.disconnect();
        document.removeEventListener("visibilitychange", schedule);
        window.removeEventListener("load", schedule);
        window.removeEventListener("resize", schedule);
    };

    const scan = () => {
        timer = null;
        if (stopped || document.hidden) return;
        scans++;
        lastScan = Date.now();
        let done = false;
        try { done = onResult(aitm_getScore()) === true; } catch (e) { console.warn("[PhishGuard] scan failed", e); }
        if (done) stop();
    };

    function schedule() {
        if (stopped || timer !== null || document.hidden) return;
        const gap = scans < 10 ? 500 : 3000;
        timer = setTimeout(scan, Math.max(0, lastScan + gap - Date.now()));
    }

    // Observed from the document node, not from <html>: document.open()/write()
    // replaces the <html> element, and a frame filled that way must stay watched.
    const observer = new MutationObserver(schedule);
    observer.observe(document, { childList: true, subtree: true });
    document.addEventListener("visibilitychange", schedule);
    window.addEventListener("load", schedule); // stylesheets are in: button colour is final
    window.addEventListener("resize", schedule);

    scan();
    return stop;
}

// --- Individual signal checks ---

// A content script runs in its own JavaScript world and cannot see the page's
// variables ($Config, ServerData). What it can read is the text of the inline
// <script> elements that define them, so both runtime checks work on that text.
function aitm_checkJsGlobals() {
    // Require ≥3 distinct MS-specific markers to score.
    const markers = [
        "$Config", "ServerData", "hpgact", "hpgid", "sFT", "sCtx",
        "ConvergedSignIn", "apiCanary", "boilerplateVersion", "fShowPersistentCookiesWarning",
    ];
    const found = new Set();
    for (const script of document.querySelectorAll("script:not([src])")) {
        const text = script.textContent || "";
        for (const m of markers) {
            if (!found.has(m) && text.includes(m)) found.add(m);
        }
        if (found.size >= 3) return DETECT_WEIGHTS.jsGlobals;
    }
    return 0;
}

// Tenant branding check — the most specific MS-login signal.
// Real MS pages and AitM proxies both embed $Config.aTenantBranding with actual
// tenant data (TenantId GUID, BannerLogo, UserIllustrationUrl, etc.).
// This data is Microsoft-internal and should NEVER appear on a legitimate non-MS domain.
// An AitM proxy copies it verbatim → strong evidence the page is a proxied MS login.
function aitm_checkTenantBranding() {
    // Inline script text — require ≥2 tenant-branding-specific keys co-present
    const tbMarkers = [
        '"aTenantBranding"', '"oTenantBranding"',
        '"TenantId"', '"BannerLogo"', '"UserIllustrationUrl"',
        '"TileLogo"', '"BoilerPlateText"', '"TenantDisplayName"',
    ];
    for (const script of document.querySelectorAll("script:not([src])")) {
        const text = script.textContent || "";
        const hits = tbMarkers.filter(m => text.includes(m));
        if (hits.length >= 2) return true;
    }
    return false;
}

function aitm_checkPageId() {
    const meta = document.querySelector('meta[name="PageID"]');
    const content = (meta?.getAttribute("content") || "").toLowerCase();
    return content.includes("convergedsignin") || content.includes("kmsi") ||
        content.includes("convergedremoteconnect"); // device code entry page
}

function aitm_checkMsCdn() {
    const cdns = [
        "aadcdn.msftauth.net",
        "aadcdn.msauth.net",
        "logincdn.msftauth.net",
        "secure.aadcdn.microsoftonline-p.com",
        "aadcdn.msftauthimages.net",
    ];
    for (const el of document.querySelectorAll("link[href], script[src]")) {
        const url = (el.getAttribute("href") || el.getAttribute("src") || "").toLowerCase();
        if (cdns.some(c => url.includes(c))) return true;
    }
    return false;
}

function aitm_checkDomIds() {
    const selectors = [
        "#i0116",                               // email input
        "#i0118",                               // password input
        "#idSIButton9",                         // "Sign in" button
        "#idBtn_Back",                          // back button
        "#KmsiCheckboxField",                   // keep me signed in
        "#lightbox",                            // main MS login container
        "[name='loginfmt']",                    // login format hidden input
        "[data-report-event='Signin_Signin']",  // MS telemetry attribute
        ".login-paginated-page",                // paginated login wrapper
        "#FormsAuthentication",                 // forms auth container
        "#displayName",                         // display name field
        "#idDiv_SAOTCS_Title",                  // verification title div
    ];
    const hits = selectors.filter(s => {
        try { return !!document.querySelector(s); } catch { return false; }
    });
    return hits.length >= 2;
}

function aitm_checkBodyClass() {
    // Whole class names only: a substring match would also hit "machine" or "window".
    const tokens = [
        ...(document.body?.classList || []),
        ...(document.documentElement?.classList || []),
    ].map(c => c.toLowerCase());
    const msClasses = ["win10", "win7", "win11", "win", "mac"];
    if (tokens.some(c => msClasses.includes(c) || c.startsWith("aad-") || c.startsWith("msa-"))) return true;
    // data-bind on body is a strong Knockout.js / MS marker. The current pages use
    // data-bind="defineGlobals: ServerData, bodyCssClass".
    const dataBind = (document.body?.getAttribute("data-bind") || "").toLowerCase();
    return dataBind.includes("loginfmt") || dataBind.includes("i0116") || dataBind.includes("i0118") ||
        (dataBind.includes("defineglobals") && dataBind.includes("serverdata"));
}

function aitm_checkButtonColor() {
    const msBlue = { r: 0x00, g: 0x67, b: 0xb8 };
    const tolerance = 10;
    for (const btn of document.querySelectorAll(
        'button, input[type="submit"], input[type="button"], [role="button"]'
    )) {
        const bg = getComputedStyle(btn).backgroundColor;
        const m = bg.match(/rgba?\((\d+),\s*(\d+),\s*(\d+)/);
        if (!m) continue;
        const [r, g, b] = [+m[1], +m[2], +m[3]];
        if (
            Math.abs(r - msBlue.r) <= tolerance &&
            Math.abs(g - msBlue.g) <= tolerance &&
            Math.abs(b - msBlue.b) <= tolerance
        ) {
            return DETECT_WEIGHTS.msButtonColor;
        }
    }
    return 0;
}

function aitm_checkLogoHints() {
    for (const img of document.querySelectorAll("img")) {
        const alt = (img.getAttribute("alt") || "").toLowerCase();
        const src = (img.getAttribute("src") || "").toLowerCase();
        const id  = (img.id || "").toLowerCase();
        const cls = (img.className || "").toLowerCase();
        if (
            alt.includes("microsoft") || alt.includes("organization banner logo") ||
            src.includes("microsoft") || src.includes("aadcdn") || src.includes("logintenantbranding") ||
            id.includes("bannerlogo") || cls.includes("banner-logo") || cls.includes("ext-banner-logo") ||
            cls.includes("tenant-branding") || cls.includes("logo-img")
        ) return true;
    }
    // SVG use/text references
    for (const use of document.querySelectorAll("svg use, svg title")) {
        const href = (use.getAttribute("href") || use.getAttribute("xlink:href") || use.textContent || "").toLowerCase();
        if (href.includes("microsoft")) return true;
    }
    return false;
}

function aitm_checkOauthHiddenInputs() {
    const oauthNames = [
        "ppft", "canary", "ctx", "client_id", "response_type",
        "redirect_uri", "scope", "nonce", "state", "session_state",
        "id_token", "code", "sftag", "correlationid", "flowtoken",
    ];
    // Exact names only: a substring match would also hit "postcode" or "estate".
    let hits = 0;
    for (const input of document.querySelectorAll('input[type="hidden"]')) {
        const name = (input.getAttribute("name") || "").toLowerCase();
        const id   = (input.id || "").toLowerCase();
        if (oauthNames.includes(name) || oauthNames.includes(id)) hits++;
    }
    return hits >= 2;
}

function aitm_checkFormStructure() {
    return (
        document.querySelector('input[type="password"]') !== null ||
        document.querySelector('input[type="email"]') !== null ||
        document.querySelector('input[name*="user" i]') !== null ||
        document.querySelector('input[name*="email" i]') !== null
    );
}

function aitm_checkTitleMatch() {
    const title = document.title.toLowerCase();
    return (
        title.includes("sign in") ||
        title.includes("microsoft") ||
        title.includes("anmelden") ||
        title.includes("log in to your account") ||
        title.includes("azure active directory") ||
        title.includes("microsoft 365")
    );
}

function aitm_checkButtonText() {
    const patterns = [
        "sign in", "signin", "anmelden", "next", "weiter",
        "continue", "log in", "einloggen", "verify", "bestätigen",
    ];
    for (const btn of document.querySelectorAll(
        'button, input[type="submit"], input[type="button"], [role="button"]'
    )) {
        const text = (
            btn.innerText || btn.value ||
            btn.getAttribute("aria-label") || ""
        ).toLowerCase();
        if (patterns.some(p => text.includes(p))) return true;
    }
    return false;
}

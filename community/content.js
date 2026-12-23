// PhishGuard – Community Edition Content Script
// whennotif• CI | "Real threats. Real fixes. No theater."
// Requires: shared/detection.js, shared/ui.js and shared/device-code.js loaded first
// (provide the aitm_* functions)

const _ext = typeof browser !== "undefined" ? browser : chrome;

const SETTING_DEFAULTS = {
    trustedBadgeEnabled:      true,
    deviceCodeWarningEnabled: true,
    whitelistDomains:         [], // domains the user chose never to be warned on
};

let _shown = false;
let _dismissed = false;
let _settings = { ...SETTING_DEFAULTS };

function _loadSettings() {
    return new Promise(resolve => {
        if (!_ext.storage?.local) { resolve(); return; }
        _ext.storage.local.get(SETTING_DEFAULTS, s => {
            if (s) _settings = s;
            resolve();
        });
    });
}
const _settingsReady = _loadSettings();
if (_ext.storage?.onChanged) {
    _ext.storage.onChanged.addListener((_, area) => { if (area === "local") _loadSettings(); });
}

// Device code flow: genuine Microsoft page, but warn before the user enters a code.
function _checkDeviceCode() {
    if (_settings.deviceCodeWarningEnabled === false) return false;
    return aitm_handleDeviceCodeFlow({ product: "whennotif• PhishGuard" });
}

// The content script scans on its own: once the DOM is parsed and again whenever
// the page changes (aitm_watchPage). Nothing depends on a background script.
//
// Runs in every frame: a sign-in page embedded in an <iframe> on a harmless
// looking page is scanned like a top-level one, and the warning covers that frame.
function _start() {
    const isTop = window.top === window;
    const host = aitm_effectiveHost();

    if (aitm_isLegitDomain(host)) {
        // Badge and device code warning only in the top frame of a Microsoft
        // sign-in host, not on every microsoft.com / office.com / live.com page
        // and not in the hidden sign-in frames Microsoft 365 apps use.
        if (!isTop || !aitm_isLoginHost(host)) return;
        // The device code dialog already states that the page is verified.
        if (_checkDeviceCode()) return;
        if (_settings.trustedBadgeEnabled !== false) _whenLoaded(_showTrustedBadge);
        return;
    }

    if (_isWhitelisted(host)) return;

    aitm_watchPage(result => {
        if (_shown || _dismissed) return true;
        if (!result.detected) return false;
        // The exception list may have changed since the page was opened.
        if (_isWhitelisted(host)) return true;
        // A frame too small for a sign-in form: keep watching, it may grow.
        if (!isTop && aitm_frameTooSmall()) return false;
        console.info("[PhishGuard] score=%d/%d breakdown=%o",
            result.score, result.threshold, result.breakdown);
        _shown = true;
        _showWarning(result);
        return true;
    });
}

function _isWhitelisted(host) {
    return aitm_hostInList(host, _settings.whitelistDomains);
}

function _whenLoaded(fn) {
    if (document.readyState === "complete") fn();
    else window.addEventListener("load", fn, { once: true });
}

_settingsReady.then(() => {
    if (document.readyState === "loading") {
        document.addEventListener("DOMContentLoaded", _start, { once: true });
    } else {
        _start();
    }
});

function _showWarning(result) {
    // Protected mount: the page cannot hide, restyle or remove the warning.
    const mount = aitm_mountOverlay({ protect: true });
    let unlockInput = () => {};

    const confidence = Math.min(Math.round((result.score / 20) * 100), 99);

    // Signal labels for the details section
    const SIGNAL_LABELS = {
        jsGlobals:         "Microsoft JS runtime ($Config / ServerData)",
        tenantBranding:    "Microsoft tenant branding data (aTenantBranding / TenantId)",
        pageId:            "Microsoft ConvergedSignIn PageID meta tag",
        msCdn:             "Microsoft authentication CDN resources",
        domIds:            "Microsoft-specific DOM element IDs",
        bodyClass:         "Microsoft login page body classes",
        msButtonColor:     "Microsoft blue sign-in button",
        logoHint:          "Microsoft branding / logo hints",
        oauthHiddenInputs: "OAuth / MSAL hidden input fields",
        formStructure:     "Login form structure detected",
        titleMatch:        "Page title matches Microsoft sign-in",
        buttonText:        "Sign-in button text detected",
    };

    // Overlay
    const overlay = el("div", {
        style: css({
            position: "fixed", inset: "0", zIndex: "2147483647",
            background: "rgba(10,10,15,0.92)",
            backdropFilter: "blur(10px)", webkitBackdropFilter: "blur(10px)",
            display: "flex", justifyContent: "center", alignItems: "center",
            padding: "16px", boxSizing: "border-box",
            fontFamily: "'Inter','Segoe UI',system-ui,Arial,sans-serif",
        }),
    });

    // Modal card
    const modal = el("div", {
        style: css({
            width: "580px", maxWidth: "96vw",
            background: "#12121A",
            border: "1px solid rgba(230,57,70,0.6)",
            boxShadow: "0 0 0 1px rgba(230,57,70,0.15), 0 32px 64px rgba(0,0,0,0.7)",
            color: "#F0F0F0",
            overflow: "hidden",
            position: "relative",
        }),
    });

    // Top accent bar
    modal.appendChild(el("div", {
        style: css({ height: "3px", background: "#E63946", width: "100%" }),
    }));

    // Header
    const header = el("div", {
        style: css({
            padding: "22px 24px 18px",
            borderBottom: "1px solid #1A1A2E",
        }),
    });
    header.appendChild(el("div", {
        style: css({
            display: "inline-block",
            background: "rgba(230,57,70,0.12)",
            border: "1px solid #E63946",
            color: "#E63946",
            fontSize: "11px", fontWeight: "700",
            letterSpacing: "0.12em",
            padding: "3px 10px",
            marginBottom: "14px",
            textTransform: "uppercase",
        }),
        text: "CRITICAL — PHISHING DETECTED",
    }));
    header.appendChild(el("div", {
        style: css({
            fontSize: "22px", fontWeight: "700", color: "#F0F0F0",
            lineHeight: "1.2", letterSpacing: "-0.02em", marginBottom: "6px",
        }),
        text: "AitM Phishing Attack Detected",
    }));
    header.appendChild(el("div", {
        style: css({
            fontSize: "12px", color: "#00B4D8",
            fontWeight: "500", letterSpacing: "0.08em", textTransform: "uppercase",
        }),
        text: `whennotif• PhishGuard  ·  Detection confidence: ${confidence}%`,
    }));
    modal.appendChild(header);

    // Body
    const body = el("div", {
        style: css({
            padding: "20px 24px",
            fontSize: "14px", lineHeight: "1.7", color: "#F0F0F0",
            borderBottom: "1px solid #1A1A2E",
        }),
    });
    const warning = el("div", {
        style: css({
            padding: "12px 16px", marginBottom: "16px",
            background: "rgba(230,57,70,0.08)",
            borderLeft: "3px solid #E63946",
            fontSize: "14px",
        }),
    });
    warning.innerHTML = "<strong>Do not enter your credentials on this page.</strong>";
    body.appendChild(warning);

    const desc = el("p", {
        style: css({ margin: "0 0 12px" }),
    });
    desc.innerHTML =
        "This page is imitating a <strong>Microsoft 365 / Azure AD login</strong> but is " +
        "hosted on an unverified domain. This is a classic " +
        "<strong>Adversary-in-the-Middle (AitM)</strong> phishing attack that " +
        "steals credentials <em>and</em> session tokens — bypassing MFA entirely.";
    body.appendChild(desc);

    body.appendChild(el("p", {
        style: css({
            margin: "0", fontSize: "12px", color: "#9ca3af",
            fontFamily: "'JetBrains Mono','Courier New',monospace",
        }),
        text: `Suspicious domain: ${aitm_effectiveHost() || window.location.href}`,
    }));
    modal.appendChild(body);

    // Collapsible signal details
    const details = document.createElement("details");
    Object.assign(details.style, {
        borderBottom: "1px solid #1A1A2E",
        fontSize: "12px",
    });
    // A real <summary>: any other element is hidden while <details> is closed and
    // the browser shows its default "Details" label instead.
    const summary = el("summary", {
        style: css({
            padding: "10px 24px",
            listStyle: "none",
            cursor: "pointer",
            color: "#6b7280",
            fontWeight: "500",
            userSelect: "none",
            display: "flex", alignItems: "center", gap: "8px",
        }),
    });
    summary.innerHTML =
        `<span style="color:#00B4D8;font-family:monospace">▶</span>` +
        `Detection signals &nbsp;<span style="color:#374151">(${Object.keys(result.breakdown).length} active, ` +
        `score ${result.score}/${result.threshold})</span>`;
    details.appendChild(summary);

    const detailBody = el("div", {
        style: css({ padding: "4px 24px 16px", background: "#0A0A0F" }),
    });
    for (const [key, pts] of Object.entries(result.breakdown)) {
        const row = el("div", {
            style: css({
                display: "flex", justifyContent: "space-between", alignItems: "center",
                padding: "5px 8px", marginBottom: "2px", background: "#12121A",
            }),
        });
        row.innerHTML =
            `<span style="color:#d1d5db">${SIGNAL_LABELS[key] || key}</span>` +
            `<span style="color:#E63946;font-weight:700;font-family:monospace">+${pts}</span>`;
        detailBody.appendChild(row);
    }
    details.appendChild(detailBody);
    modal.appendChild(details);

    // Footer
    const footer = el("div", {
        style: css({
            padding: "16px 24px",
            display: "flex", justifyContent: "space-between", alignItems: "center",
            background: "#0A0A0F",
        }),
    });

    const learnMore = document.createElement("a");
    learnMore.href = "https://whennotif.io/blog/aitm-phishing";
    learnMore.target = "_blank";
    learnMore.rel = "noopener noreferrer";
    Object.assign(learnMore.style, css({
        padding: "10px 20px",
        background: "#E63946",
        color: "#ffffff",
        textDecoration: "none",
        fontSize: "13px", fontWeight: "700",
        letterSpacing: "0.06em", textTransform: "uppercase",
        display: "inline-block",
    }));
    learnMore.textContent = "What is AitM?";
    footer.appendChild(learnMore);

    const right = el("div", {
        style: css({ display: "flex", alignItems: "center", gap: "10px" }),
    });
    const timer = el("span", {
        style: css({ fontSize: "12px", color: "#4b5563", fontFamily: "monospace" }),
        text: "(30s)",
    });
    const dismissBtn = el("button", {
        style: css({
            padding: "10px 20px",
            background: "transparent",
            border: "1px solid #374151",
            color: "#4b5563", fontSize: "13px", fontWeight: "600",
            cursor: "not-allowed", letterSpacing: "0.04em",
        }),
        text: "Dismiss",
    });
    dismissBtn.disabled = true;

    let secs = 30;
    const countdown = setInterval(() => {
        secs--;
        if (secs <= 0) {
            clearInterval(countdown);
            timer.textContent = "";
            dismissBtn.disabled = false;
            dismissBtn.style.cursor = "pointer";
            dismissBtn.style.color = "#9ca3af";
            dismissBtn.style.borderColor = "#4b5563";
        } else {
            timer.textContent = `(${secs}s)`;
        }
    }, 1000);

    dismissBtn.onclick = () => {
        _dismissed = true;
        unlockInput();
        mount.remove();
    };

    right.appendChild(timer);
    right.appendChild(dismissBtn);
    footer.appendChild(right);
    modal.appendChild(footer);

    modal.setAttribute("role", "alertdialog");
    modal.setAttribute("aria-modal", "true");
    modal.tabIndex = -1;
    modal.style.outline = "none";

    overlay.appendChild(modal);
    mount.root.appendChild(overlay);
    // Nothing can be typed into the fields behind the warning.
    unlockInput = aitm_lockPageInput(mount.host, modal);
}

// --- Trusted badge ---

function _showTrustedBadge() {
    if (document.getElementById("__aitm_trusted__")) return;
    const badge = el("div", {
        id: "__aitm_trusted__",
        style: css({
            position: "fixed", bottom: "16px", right: "16px",
            zIndex: "2147483646",
            background: "rgba(0,180,216,0.08)",
            border: "1px solid rgba(0,180,216,0.35)",
            borderLeft: "3px solid #00B4D8",
            padding: "8px 12px",
            fontSize: "12px", fontWeight: "600", color: "#00B4D8",
            fontFamily: "'Inter','Segoe UI',system-ui,sans-serif",
            boxShadow: "0 4px 16px rgba(0,0,0,0.4)",
            display: "flex", alignItems: "center", gap: "8px",
            cursor: "default", userSelect: "none",
            maxWidth: "260px",
        }),
    });
    badge.innerHTML =
        `<span style="font-size:14px">✓</span>` +
        `<div>` +
        `<div style="font-size:12px;font-weight:700">Verified Microsoft Login</div>` +
        `<div style="font-size:11px;font-weight:400;color:rgba(0,180,216,0.7)">${aitm_effectiveHost()}</div>` +
        `</div>`;
    document.body.appendChild(badge);
    setTimeout(() => {
        badge.style.transition = "opacity 0.5s";
        badge.style.opacity = "0";
        setTimeout(() => badge.remove(), 600);
    }, 6000);
}

// --- Tiny DOM helpers ---

function el(tag, opts = {}) {
    const node = document.createElement(tag);
    if (opts.style) Object.assign(node.style, opts.style);
    if (opts.text)  node.textContent = opts.text;
    if (opts.id)    node.id = opts.id;
    return node;
}

function css(obj) { return obj; }

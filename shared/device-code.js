// PhishGuard – Device Code Flow Warning (shared by both editions)
// Requires: detection.js (aitm_isLoginHost) and ui.js (aitm_mountOverlay,
// aitm_lockPageInput) loaded first.
//
// The device code entry page (OAuth 2.0 device authorization grant) is a genuine
// Microsoft page, so it is never an AitM finding. It is still the landing page of
// "device code phishing": the attacker starts the flow, sends the victim the code,
// and receives the tokens once the victim enters it and signs in. On this page the
// extension therefore confirms that the page is genuine AND asks the user to
// continue only if they started the sign-in themselves.
//
// Markers verified against the live pages:
//   Entra ID: login.microsoftonline.com/{tenant}/oauth2/deviceauth
//             (microsoft.com/devicelogin, aka.ms/devicelogin and
//             login.microsoft.com/device all redirect there),
//             <meta name="PageID" content="ConvergedRemoteConnect">
//   MSA:      login.live.com/oauth20_remoteconnect.srf (microsoft.com/link)

const DEVICE_CODE_STRINGS_EN = {
    tag:         "Caution · Device code sign-in",
    title:       "Did you start this sign-in yourself?",
    verified:    "Verified Microsoft page",
    lead:        "This page is genuine. But the code you enter here signs in another " +
                 "device or app with your account.",
    body:        "Whoever created the code gets access to your account as soon as you " +
                 "enter it and sign in, including your MFA approval. Attackers send such " +
                 "codes by email, chat or phone and ask you to enter them here " +
                 "(device code phishing).",
    okLabel:     "Continue only if",
    okText:      "you just started a sign-in yourself on a device or in a tool (for " +
                 "example Azure CLI, PowerShell, a TV or a meeting room device) and it " +
                 "showed you this code.",
    stopLabel:   "Leave if",
    stopText:    "someone else gave you the code or the link. This also applies if the " +
                 "message seems to come from IT support, Microsoft or a colleague.",
    leave:       "Leave this page",
    proceed:     "I started this myself, continue",
    bannerTitle: "Device code sign-in",
    bannerText:  "A device code sign-in was started in this tab. It gives another device " +
                 "or app access to your account. Cancel if you did not start it yourself.",
};

// Default look: community edition (dark). Pro passes its own theme.
const DEVICE_CODE_THEME_DEFAULT = {
    bg:       "#12121A",
    surface:  "#0A0A0F",
    text:     "#F0F0F0",
    muted:    "#9ca3af",
    border:   "#2a2a3e",
    brand:    "#00B4D8",
    warn:     "#F59E0B",
    warnText: "#FBBF24",
    warnBg:   "rgba(245,158,11,0.10)",
    radius:   "0px",
    backdrop: "rgba(10,10,15,0.88)",
};

// Seconds before "continue" becomes clickable, so the text is at least seen.
const DEVICE_CODE_PROCEED_DELAY_S = 5;

// Acknowledgement state for this tab, kept in sessionStorage of the Microsoft
// login origin. After the user chose "continue", the follow-up steps of the same
// flow (account picker, password, MFA, app confirmation) show a slim reminder
// instead of the full dialog.
const DEVICE_CODE_STATE_KEY = "__phishguard_device_code__";
const DEVICE_CODE_STATE_TTL_MS = 10 * 60 * 1000;

// Returns the matched marker ("url" | "pageId" | "script") or null.
// Only matches on Microsoft login hosts (login.*); a copy of this page on any
// other domain is handled by the AitM scoring in detection.js.
function aitm_getDeviceCodeMarker() {
    if (!aitm_isLoginHost(window.location.hostname)) return null;

    const path = (window.location.pathname || "").toLowerCase();
    if (/\/oauth2\/(v2\.0\/)?deviceauth\/?$/.test(path) || /remoteconnect\.srf$/.test(path)) {
        return "url";
    }

    const meta = document.querySelector('meta[name="PageID"]');
    const pageId = (meta?.getAttribute("content") || "").toLowerCase();
    if (pageId.includes("remoteconnect")) return "pageId";

    for (const el of document.querySelectorAll("script[src]")) {
        const src = (el.getAttribute("src") || "").toLowerCase();
        if (src.includes("convergedremoteconnect")) return "script";
    }
    return null;
}

function aitm_deviceCodeAcknowledged() {
    try {
        const ts = Number(window.sessionStorage.getItem(DEVICE_CODE_STATE_KEY));
        return ts > 0 && Date.now() - ts < DEVICE_CODE_STATE_TTL_MS;
    } catch {
        return false; // storage blocked: the full dialog shows again on each step
    }
}

function aitm_setDeviceCodeAcknowledged() {
    try {
        window.sessionStorage.setItem(DEVICE_CODE_STATE_KEY, String(Date.now()));
    } catch { /* storage blocked */ }
}

let _aitmDeviceCodeHandled = false;

// Entry point for content scripts. Shows the dialog on a device code page, or the
// reminder on a follow-up step of an acknowledged flow.
// Returns true if this page was handled as part of a device code flow.
//
// opts.theme    partial override of DEVICE_CODE_THEME_DEFAULT
// opts.strings  partial override of DEVICE_CODE_STRINGS_EN (translation)
// opts.product  product label shown in the dialog
// opts.onEvent  (action, marker) => void; action is "warned" | "proceeded" | "left"
function aitm_handleDeviceCodeFlow(opts = {}) {
    if (_aitmDeviceCodeHandled) return true;
    if (window.top !== window) return false;
    if (!aitm_isLoginHost(window.location.hostname)) return false;

    const marker = aitm_getDeviceCodeMarker();
    const acknowledged = aitm_deviceCodeAcknowledged();
    if (!marker && !acknowledged) return false;

    _aitmDeviceCodeHandled = true;

    const ui = {
        theme:   { ...DEVICE_CODE_THEME_DEFAULT, ...(opts.theme || {}) },
        s:       { ...DEVICE_CODE_STRINGS_EN, ...(opts.strings || {}) },
        product: opts.product || "PhishGuard",
    };
    const notify = action => {
        try { opts.onEvent?.(action, marker || "followUp"); } catch { /* reporting is best effort */ }
    };

    if (acknowledged) {
        _aitmDcShowBanner(ui);
        return true;
    }

    notify("warned");
    _aitmDcShowDialog(ui, {
        onProceed: () => {
            aitm_setDeviceCodeAcknowledged();
            notify("proceeded");
            _aitmDcShowBanner(ui);
        },
        onLeave: () => {
            notify("left");
            // Short delay so the event message leaves before the page goes away.
            setTimeout(() => window.location.replace("about:blank"), 150);
        },
    });
    return true;
}

// ── UI ────────────────────────────────────────────────────────────────────────
// Mounted through aitm_mountOverlay (closed shadow root on <html>): the Microsoft
// page's stylesheets cannot restyle it, and it is visible although the login page
// keeps <body> hidden until its own script has rendered.

function _aitmDcEl(tag, style, text) {
    const node = document.createElement(tag);
    if (style) Object.assign(node.style, style);
    if (text != null) node.textContent = text;
    return node;
}

const _AITM_DC_FONT = "'Inter','Segoe UI',system-ui,Arial,sans-serif";

function _aitmDcShowDialog(ui, { onProceed, onLeave }) {
    const { theme: c, s } = ui;
    const mount = aitm_mountOverlay({ id: "__aitm_device_code__", layout: "fullscreen" });
    const { host, root } = mount;

    const backdrop = _aitmDcEl("div", {
        position: "fixed", inset: "0",
        background: c.backdrop,
        backdropFilter: "blur(7px)", webkitBackdropFilter: "blur(7px)",
        display: "flex", justifyContent: "center", alignItems: "center",
        padding: "16px", boxSizing: "border-box",
        fontFamily: _AITM_DC_FONT,
    });

    const card = _aitmDcEl("div", {
        width: "560px", maxWidth: "96vw", maxHeight: "94vh", overflowY: "auto",
        background: c.bg, color: c.text,
        border: `1px solid ${c.border}`, borderTop: `4px solid ${c.warn}`,
        borderRadius: c.radius,
        boxShadow: "0 24px 56px rgba(0,0,0,0.45)",
        outline: "none",
    });
    card.setAttribute("role", "alertdialog");
    card.setAttribute("aria-modal", "true");
    card.setAttribute("aria-label", s.title);
    card.tabIndex = -1;

    // Header
    const header = _aitmDcEl("div", { padding: "20px 24px 16px", borderBottom: `1px solid ${c.border}` });
    header.appendChild(_aitmDcEl("div", {
        display: "inline-block",
        background: c.warnBg, border: `1px solid ${c.warn}`, color: c.warnText,
        fontSize: "11px", fontWeight: "700", letterSpacing: "0.1em", textTransform: "uppercase",
        padding: "3px 10px", marginBottom: "12px",
    }, s.tag));
    header.appendChild(_aitmDcEl("div", {
        fontSize: "21px", fontWeight: "700", lineHeight: "1.25", marginBottom: "10px",
    }, s.title));

    const verified = _aitmDcEl("div", {
        display: "flex", alignItems: "center", gap: "6px", flexWrap: "wrap",
        fontSize: "12px", fontWeight: "600", color: c.brand,
    });
    verified.appendChild(_aitmDcEl("span", { fontSize: "13px" }, "✓"));
    verified.appendChild(_aitmDcEl("span", null, `${s.verified}:`));
    verified.appendChild(_aitmDcEl("span", {
        fontFamily: "'JetBrains Mono','Courier New',monospace", fontWeight: "400",
        wordBreak: "break-all",
    }, window.location.hostname));
    header.appendChild(verified);
    card.appendChild(header);

    // Body
    const body = _aitmDcEl("div", { padding: "18px 24px", fontSize: "14px", lineHeight: "1.6" });
    body.appendChild(_aitmDcEl("div", {
        padding: "11px 14px", marginBottom: "14px",
        background: c.warnBg, borderLeft: `3px solid ${c.warn}`,
        fontWeight: "600",
    }, s.lead));
    body.appendChild(_aitmDcEl("p", { margin: "0 0 14px" }, s.body));

    const rule = (mark, markColor, label, text) => {
        const row = _aitmDcEl("div", { display: "flex", gap: "10px", marginBottom: "10px" });
        row.appendChild(_aitmDcEl("span", {
            color: markColor, fontWeight: "700", flexShrink: "0", width: "14px",
        }, mark));
        const txt = _aitmDcEl("div");
        txt.appendChild(_aitmDcEl("strong", null, label + " "));
        txt.appendChild(document.createTextNode(text));
        row.appendChild(txt);
        return row;
    };
    body.appendChild(rule("✓", c.brand, s.okLabel, s.okText));
    body.appendChild(rule("✕", c.warnText, s.stopLabel, s.stopText));
    card.appendChild(body);

    // Footer
    const footer = _aitmDcEl("div", {
        display: "flex", justifyContent: "space-between", alignItems: "center",
        gap: "10px", flexWrap: "wrap",
        padding: "14px 24px", background: c.surface, borderTop: `1px solid ${c.border}`,
    });

    const buttonBase = {
        padding: "10px 16px", fontSize: "13px", fontWeight: "700",
        fontFamily: _AITM_DC_FONT, borderRadius: c.radius === "0px" ? "0px" : "4px",
    };
    const leaveBtn = _aitmDcEl("button", {
        ...buttonBase,
        background: c.warn, color: "#1a1206", border: `1px solid ${c.warn}`, cursor: "pointer",
    }, s.leave);
    leaveBtn.type = "button";

    const proceedBtn = _aitmDcEl("button", {
        ...buttonBase, fontWeight: "600",
        background: "transparent", color: c.muted, border: `1px solid ${c.border}`,
        cursor: "not-allowed", opacity: "0.6",
    });
    proceedBtn.type = "button";
    proceedBtn.disabled = true;

    let secs = DEVICE_CODE_PROCEED_DELAY_S;
    const label = () => (secs > 0 ? `${s.proceed} (${secs}s)` : s.proceed);
    proceedBtn.textContent = label();
    const countdown = setInterval(() => {
        secs--;
        proceedBtn.textContent = label();
        if (secs <= 0) {
            clearInterval(countdown);
            proceedBtn.disabled = false;
            proceedBtn.style.cursor = "pointer";
            proceedBtn.style.opacity = "1";
            proceedBtn.style.color = c.text;
        }
    }, 1000);

    footer.appendChild(leaveBtn);
    footer.appendChild(proceedBtn);
    card.appendChild(footer);

    card.appendChild(_aitmDcEl("div", {
        padding: "8px 24px 12px", background: c.surface,
        fontSize: "11px", color: c.muted, letterSpacing: "0.04em",
    }, ui.product));

    backdrop.appendChild(card);
    root.appendChild(backdrop);

    // Keep keyboard input away from the code field behind the dialog.
    const unlockInput = aitm_lockPageInput(host, card);

    const close = () => {
        clearInterval(countdown);
        unlockInput();
        mount.remove();
    };

    leaveBtn.addEventListener("click", () => {
        leaveBtn.disabled = true;
        proceedBtn.disabled = true;
        clearInterval(countdown);
        onLeave(); // page navigates away; the dialog stays up until then
    });
    proceedBtn.addEventListener("click", () => {
        if (proceedBtn.disabled) return;
        close();
        onProceed();
    });
}

// Slim, click-through reminder shown for the rest of an acknowledged flow.
function _aitmDcShowBanner(ui) {
    const { theme: c, s } = ui;
    const { root } = aitm_mountOverlay({ id: "__aitm_device_code_banner__", layout: "top" });

    const bar = _aitmDcEl("div", {
        display: "flex", alignItems: "baseline", justifyContent: "center",
        gap: "10px", flexWrap: "wrap",
        padding: "8px 16px", boxSizing: "border-box",
        background: c.bg, color: c.text,
        borderBottom: `3px solid ${c.warn}`,
        boxShadow: "0 4px 14px rgba(0,0,0,0.25)",
        fontFamily: _AITM_DC_FONT, fontSize: "12px", lineHeight: "1.45",
    });
    bar.setAttribute("role", "status");
    bar.appendChild(_aitmDcEl("span", {
        color: c.warnText, fontWeight: "700", letterSpacing: "0.06em", textTransform: "uppercase",
    }, `⚠ ${s.bannerTitle}`));
    bar.appendChild(_aitmDcEl("span", null, s.bannerText));
    bar.appendChild(_aitmDcEl("span", { color: c.brand, fontWeight: "600" },
        `✓ ${s.verified}`));
    root.appendChild(bar);
}

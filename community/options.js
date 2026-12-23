// PhishGuard Community – Settings Page

const _ext = typeof browser !== "undefined" ? browser : chrome;

const DEFAULTS = { trustedBadgeEnabled: true, deviceCodeWarningEnabled: true, whitelistDomains: [] };

const $ = id => document.getElementById(id);

function load() {
    _ext.storage.local.get(DEFAULTS, s => {
        $("trustedBadge").checked = s.trustedBadgeEnabled !== false;
        $("deviceCodeWarning").checked = s.deviceCodeWarningEnabled !== false;
        $("whitelist").value = (Array.isArray(s.whitelistDomains) ? s.whitelistDomains : []).join("\n");
    });
}

$("saveBtn").addEventListener("click", () => {
    _ext.storage.local.set({
        trustedBadgeEnabled:      $("trustedBadge").checked,
        deviceCodeWarningEnabled: $("deviceCodeWarning").checked,
        whitelistDomains: $("whitelist").value.split("\n").map(l => l.trim().toLowerCase()).filter(Boolean),
    }, () => {
        if (_ext.runtime.lastError) {
            showStatus("Error: " + _ext.runtime.lastError.message, true);
        } else {
            showStatus("Saved.", false);
        }
    });
});

function showStatus(msg, error) {
    const el = $("statusMsg");
    el.textContent = msg;
    el.className = "status" + (error ? " error" : "");
    setTimeout(() => { el.textContent = ""; }, 2500);
}

load();

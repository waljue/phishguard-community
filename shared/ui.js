// PhishGuard – Overlay helpers (shared by both editions)
//
// Everything the extension draws over a page goes through aitm_mountOverlay().
// The phishing page shares the DOM with the content script, so an overlay built
// from plain elements with a fixed id can be hidden with one line of CSS or
// removed with one line of script. The mount point is therefore:
//   - a closed shadow root: page CSS does not apply inside, page script cannot
//     reach the content;
//   - without id or class, styled inline with !important: a page stylesheet
//     cannot override it;
//   - attached to <html>, not <body>: independent of how the page treats <body>;
//   - optionally protected: put back if the page removes, restyles or covers it.

const _AITM_HOST_CSS =
    "all:initial!important;position:fixed!important;z-index:2147483647!important;" +
    "display:block!important;visibility:visible!important;opacity:1!important;" +
    "transform:none!important;filter:none!important;clip-path:none!important;";

const _AITM_HOST_LAYOUTS = {
    // Covers the viewport and takes all pointer input.
    fullscreen: "top:0!important;left:0!important;right:0!important;bottom:0!important;" +
                "pointer-events:auto!important;",
    // Strip along the top edge; clicks pass through to the page.
    top:        "top:0!important;left:0!important;right:0!important;" +
                "pointer-events:none!important;",
};

// Creates the mount point and returns { host, root, remove }.
//
// opts.layout   "fullscreen" (default) | "top"
// opts.id       optional element id. Only for overlays on genuine Microsoft pages;
//               on a suspected phishing page leave it out.
// opts.protect  true on a suspected phishing page: the host is restored whenever
//               the page removes it, changes its style or attributes, or appends
//               something after it.
function aitm_mountOverlay(opts = {}) {
    const { layout = "fullscreen", id = null, protect = false } = opts;

    if (id) document.getElementById(id)?.remove();

    const host = document.createElement("div");
    if (id) host.id = id;
    host.style.cssText = _AITM_HOST_CSS + (_AITM_HOST_LAYOUTS[layout] || _AITM_HOST_LAYOUTS.fullscreen);
    const root = host.attachShadow({ mode: "closed" });
    document.documentElement.appendChild(host);

    let removed = false;
    let observer = null;
    let interval = null;
    let pending = null;

    if (protect) {
        const expectedCss = host.style.cssText;
        // Puts the host back where and how it belongs. Returns true if it had to.
        const restore = () => {
            if (removed) return false;
            let changed = false;
            if (host.parentNode !== document.documentElement || host.nextElementSibling) {
                document.documentElement.appendChild(host); // also moves it last = on top
                changed = true;
            }
            if (host.style.cssText !== expectedCss) {
                host.style.cssText = expectedCss;
                changed = true;
            }
            for (const attr of [...host.attributes]) {
                if (attr.name !== "style") { // hidden, inert, class …
                    host.removeAttribute(attr.name);
                    changed = true;
                }
            }
            return changed;
        };
        // Restores at once (the observer runs before the next paint, so the warning
        // does not flicker). A page that undoes every restore from its own observer
        // would turn this into a hot loop, so repairs are budgeted: past 40 per
        // half second the rest is deferred.
        let budget = 40;
        const onMutation = () => {
            if (removed) return;
            if (budget > 0) {
                if (restore()) budget--;
            } else if (pending === null) {
                pending = setTimeout(() => { pending = null; restore(); }, 50);
            }
        };
        observer = new MutationObserver(onMutation);
        observer.observe(document.documentElement, { childList: true });
        observer.observe(host, { attributes: true });
        interval = setInterval(() => { budget = 40; restore(); }, 500);
    }

    const remove = () => {
        removed = true;
        observer?.disconnect();
        clearInterval(interval);
        clearTimeout(pending);
        host.remove();
    };

    return { host, root, remove };
}

// Keeps keyboard input away from the page while a blocking overlay is open, so
// nothing can be typed or pasted into a field behind it. `focusEl` is an element
// inside the overlay's shadow root that receives the focus instead.
// Returns unlock().
//
// Events from inside the closed shadow root arrive at window retargeted to the
// host element, which is how overlay and page are told apart.
function aitm_lockPageInput(host, focusEl) {
    const isPageField = t =>
        t instanceof Element && t !== host && t !== document.body && t !== document.documentElement;
    const onFocus = e => {
        if (isPageField(e.target)) focusEl.focus();
    };
    const onInput = e => {
        if (!isPageField(e.target)) return;
        e.preventDefault();
        e.stopImmediatePropagation();
        focusEl.focus();
    };
    const inputEvents = ["keydown", "keypress", "beforeinput", "paste", "drop"];

    window.addEventListener("focusin", onFocus, true);
    inputEvents.forEach(type => window.addEventListener(type, onInput, true));
    focusEl.focus();

    return () => {
        window.removeEventListener("focusin", onFocus, true);
        inputEvents.forEach(type => window.removeEventListener(type, onInput, true));
    };
}

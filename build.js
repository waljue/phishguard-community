#!/usr/bin/env node
// PhishGuard – Build Script
// Generates 4 dist variants: community-chrome, community-firefox, pro-chrome, pro-firefox
//
// Usage:
//   node build.js              — build all 4 variants
//   node build.js community    — build only community variants
//   node build.js pro          — build only pro variants
//   node build.js community chrome — build only community-chrome

const fs   = require("fs");
const path = require("path");

const ROOT    = __dirname;
const DIST    = path.join(ROOT, "dist");
const SHARED  = path.join(ROOT, "shared");
const ASSETS  = path.join(ROOT, "assets");

const EDITIONS = ["community", "pro"];

const PACKAGE_ICONS    = ["icon16.png", "icon48.png", "icon128.png"];
const OVERLAY_LOGO     = "icon48.png";
const LOGO_PLACEHOLDER = "__PHISHGUARD_LOGO_DATA_URL__";
const BROWSERS = ["chrome", "firefox"];

const filter = process.argv.slice(2);

function shouldBuild(edition, browser) {
    if (!filter.length) return true;
    if (filter.length === 1) return edition === filter[0] || browser === filter[0];
    return filter.includes(edition) && filter.includes(browser);
}

// ── File copy helpers ─────────────────────────────────────────────────────────
function cp(src, dest) {
    fs.mkdirSync(path.dirname(dest), { recursive: true });
    fs.copyFileSync(src, dest);
}

function cpDir(srcDir, destDir) {
    if (!fs.existsSync(srcDir)) return;
    for (const entry of fs.readdirSync(srcDir, { withFileTypes: true })) {
        const s = path.join(srcDir, entry.name);
        const d = path.join(destDir, entry.name);
        if (entry.isDirectory()) {
            cpDir(s, d);
        } else {
            cp(s, d);
        }
    }
}

// ── Build one variant ─────────────────────────────────────────────────────────
function buildVariant(edition, browser) {
    const outDir = path.join(DIST, `${edition}-${browser}`);
    const srcDir = path.join(ROOT, edition);

    // Clean output
    fs.rmSync(outDir, { recursive: true, force: true });
    fs.mkdirSync(outDir, { recursive: true });

    // 1. Shared scripts (detection engine, device code warning)
    cpDir(SHARED, outDir);

    // 2. Edition source files (everything except manifests and README)
    for (const entry of fs.readdirSync(srcDir, { withFileTypes: true })) {
        if (entry.name.startsWith("manifest.")) continue; // handled separately
        if (entry.name === "README.md") continue;          // documentation, not part of the package
        const s = path.join(srcDir, entry.name);
        const d = path.join(outDir, entry.name);
        if (entry.isDirectory()) {
            cpDir(s, d);
        } else {
            cp(s, d);
        }
    }

    // 3. Manifest — pick correct browser variant and rename to manifest.json
    const manifestSrc = path.join(srcDir, `manifest.${browser}.json`);
    if (!fs.existsSync(manifestSrc)) {
        console.error(`  ✗ Missing ${manifestSrc}`);
        return;
    }
    cp(manifestSrc, path.join(outDir, "manifest.json"));

    // 4. Assets — only the icons the manifest and the extension pages use.
    //    Screenshots and other files in assets/ stay out of the package.
    for (const icon of PACKAGE_ICONS) {
        cp(path.join(ASSETS, icon), path.join(outDir, "assets", icon));
    }

    // 4b. Logo for the warning overlay, embedded into the content script as a
    //     data: URL. The package has no web-accessible resources, so a web page
    //     cannot probe for an extension file to detect that PhishGuard is installed.
    const contentPath = path.join(outDir, "content.js");
    const content = fs.readFileSync(contentPath, "utf8");
    if (content.includes(LOGO_PLACEHOLDER)) {
        const logo = fs.readFileSync(path.join(ASSETS, OVERLAY_LOGO)).toString("base64");
        fs.writeFileSync(contentPath, content.split(LOGO_PLACEHOLDER).join(`data:image/png;base64,${logo}`));
    }

    // 5. Validate: check required files exist
    // Community has no background script: its content script works on its own.
    const required = ["manifest.json", "content.js", "detection.js", "ui.js", "device-code.js"];
    if (edition === "pro") required.push("background.js", "settings.js");
    const missing = required.filter(f => !fs.existsSync(path.join(outDir, f)));
    if (missing.length) {
        console.warn(`  ⚠ Missing files in ${edition}-${browser}: ${missing.join(", ")}`);
    }

    console.log(`  ✓ dist/${edition}-${browser}`);
}

// ── Main ──────────────────────────────────────────────────────────────────────
console.log("PhishGuard – Build\n");

let built = 0;
for (const edition of EDITIONS) {
    for (const browser of BROWSERS) {
        if (!shouldBuild(edition, browser)) continue;
        process.stdout.write(`Building ${edition}-${browser}… `);
        try {
            buildVariant(edition, browser);
            built++;
        } catch (e) {
            console.error(`FAILED\n  ${e.message}`);
        }
    }
}

console.log(`\nDone — ${built} variant(s) written to dist/`);
console.log("\nNext steps:");
console.log("  Chrome:  Load dist/<edition>-chrome as unpacked extension");
console.log("  Firefox: Load dist/<edition>-firefox as temporary add-on (about:debugging)");
console.log("           or sign with: web-ext sign --source-dir dist/<edition>-firefox");

"""Consolidation (merging repeated multi-URL/multi-file/multi-component findings) & safe PoC enrichment for TIR."""

from __future__ import annotations

import re
from typing import Dict, List

from core.models import CheckStatus, Finding, Severity

_SEV_RANK: Dict[str, int] = {
    Severity.INFO.value: 0,
    Severity.LOW.value: 1,
    Severity.MEDIUM.value: 2,
    Severity.HIGH.value: 3,
    Severity.CRITICAL.value: 4,
}


def canonical_title_stem(title: str) -> str:
    """Strip per-component, per-DEX, per-library, or per-URL suffixes to group identical findings."""
    t = re.sub(r"\s+", " ", (title or "").strip())
    # Strip trailing parenthetical DEX/class identifiers e.g. "(classes2.dex)", "(com.foo.Bar)"
    t = re.sub(r"\s*\((?:classes\d*\.dex|[a-zA-Z0-9_]+(?:\.[a-zA-Z0-9_$]+)+|\d+\s+(?:files|libraries|components|occurrences|locations))\)\s*$", "", t, flags=re.IGNORECASE)
    # Strip colon-separated target suffixes for known repeatable rules
    colon_prefixes = (
        "Exported Unprotected Activity",
        "Exported Unprotected Broadcast Receiver",
        "Exported Unprotected Service",
        "Exported Content Provider Unprotected",
        "Exported Service Missing foregroundServiceType (Android 14+)",
        "Missing Stack Canary",
        "Binary Hardening Confirmed",
        "Native Binary Mitigation Gaps",
        "Unsafe C Functions Imported (Needs Context Validation)",
        "Unsafe Native Memory Functions",
        "JNI Native Entrypoints Identified",
        "Native library hardening review",
        "High-Entropy Secret in Asset",
        "Hardcoded Secret Found",
        "Wildcard / Unrestricted Deep-Link Host",
        "Exported custom scheme has no host restriction",
        "Non-Production Backend Reference in Asset",
        "Bundled Sensitive File Detected",
        "Bundled On-Device AI/ML Model",
        "Potential Task Hijacking Exposure",
        "Sensitive Input Field May Allow Keyboard Caching",
        "Exported Component Guarded by 'normal' Permission",
    )
    for pref in colon_prefixes:
        if t.lower().startswith(pref.lower() + ":"):
            return pref
    return t


def _extract_location(f: Finding) -> str:
    if f.affected_component:
        return f.affected_component.strip()
    if f.source_file:
        return f.source_file.strip()
    ev = (f.evidence or "").strip()
    for pat in (
        r"(?:Asset|File|Library|Path):\s*([^\n|]+)",
        r"in\s+(classes\d*\.dex)",
        r"Component:\s*([^\n]+)",
    ):
        m = re.search(pat, ev, re.IGNORECASE)
        if m:
            return m.group(1).strip()
    return ""


def consolidate_findings(findings: List[Finding]) -> List[Finding]:
    """Merge identical findings spanning multiple URLs, components, DEX files, or native libraries into one record."""
    groups: Dict[tuple, List[Finding]] = {}
    order: List[tuple] = []

    for f in findings:
        bridge_match = (
            "addjavascriptinterface" in (f.evidence or "").lower()
            or "javascript interface" in f.title.lower()
        )
        if bridge_match:
            key = ("webview-bridge", f.status.value)
        else:
            stem = canonical_title_stem(f.title).lower()
            key = (f.check_id, f.status.value, stem)
        if key not in groups:
            groups[key] = []
            order.append(key)
        groups[key].append(f)

    merged: List[Finding] = []
    for key in order:
        items = groups[key]
        if len(items) == 1:
            merged.append(items[0])
            continue

        # Prefer STA-024 for WebView bridge, else highest severity item
        primary = max(
            items,
            key=lambda x: (
                1 if (key[0] == "webview-bridge" and x.check_id == "STA-024") else 0,
                _SEV_RANK.get(x.severity.value, 0),
                1 if x.poc_command else 0,
                1 if x.cwe_id else 0,
                len(x.remediation or ""),
            ),
        )
        stem = canonical_title_stem(primary.title)
        locs: List[str] = []
        src_files: List[str] = []
        ev_snippets: List[str] = []
        maswe: List[str] = []
        mastg: List[str] = []
        reg: List[str] = []
        cwes: List[str] = []
        rems: List[str] = []
        pocs: List[str] = []

        for it in items:
            loc = _extract_location(it)
            if loc and loc not in locs:
                locs.append(loc)
            if it.source_file and it.source_file not in src_files:
                src_files.append(it.source_file)
            ev_one = (it.evidence or "").strip().replace("\r", "")
            first_ev = " | ".join(ln.strip() for ln in ev_one.splitlines()[:3] if ln.strip())
            label = f"- {loc}: {first_ev}" if (loc and loc not in first_ev) else f"- {first_ev or loc}"
            if label not in ev_snippets:
                ev_snippets.append(label)
            for ref in it.maswe_refs:
                if ref not in maswe:
                    maswe.append(ref)
            for ref in it.mastg_refs:
                if ref not in mastg:
                    mastg.append(ref)
            for ref in it.regulatory_refs:
                if ref not in reg:
                    reg.append(ref)
            if it.cwe_id and it.cwe_id not in cwes:
                cwes.append(it.cwe_id)
            if it.remediation and it.remediation not in rems:
                rems.append(it.remediation)
            if it.poc_command and it.poc_command not in pocs:
                pocs.append(it.poc_command)

        count = len(items)
        new_title = f"{stem} ({count} occurrences)" if count > 1 else stem
        combined_ev = f"Consolidated {count} matching occurrences across {len(locs) or count} location(s):\n" + "\n".join(ev_snippets[:30])
        if len(ev_snippets) > 30:
            combined_ev += f"\n- ... and {len(ev_snippets) - 30} additional occurrence(s)"

        meta = dict(primary.metadata or {})
        meta["merged_count"] = count
        meta["merged_locations"] = locs[:100]
        if len(pocs) > 1:
            meta["merged_poc_commands"] = pocs[:20]

        merged.append(
            primary.model_copy(
                update={
                    "title": new_title,
                    "affected_component": ", ".join(locs[:25]) + (f" (+{len(locs) - 25} more)" if len(locs) > 25 else "") if locs else primary.affected_component,
                    "source_file": ", ".join(src_files[:15]) + (f" (+{len(src_files) - 15} more)" if len(src_files) > 15 else "") if src_files else primary.source_file,
                    "evidence": combined_ev,
                    "cwe_id": cwes[0] if cwes else primary.cwe_id,
                    "maswe_refs": maswe,
                    "mastg_refs": mastg,
                    "regulatory_refs": reg,
                    "remediation": primary.remediation or (rems[0] if rems else None),
                    "poc_command": pocs[0] if pocs else primary.poc_command,
                    "metadata": meta,
                }
            )
        )
    return merged


def enrich_pocs(findings: List[Finding], package_name: str | None = None, apk_name: str = "target.apk") -> List[Finding]:
    """Attach safe, non-destructive verification PoCs to actionable FAIL and NEEDS_REVIEW findings."""
    pkg = package_name or "<package_name>"
    apk = apk_name or "target.apk"
    enriched: List[Finding] = []

    for f in findings:
        if f.status == CheckStatus.PASS or (f.poc_command and f.poc_preconditions):
            enriched.append(f)
            continue

        cid = f.check_id.upper()
        title_l = f.title.lower()
        first_loc = ""
        if f.metadata and f.metadata.get("merged_locations"):
            first_loc = str(f.metadata["merged_locations"][0])
        elif f.source_file:
            first_loc = f.source_file.split(",")[0].strip()
        elif f.affected_component:
            first_loc = f.affected_component.split(",")[0].strip()

        pre = "Target APK available locally for read-only inspection (no production data modified)."
        cmd = f"aapt2 dump badging {apk}"
        exp = "Control is properly hardened and blocks insecure exposure."
        obs = f"Static indicator detected ({f.title}). Validate manually in an authorized test environment."
        steps: List[str] = []
        retest = "Re-run `python app.py scan --apk <patched.apk>` and confirm this check no longer flags."

        if cid == "AND-NETW-01" and "usescleartexttraffic" in title_l:
            cmd = f'aapt2 dump xmltree {apk} --file AndroidManifest.xml | grep -i usesCleartextTraffic'
            exp = "usesCleartextTraffic is explicitly false (0x0) and cleartext HTTP connections fail."
            obs = "Manifest declares android:usesCleartextTraffic=\"true\"."
            steps = [cmd, "# Optional runtime check in authorized test env: observe any http:// traffic via proxy"]
        elif cid in ("AND-NETW-01", "AND-NETW-04"):
            cmd = f'aapt2 dump xmltree {apk} --file AndroidManifest.xml | grep -i networkSecurityConfig'
            exp = "Explicit res/xml/network_security_config.xml disables cleartext and restricts trusted CAs."
            obs = "Missing or permissive network security configuration detected."
        elif cid == "AND-PLAT-08":
            comp = first_loc if "/" in first_loc else f"{pkg}/{first_loc or '<Component>'}"
            verb = "am broadcast" if "receiver" in title_l else ("am startservice" if "service" in title_l else "am start")
            pre = "Authorized test device/emulator with USB debugging enabled and APK installed."
            cmd = f"adb shell {verb} -n {comp}"
            exp = "Android denies external invocation with SecurityException or enforces authentication."
            obs = f"Exported unprotected component(s) identified without android:permission ({first_loc})."
            steps = [f"adb shell pm list packages | grep {pkg}", cmd]
        elif cid == "AND-RECON-04":
            asset_target = first_loc if (first_loc and ("/" in first_loc or "." in first_loc)) else "assets/"
            cmd = f'unzip -p {apk} "{asset_target}" | head -c 300'
            exp = "No embedded API keys, JWTs, OAuth client secrets, or credentials appear inside the APK."
            obs = f"Secret-like pattern matched inside {asset_target} (values redacted)."
            steps = [f'unzip -l {apk} | grep -iE "assets/|\\.json|\\.txt|\\.env"', cmd]
        elif cid == "AND-RECON-05":
            cmd = f'unzip -p {apk} "{first_loc or "assets/index.android.bundle"}" | strings | grep -iE "preprod|staging|uat|localhost" | head -n 20'
            exp = "Release APK references only approved production endpoints."
            obs = "Non-production or localhost URL indicator found."
        elif cid in ("AND-CODE-02", "STA-029", "AND-CODE-05", "TIR-NATIVE-HARDENING", "STA-NATIVE-JNI"):
            so_path = first_loc if first_loc.endswith(".so") else "lib/<abi>/<library>.so"
            cmd = f'unzip -p {apk} "{so_path}" > /tmp/check.so && readelf -lW -d -s /tmp/check.so | grep -E "GNU_STACK|GNU_RELRO|BIND_NOW|stack_chk|strcpy|gets|sprintf|JNI_"'
            exp = "Shared library is compiled with full RELRO, NX stack, stack canary, and safe bounded C calls."
            obs = f"Native binary inspection flagged {f.title}."
            steps = [f'unzip -l {apk} | grep "\\.so$"', cmd]
        elif cid == "AND-CODE-07":
            cmd = f"jadx --deobf -d /tmp/tir_out {apk} && find /tmp/tir_out/sources -maxdepth 4 | head -n 30"
            exp = "Release class/method identifiers are shrunk and obfuscated via R8/ProGuard."
            obs = "Readable package/class names remain in DEX bytecode."
        elif cid == "AND-CODE-08":
            cmd = f"jadx -d /tmp/tir_out {apk} && grep -rn 'SourceFile' /tmp/tir_out/ | head -n 10"
            exp = "Debug metadata and original SourceFile names are stripped in release builds."
            obs = "SourceFile debug tags remain present in DEX."
        elif cid in ("AND-PLAT-03", "STA-024"):
            api_pat = (
                "setAllowUniversalAccessFromFileURLs|setAllowFileAccessFromFileURLs"
                if "file access" in title_l
                else ("addJavascriptInterface" if "interface" in title_l else ("setMixedContentMode" if "mixed" in title_l else ("setWebContentsDebuggingEnabled" if "debug" in title_l else "setJavaScriptEnabled")))
            )
            cmd = f'jadx -d /tmp/tir_out {apk} && grep -rnE "{api_pat}" /tmp/tir_out/sources/ | head -n 20'
            exp = "WebView disables file/universal access, gates remote debugging to BuildConfig.DEBUG, sets MIXED_CONTENT_NEVER_ALLOW, and validates @JavascriptInterface origins."
            obs = f"WebView configuration API detected ({api_pat})."
        elif cid in ("TIR-DEEPLINK", "STA-025"):
            pre = "Authorized test device/emulator with USB debugging enabled."
            scheme = "fb123456789012345"
            m = re.search(r"([a-zA-Z][a-zA-Z0-9+.\-]+)://", f"{f.title} {f.evidence or ''}")
            if m:
                scheme = m.group(1)
            if "parseuri" in title_l:
                cmd = f'jadx -d /tmp/tir_out {apk} && grep -rn "parseUri" /tmp/tir_out/sources/ | head -n 20'
                exp = "Parsed intents clear component/selector and enforce CATEGORY_BROWSABLE."
            else:
                cmd = f'adb shell am start -W -a android.intent.action.VIEW -d "{scheme}://verification.invalid/test" {pkg}'
                exp = "App rejects unverified custom hosts/tokens or uses verified HTTPS App Links."
            obs = f"Deep-link / URI handling pattern flagged ({f.title})."
        elif cid == "STA-023":
            cmd = f'jadx -d /tmp/tir_out {apk} && grep -rn "java.util.Random" /tmp/tir_out/sources/ | head -n 20'
            exp = "All security-sensitive tokens, nonces, and OTPs use java.security.SecureRandom."
            obs = "Non-cryptographic java.util.Random referenced in DEX."
        elif cid in ("STA-031", "AND-AUTH-03"):
            cmd = f'jadx -d /tmp/tir_out {apk} && grep -rnE "BiometricPrompt|CryptoObject" /tmp/tir_out/sources/ | head -n 20'
            exp = "BiometricPrompt.authenticate() binds a KeyStore-backed CryptoObject."
            obs = "BiometricPrompt API detected without CryptoObject binding."
        elif cid == "STA-DEX-DESERIALIZATION":
            cmd = f'jadx -d /tmp/tir_out {apk} && grep -rn "ObjectInputStream" /tmp/tir_out/sources/ | head -n 20'
            exp = "Untrusted input never reaches ObjectInputStream.readObject() without ObjectInputFilter allowlisting."
            obs = "Java ObjectInputStream deserialization API referenced in DEX."
        elif cid in ("AND-STOR-01", "STA-DEX-AUTH", "TIR-RN-STORAGE", "TIR-STORE-DATASTORE", "TIR-STORE-SHAREDPREFS"):
            pre = "Authorized rooted test device or debuggable build with app signed in using a test account."
            cmd = f'adb shell run-as {pkg} ls -la shared_prefs/ databases/ 2>/dev/null || adb shell su -c "ls -la /data/data/{pkg}/shared_prefs/"'
            exp = "No plaintext session tokens, passwords, or PII appear in SharedPreferences, DataStore, or AsyncStorage."
            obs = f"Unencrypted storage API/reference detected ({f.title})."
        elif cid in ("STA-DEX-LOGGING", "AND-LOGM-01", "AND-LOGM-02", "AND-LOGM-03"):
            pre = "Authorized test device/emulator; sign in with a test account while capturing PID-scoped logs."
            cmd = f'adb logcat -d --pid=$(adb shell pidof -s {pkg}) | grep -iE "token|bearer|password|otp|authorization" | head -n 20'
            exp = "No credentials, OTPs, bearer tokens, or PII are emitted to Logcat in release builds."
            obs = f"Logging/stack-trace indicators matched ({f.title})."
        elif cid == "STA-DEX-STORAGE":
            cmd = f'jadx -d /tmp/tir_out {apk} && grep -rnE "ClipboardManager|setPrimaryClip|EXTRA_IS_SENSITIVE" /tmp/tir_out/sources/ | head -n 20'
            exp = "Sensitive fields are not copied to clipboard or carry ClipDescription.EXTRA_IS_SENSITIVE."
            obs = "Clipboard write API detected in DEX."
        elif cid == "AND-API-01":
            cmd = f'jadx -d /tmp/tir_out {apk} && grep -rnE "[?&](token|access_token|auth|bearer)=" /tmp/tir_out/ | head -n 10'
            exp = "Authentication tokens are sent strictly in Authorization headers or POST bodies, never URL query strings."
            obs = "Query-string token parameter detected in static URL string."
        elif cid == "STA-CLOUD-FIREBASE":
            cmd = f'jadx -d /tmp/tir_out {apk} && grep -rnE "firebaseio\\.com|firebasestorage|identitytoolkit" /tmp/tir_out/ | head -n 15'
            exp = "Firebase DB/Storage rules require authentication (auth != null) and API keys are restricted by package + SHA-1."
            obs = "Firebase configuration/endpoint references detected (review rules in console; never dump user data)."
        elif cid in ("ADV-TOUCH-01", "STA-PLATFORM-TAPJACKING", "STA-PLATFORM-UI"):
            cmd = f'aapt2 dump xmltree {apk} --file AndroidManifest.xml | grep -i SYSTEM_ALERT_WINDOW; jadx -d /tmp/tir_out {apk} && grep -rn "filterTouchesWhenObscured" /tmp/tir_out/ | head -n 10'
            exp = "Sensitive screens enforce filterTouchesWhenObscured='true' and remove unneeded SYSTEM_ALERT_WINDOW."
            obs = "Overlay/tapjacking protection was not observed."
        elif cid in ("AND-CRYP-02", "ADV-CRYP-02", "STA-DEX-CRYPTO"):
            cmd = f'jadx -d /tmp/tir_out {apk} && grep -rnE "KeyGenParameterSpec|setIsStrongBoxBacked|MasterKeys" /tmp/tir_out/sources/ | head -n 20'
            exp = "High-value keys use AndroidKeyStore with StrongBox/auth-binding and current non-deprecated APIs."
            obs = f"Keystore configuration hardening review required ({f.title})."
        elif cid in ("STA-ANDROID14-FGS",):
            cmd = f'aapt2 dump xmltree {apk} --file AndroidManifest.xml | grep -nE "foregroundServiceType|RevocationBoundService|SystemJobService"'
            exp = "Exported foreground services declare narrow android:foregroundServiceType values for API 34+."
            obs = "Exported service lacks foregroundServiceType attribute."
        elif cid in ("STA-DEX-PRIVACY", "AND-PRIV-03"):
            cmd = f'jadx -d /tmp/tir_out {apk} && grep -rnE "getDeviceId|getImei|getMacAddress|AdvertisingIdClient" /tmp/tir_out/sources/ | head -n 20'
            exp = "App avoids permanent hardware identifiers and declares AD_ID when using AAID on API 33+."
            obs = f"Privacy identifier usage detected ({f.title})."
        elif cid == "TIR-PENDINGINTENT":
            cmd = f'jadx -d /tmp/tir_out {apk} && grep -rnE "PendingIntent\\.(getActivity|getService|getBroadcast)" /tmp/tir_out/sources/ | head -n 20'
            exp = "PendingIntent call sites use FLAG_IMMUTABLE and explicit base Intents."
            obs = "PendingIntent creation requires call-site mutability inspection."
        else:
            cmd = f"aapt2 dump badging {apk} && unzip -l {apk} | head -n 40"

        enriched.append(
            f.model_copy(
                update={
                    "poc_preconditions": f.poc_preconditions or pre,
                    "poc_command": f.poc_command or cmd,
                    "poc_expected": f.poc_expected or exp,
                    "poc_observed": f.poc_observed or obs,
                    "reproduction_sequence": f.reproduction_sequence or steps or [cmd],
                    "retest_procedure": f.retest_procedure or retest,
                }
            )
        )
    return enriched

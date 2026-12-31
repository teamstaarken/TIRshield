# engines/static/asset_file_engine.py
import re
import zipfile
from typing import List, Dict, Any
from core.models import Finding, Severity, CheckStatus

class AssetFileEngine:
    def __init__(self, apk_path: str):
        self.apk_path = apk_path

        # Sensitive file extensions that should never be bundled in production
        self.dangerous_extensions = {
            ".jks": ("Java Keystore file", Severity.CRITICAL),
            ".keystore": ("Android Keystore file", Severity.CRITICAL),
            ".p12": ("PKCS#12 Certificate / Private Key store", Severity.CRITICAL),
            ".pfx": ("PKCS#12 Certificate / Private Key store", Severity.CRITICAL),
            ".pem": ("PEM encoded certificate or private key", Severity.HIGH),
            ".key": ("Raw Private Key file", Severity.CRITICAL),
            ".sql": ("Raw SQLite / SQL database dump", Severity.HIGH),
            ".sqlite": ("Embedded SQLite database file", Severity.MEDIUM),
            ".db": ("Embedded database file", Severity.MEDIUM),
            ".env": ("Environment configuration file", Severity.HIGH),
            ".conf": ("Raw configuration file", Severity.LOW),
            ".bak": ("Backup artifact file", Severity.MEDIUM),
            ".swp": ("Vim swap/backup file", Severity.LOW),
            ".log": ("Bundled runtime or build log file", Severity.LOW),
        }

        # Regex patterns targeting secrets inside bundled text/config files
        self.secret_patterns = {
            "Embedded Private Key": re.compile(r"-----BEGIN (RSA |EC |DSA )?PRIVATE KEY-----"),
            "JWT / Bearer Token": re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9._-]{10,}\.[A-Za-z0-9._-]{10,}"),
            "AWS Access Key": re.compile(r"(A3T[A-Z0-9]|AKIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA)[A-Z0-9]{16}"),
            "Google Cloud API Key": re.compile(r"AIza[0-9A-Za-z\\-_]{35}"),
            "Basic Auth / Password in URL": re.compile(r"https?://[a-zA-Z0-9_]+:[a-zA-Z0-9_]+@[a-zA-Z0-9\.-]+"),
            "Hardcoded Generic Secret": re.compile(r'(?i)(api[_-]?key|client[_-]?secret|customer_damage_client_secret|auth[_-]?token|password)\s*[:=]\s*["\']([^"\']{6,})["\']')
        }
        self._nonprod_re = re.compile(
            r'(?i)(?:https?://(?:[a-z0-9\-]+\.)*(?:preprod|staging|uat|sit|dev-api|api-dev|dev)\.[a-z0-9.\-]+\.[a-z]{2,}|app_environment["\']?\s*[:=]\s*["\']?(?:preprod|staging|dev|uat))'
        )
        self._nonprod_allow_hosts = (
            "react.dev", "vitejs.dev", "flutter.dev", "dart.dev", "pub.dev", "web.dev",
            "developer.android.com", "schemas.android.com", "w3.org", "github.io",
        )
        self._seed_priv_re = re.compile(r'(?i)"(?:is_superuser|is_staff)"\s*:\s*true|"(?:phone_number|mobile)"\s*:\s*"[^"]{6,}"')

    def audit_assets_and_resources(self) -> List[Finding]:
        findings: List[Finding] = []
        scannable_text_exts = (".json", ".xml", ".properties", ".txt", ".env", ".yaml", ".yml", ".conf", ".js")
        profile_cipher_values: Dict[str, List[str]] = {}

        with zipfile.ZipFile(self.apk_path, "r") as z:
            namelist = z.namelist()

            for filename in namelist:
                lower_name = filename.lower()

                # Ignore DEX files, standard compiled images/fonts, and standard Android layout resources
                if lower_name.endswith((".dex", ".png", ".jpg", ".webp", ".gif", ".ttf", ".otf")):
                    continue

                # 1. Check for Dangerous File Extensions (Tab 07 - Build Hygiene)
                for ext, (desc, severity) in self.dangerous_extensions.items():
                    if lower_name.endswith(ext):
                        findings.append(Finding(
                            check_id="AND-CODE-06",
                            title=f"Bundled Sensitive File Detected: {filename.split('/')[-1]}",
                            category="MASVS-CODE",
                            tab_index=7,
                            severity=severity,
                            status=CheckStatus.FAIL,
                            description=f"The APK bundle contains an artifact of type '{desc}' at path '{filename}'.",
                            evidence=f"File: {filename}\nType: {desc}",
                            remediation="Remove build artifacts, private keys, keystores, and SQL files from the assets/ and res/ directories before releasing production builds."
                        ))

                # 2. Deep-scan text/data assets for embedded secrets (Tab 01 - Recon & Secrets)
                if lower_name.startswith("assets/") or lower_name.startswith("res/raw/") or lower_name.endswith(scannable_text_exts):
                    try:
                        content = z.read(filename).decode("utf-8", errors="ignore")
                    except Exception:
                        continue

                    for secret_name, regex in self.secret_patterns.items():
                        matches = regex.findall(content)
                        if matches:
                            # Truncate evidence string to avoid dumping full credentials into report
                            first_match = matches[0]
                            if isinstance(first_match, tuple):
                                match_sample = f"{first_match[0]}={first_match[1][:6]}..."
                            else:
                                match_sample = str(first_match)[:25] + "..."

                            findings.append(Finding(
                                check_id="AND-RECON-04",
                                title=f"High-Entropy Secret in Asset: {filename.split('/')[-1]}",
                                category="Information Gathering and Static Setup",
                                tab_index=1,
                                severity=Severity.HIGH,
                                status=CheckStatus.FAIL,
                                description=f"Found potential secret pattern '{secret_name}' inside bundled asset file.",
                                evidence=f"Asset: {filename}\nPattern: {secret_name}\nSnippet: {match_sample}",
                                remediation="Do not embed production keys or configuration secrets in assets. Retrieve credentials dynamically at runtime using secure key management."
                            ))

                    # 3. Seed/demo profile files bundled in release assets (FX-12)
                    base_name = filename.split("/")[-1].lower()
                    if lower_name.startswith("assets/") and ("profile_" in base_name or "seed" in base_name or "demo" in base_name) and lower_name.endswith(".json"):
                        if self._seed_priv_re.search(content):
                            findings.append(Finding(
                                check_id="AND-RECON-04",
                                title=f"Sensitive Seed/Demo Profile Data in Release Asset: {filename.split('/')[-1]}",
                                category="MASVS-STORAGE",
                                tab_index=1,
                                severity=Severity.LOW,
                                status=CheckStatus.FAIL,
                                cwe_id="CWE-200",
                                description="Release APK bundles seed/demo JSON containing privileged role flags (is_staff/is_superuser) or contact PII.",
                                evidence=f"Asset: {filename}",
                                remediation="Strip seed/demo fixture JSON files and PII from release APK assets.",
                            ))
                        for val_match in re.findall(r'"(?:email|username)"\s*:\s*"([A-Za-z0-9+/=]{16,})"', content):
                            profile_cipher_values.setdefault(val_match, []).append(filename)

                    # 4. Non-production backend environment references in bundled assets (FX-22)
                    np_match = self._nonprod_re.search(content)
                    if lower_name.startswith(("assets/", "res/raw/")) and np_match:
                        matched_str = np_match.group(0)
                        if not any(allow in matched_str.lower() for allow in self._nonprod_allow_hosts):
                            findings.append(Finding(
                                check_id="AND-RECON-05",
                                title=f"Non-Production Backend Reference in Asset: {filename.split('/')[-1]}",
                                category="Information Gathering and Static Setup",
                                tab_index=1,
                                severity=Severity.INFO,
                                status=CheckStatus.NEEDS_REVIEW,
                                cwe_id="CWE-16",
                                description="Bundled asset references a preprod/staging/dev/UAT backend host or app environment.",
                                evidence=f"Asset: {filename}\nMatched: {matched_str[:100]}",
                                remediation="Ensure release APKs target approved production endpoints only.",
                            ))

            # Flag identical encoded email/username ciphertexts repeated across multiple seed profiles (FX-05 / FX-12)
            repeated = {v: files for v, files in profile_cipher_values.items() if len(set(files)) >= 2}
            if repeated:
                sample_files = sorted({f for fl in repeated.values() for f in fl})
                findings.append(Finding(
                    check_id="AND-CRYP-02",
                    title="Identical Encoded User Identifiers Across Profile Assets (Static Key/IV Risk)",
                    category="MASVS-CRYPTO",
                    tab_index=3,
                    severity=Severity.MEDIUM,
                    status=CheckStatus.NEEDS_REVIEW,
                    cwe_id="CWE-329",
                    description="Identical encoded username/email values appear across multiple bundled profile JSON files, suggesting deterministic/fixed-key encryption without unique IV.",
                    evidence=f"Repeated ciphertext count: {len(repeated)} across {', '.join(sample_files[:5])}",
                    remediation="Use AES-GCM with random per-record IVs backed by Android Keystore and remove seed profiles from release builds.",
                ))

        return findings
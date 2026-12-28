"""GitHub Profile, Repos, Commit Identities & Organization Members Collector."""

from __future__ import annotations

import asyncio
import time
import urllib.parse
from typing import Any

import httpx

from siig.core.base import BaseAdapter, safe_http_get
from siig.schemas import AdapterResult, Finding, TargetInput


class GitHubIntelCollector(BaseAdapter):
    """Inspects GitHub profiles, repos, PushEvent commit identities, and org members."""

    name = "github_intel"
    description = "GitHub profile, repos, commit author emails & organization members"
    default_timeout = 22.0
    requires_network = True
    supported_entities = ("username", "email", "company", "domain")

    def __init__(
        self,
        *,
        github_token: str | None = None,
        http_timeout: float = 8.0,
        opsec_hash_only: bool = False,
    ) -> None:
        self.github_token = github_token
        self.http_timeout = http_timeout
        self.opsec_hash_only = opsec_hash_only

    def _headers(self) -> dict[str, str]:
        hdr = {"Accept": "application/vnd.github+json"}
        if self.github_token:
            hdr["Authorization"] = f"Bearer {self.github_token}"
        return hdr

    def _seed_logins(self, target: TargetInput) -> list[str]:
        if self.opsec_hash_only:
            return []
        logins: list[str] = []
        for seed in target.profile_urls:
            if seed.platform == "GitHub" and seed.handle and seed.handle not in logins:
                logins.append(seed.handle)
        for h in target.all_candidate_usernames[:2]:
            if h not in logins:
                logins.append(h)
        return logins[:3]

    def is_applicable(self, target: TargetInput) -> bool:
        return bool(self._seed_logins(target))

    async def inspect_login(
        self, client: httpx.AsyncClient, login: str, timeout: float
    ) -> list[Finding]:
        encoded = urllib.parse.quote(login, safe="")
        hdr = self._headers()

        user_resp, err = await safe_http_get(
            client, f"https://api.github.com/users/{encoded}", headers=hdr, timeout=timeout
        )
        if err or user_resp is None:
            return [
                self.make_finding(
                    entity_type="username",
                    platform="GitHub Intel",
                    exists=None,
                    url=f"https://github.com/{encoded}",
                    signals=[f"username:{login}"],
                    error=err or "no_response",
                )
            ]
        if user_resp.status_code == 404:
            return []
        if user_resp.status_code in (403, 429):
            return [
                self.make_finding(
                    entity_type="username",
                    platform="GitHub Intel",
                    exists=None,
                    url=f"https://github.com/{encoded}",
                    signals=[f"username:{login}"],
                    error="rate_limited",
                )
            ]
        if user_resp.status_code != 200:
            return []

        try:
            profile = user_resp.json()
        except ValueError:
            return []

        account_type = str(profile.get("type") or "User")
        repos_task = safe_http_get(
            client,
            f"https://api.github.com/users/{encoded}/repos?sort=updated&per_page=8",
            headers=hdr,
            timeout=timeout,
        )
        events_task = safe_http_get(
            client,
            f"https://api.github.com/users/{encoded}/events/public?per_page=15",
            headers=hdr,
            timeout=timeout,
        )
        orgs_or_members_url = (
            f"https://api.github.com/orgs/{encoded}/public_members?per_page=10"
            if account_type.lower() == "organization"
            else f"https://api.github.com/users/{encoded}/orgs?per_page=10"
        )
        rel_task = safe_http_get(client, orgs_or_members_url, headers=hdr, timeout=timeout)
        (repos_resp, _), (events_resp, _), (rel_resp, _) = await asyncio.gather(
            repos_task, events_task, rel_task
        )

        websites: set[str] = set()
        discovered_domains: set[str] = set()
        discovered_emails: set[str] = set()
        commit_identities: list[dict[str, str]] = []
        candidate_names: set[str] = set()
        org_members: list[str] = []
        orgs: list[str] = []
        repo_summaries: list[dict[str, Any]] = []

        def _record_url(raw_u: str | None) -> None:
            if not raw_u or not isinstance(raw_u, str):
                return
            u = raw_u.strip()
            if not u:
                return
            if "://" not in u:
                u = f"https://{u}"
            p = urllib.parse.urlparse(u)
            if p.scheme.lower() in {"http", "https"} and p.netloc:
                websites.add(u)
                host = p.netloc.lower().lstrip("www.")
                if "." in host and "github.com" not in host:
                    discovered_domains.add(host)

        if profile.get("name"):
            candidate_names.add(str(profile["name"]).strip())
        if profile.get("email"):
            discovered_emails.add(str(profile["email"]).strip().lower())
        _record_url(profile.get("blog"))

        if repos_resp is not None and repos_resp.status_code == 200:
            try:
                for r in repos_resp.json() or []:
                    if not isinstance(r, dict):
                        continue
                    _record_url(r.get("homepage"))
                    repo_summaries.append(
                        {
                            "name": r.get("full_name"),
                            "language": r.get("language"),
                            "homepage": r.get("homepage"),
                            "stars": r.get("stargazers_count"),
                        }
                    )
            except ValueError:
                pass

        seen_commit_pairs: set[tuple[str, str]] = set()
        if events_resp is not None and events_resp.status_code == 200:
            try:
                for ev in events_resp.json() or []:
                    if not isinstance(ev, dict) or ev.get("type") != "PushEvent":
                        continue
                    commits = ((ev.get("payload") or {}).get("commits")) or []
                    for c in commits:
                        author = (c.get("author") or {}) if isinstance(c, dict) else {}
                        cname = str(author.get("name") or "").strip()
                        cemail = str(author.get("email") or "").strip().lower()
                        if cemail and not cemail.endswith("users.noreply.github.com"):
                            discovered_emails.add(cemail)
                        if cname and cname not in {"GitHub", "dependabot[bot]"}:
                            candidate_names.add(cname)
                        pair = (cname, cemail)
                        if any(pair) and pair not in seen_commit_pairs:
                            seen_commit_pairs.add(pair)
                            commit_identities.append({"name": cname, "email": cemail})
            except ValueError:
                pass

        if rel_resp is not None and rel_resp.status_code == 200:
            try:
                for row in rel_resp.json() or []:
                    if isinstance(row, dict) and row.get("login"):
                        if account_type.lower() == "organization":
                            org_members.append(str(row["login"]))
                        else:
                            orgs.append(str(row["login"]))
            except ValueError:
                pass

        discovered_handles: list[str] = []
        if profile.get("twitter_username"):
            discovered_handles.append(str(profile["twitter_username"]).strip().lower())
        discovered_handles.extend(m.lower() for m in org_members[:5])

        discovered_companies: list[str] = []
        if profile.get("company"):
            discovered_companies.append(str(profile["company"]).strip().lstrip("@"))

        return [
            self.make_finding(
                entity_type="username",
                platform="GitHub Intel",
                exists=True,
                url=profile.get("html_url") or f"https://github.com/{encoded}",
                confidence=0.82,
                data_date=profile.get("created_at"),
                signals=[f"username:{login}"],
                metadata={
                    "kind": "github_deep_intel",
                    "login": profile.get("login"),
                    "account_type": account_type,
                    "name": profile.get("name"),
                    "company": profile.get("company"),
                    "location": profile.get("location"),
                    "linked_websites": sorted(websites),
                    "discovered_domains": sorted(discovered_domains),
                    "discovered_emails": sorted(discovered_emails),
                    "discovered_handles": discovered_handles,
                    "discovered_companies": discovered_companies,
                    "commit_identities": commit_identities[:10],
                    "repos": repo_summaries[:8],
                    "organizations": orgs,
                    "public_members": org_members,
                    "candidate_names": sorted(candidate_names),
                },
            )
        ]

    async def collect(
        self,
        target: TargetInput,
        *,
        client: httpx.AsyncClient | None = None,
        timeout: float | None = None,
    ) -> AdapterResult:
        started = time.monotonic()
        logins = self._seed_logins(target)
        if not logins:
            return self.build_result(
                [],
                started_monotonic=started,
                forced_status="skipped",
                message="Skipped in OPSEC hash-only mode or no GitHub candidate logins.",
            )

        req_timeout = min(timeout or self.default_timeout, self.http_timeout)
        owns_client = client is None
        http_client = client or httpx.AsyncClient(verify=True)
        try:
            batches = await asyncio.gather(
                *(self.inspect_login(http_client, lg, req_timeout) for lg in logins),
                return_exceptions=True,
            )
        finally:
            if owns_client:
                await http_client.aclose()

        findings = [f for b in batches if isinstance(b, list) for f in b]
        return self.build_result(
            findings,
            started_monotonic=started,
            message=f"Inspected GitHub profile/repos/commits/orgs for {len(logins)} login(s).",
        )

"""Database Discovery & Asset Identification engine (single IP, hostname, CIDR, port ranges, TXT/CSV, SQLite files)."""

from __future__ import annotations

import csv
import ipaddress
import socket
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

from ..connectors.wire.mongo_wire import MongoWireClient
from ..connectors.wire.mssql_wire import ENCRYPT_OFF, ENCRYPT_REQ, MSSQLWireClient
from ..connectors.wire.mysql_wire import MySQLWireClient
from ..connectors.wire.oracle_wire import OracleWireClient
from ..connectors.wire.postgres_wire import PostgresWireClient
from ..core.models import (
    AuthRequirementStatus,
    DiscoveryAsset,
    ExposureScope,
    ServiceStatus,
    TargetAsset,
)
from ..core.safety import SafetyGuard

DEFAULT_DB_PORTS: dict[int, str] = {
    3306: "mysql",
    3307: "mysql",
    5432: "postgresql",
    5433: "postgresql",
    1433: "mssql",
    1521: "oracle",
    27017: "mongodb",
    6379: "redis",
    9200: "elasticsearch",
    9042: "cassandra",
    50000: "db2",
}


def classify_exposure(host: str) -> ExposureScope:
    """Determine whether a host address is Internal (RFC1918/loopback/local) or External."""
    low = host.strip().lower()
    if low in ("localhost", "127.0.0.1", "::1") or low.endswith((".local", ".internal", ".corp", ".lan")):
        return ExposureScope.INTERNAL
    try:
        ip = ipaddress.ip_address(low)
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved:
            return ExposureScope.INTERNAL
        return ExposureScope.EXTERNAL
    except ValueError:
        try:
            resolved = socket.gethostbyname(host)
            ip = ipaddress.ip_address(resolved)
            if ip.is_private or ip.is_loopback or ip.is_link_local:
                return ExposureScope.INTERNAL
            return ExposureScope.EXTERNAL
        except OSError:
            return ExposureScope.INTERNAL


def parse_port_spec(port_spec: str | None) -> list[int]:
    if not port_spec:
        return list(DEFAULT_DB_PORTS.keys())
    ports: list[int] = []
    for chunk in port_spec.split(","):
        part = chunk.strip()
        if not part:
            continue
        if "-" in part:
            start_s, end_s = part.split("-", 1)
            start_p, end_p = int(start_s), int(end_s)
            if not (1 <= start_p <= end_p <= 65535) or (end_p - start_p) > 2048:
                raise ValueError(f"Invalid or oversized port range '{part}' (max 2048 ports per range)")
            ports.extend(range(start_p, end_p + 1))
        else:
            p = int(part)
            if not (1 <= p <= 65535):
                raise ValueError(f"Port out of range: {p}")
            ports.append(p)
    return sorted(set(ports))


def parse_target_inputs(raw_targets: list[str]) -> list[tuple[str, int | None, str | None]]:
    """Expand IP, hostname, CIDR, host:port, SQLite path, and TXT/CSV target list files."""
    expanded: list[tuple[str, int | None, str | None]] = []
    for item in raw_targets:
        spec = item.strip()
        if not spec:
            continue

        # Target list file (.txt / .csv)
        p = Path(spec)
        if p.exists() and p.is_file():
            suffix = p.suffix.lower()
            if suffix in (".sqlite", ".sqlite3", ".db"):
                expanded.append((str(p), 0, "sqlite"))
                continue
            if suffix == ".csv":
                with p.open("r", encoding="utf-8-sig", newline="") as fh:
                    reader = csv.DictReader(fh)
                    if reader.fieldnames and any(
                        fn.lower() in ("host", "target", "ip", "hostname") for fn in reader.fieldnames
                    ):
                        for row in reader:
                            h = (
                                row.get("host")
                                or row.get("target")
                                or row.get("ip")
                                or row.get("hostname")
                                or ""
                            ).strip()
                            if not h:
                                continue
                            port_val = row.get("port")
                            db_type = (row.get("database_type") or row.get("database") or "").strip().lower() or None
                            expanded.append((h, int(port_val) if port_val and str(port_val).isdigit() else None, db_type))
                        continue
            # Line-based TXT or headerless CSV
            for line in p.read_text(encoding="utf-8", errors="replace").splitlines():
                clean = line.strip()
                if not clean or clean.startswith("#"):
                    continue
                if "," in clean:
                    parts = [x.strip() for x in clean.split(",")]
                    h = parts[0]
                    prt = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else None
                    dbt = parts[2].lower() if len(parts) > 2 and parts[2] else None
                    expanded.append((h, prt, dbt))
                else:
                    expanded.extend(parse_target_inputs([clean]))
            continue

        # URL or host:port
        if "://" not in spec and "/" in spec:
            net = ipaddress.ip_network(spec, strict=False)
            if net.num_addresses > 1024:
                raise ValueError(f"CIDR '{spec}' exceeds safety discovery limit (max 1024 hosts).")
            hosts = [str(ip) for ip in net.hosts()] or [str(net.network_address)]
            for ip in hosts:
                expanded.append((ip, None, None))
            continue

        if ":" in spec and spec.count(":") == 1 and not spec.startswith("["):
            host_part, port_part = spec.split(":", 1)
            if port_part.isdigit():
                expanded.append((host_part.strip(), int(port_part), None))
                continue

        expanded.append((spec, None, None))
    return expanded


def _probe_port_protocol(host: str, port: int, timeout: float, hint_engine: str | None = None) -> DiscoveryAsset | None:
    """Connect TCP and identify actual database engine & version via wire-level probes."""
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
    except TimeoutError:
        return DiscoveryAsset(
            target_host=host,
            database_type=hint_engine or DEFAULT_DB_PORTS.get(port, "unknown"),
            port=port,
            service_status=ServiceStatus.FILTERED,
            exposure=classify_exposure(host),
            authentication=AuthRequirementStatus.UNKNOWN,
            risk="Low",
        )
    except OSError:
        return None

    exposure = classify_exposure(host)
    candidates: list[str] = []
    if hint_engine:
        candidates.append(hint_engine)
    if port in DEFAULT_DB_PORTS and DEFAULT_DB_PORTS[port] not in candidates:
        candidates.append(DEFAULT_DB_PORTS[port])
    for fallback in ("mysql", "postgresql", "mssql", "mongodb", "oracle", "redis", "elasticsearch"):
        if fallback not in candidates:
            candidates.append(fallback)

    for engine in candidates:
        if engine in ("mysql", "mariadb"):
            try:
                client = MySQLWireClient(host, port, timeout=timeout)
                hs = client.connect_handshake()
                client.close()
                detected = "mariadb" if hs.is_mariadb else "mysql"
                auth_status = AuthRequirementStatus.REQUIRED
                try:
                    c2 = MySQLWireClient(host, port, timeout=timeout)
                    ok, _ = c2.authenticate("", "")
                    c2.close()
                    if ok:
                        auth_status = AuthRequirementStatus.NOT_REQUIRED
                except Exception:
                    pass
                risk = (
                    "Critical"
                    if auth_status == AuthRequirementStatus.NOT_REQUIRED
                    or (exposure == ExposureScope.EXTERNAL and not hs.supports_ssl)
                    else "High"
                    if exposure == ExposureScope.EXTERNAL
                    else "Medium"
                    if not hs.supports_ssl
                    else "Low"
                )
                return DiscoveryAsset(
                    target_host=host,
                    database_type=detected,
                    version=hs.server_version.split("-")[0],
                    port=port,
                    service_status=ServiceStatus.OPEN,
                    exposure=exposure,
                    authentication=auth_status,
                    risk=risk,
                    banner=hs.server_version,
                    tls_supported=hs.supports_ssl,
                    metadata={"auth_plugin": hs.auth_plugin},
                )
            except Exception:
                pass

        elif engine == "postgresql":
            try:
                pg = PostgresWireClient(host, port, timeout=timeout)
                mechs, unauth, err = pg.probe_auth_methods("postgres", "postgres")
                if mechs or unauth or "pg_" in err.lower() or "role" in err.lower() or "hba" in err.lower():
                    tls_res = pg.probe_tls()
                    auth_status = AuthRequirementStatus.NOT_REQUIRED if unauth else AuthRequirementStatus.REQUIRED
                    ver = "Unknown"
                    if unauth:
                        c = PostgresWireClient(host, port, timeout=timeout)
                        ok, _ = c.connect("postgres", "")
                        if ok:
                            ver = c.server_params.get("server_version", "Unknown").split()[0]
                        c.close()
                    risk = (
                        "Critical"
                        if auth_status == AuthRequirementStatus.NOT_REQUIRED
                        else "High"
                        if exposure == ExposureScope.EXTERNAL or "md5" in str(mechs).lower()
                        else "Medium"
                        if not tls_res.supported
                        else "Low"
                    )
                    return DiscoveryAsset(
                        target_host=host,
                        database_type="postgresql",
                        version=ver,
                        port=port,
                        service_status=ServiceStatus.OPEN,
                        exposure=exposure,
                        authentication=auth_status,
                        risk=risk,
                        banner=f"PostgreSQL ({', '.join(mechs) or 'auth detected'})",
                        tls_supported=tls_res.supported,
                        metadata={"mechanisms": mechs},
                    )
            except Exception:
                pass

        elif engine == "mssql":
            try:
                ms = MSSQLWireClient(host, port, timeout=timeout)
                pre = ms.prelogin()
                if pre.version:
                    browser = ms.query_sql_browser() if port in (1433, 1434) else []
                    inst_name = pre.instance_name or (browser[0].get("InstanceName", "") if browser else "")
                    tls_req = pre.encryption_flag == ENCRYPT_REQ
                    tls_sup = pre.encryption_flag != 0x02
                    risk = (
                        "High"
                        if exposure == ExposureScope.EXTERNAL or pre.encryption_flag == ENCRYPT_OFF
                        else "Medium"
                    )
                    return DiscoveryAsset(
                        target_host=host,
                        database_type="mssql",
                        version=pre.version,
                        port=port,
                        service_status=ServiceStatus.OPEN,
                        exposure=exposure,
                        authentication=AuthRequirementStatus.REQUIRED,
                        risk=risk,
                        instance_name=inst_name,
                        banner=pre.banner,
                        tls_supported=tls_sup,
                        tls_required=tls_req,
                        metadata={"encryption_label": pre.encryption_label, "sql_browser": browser},
                    )
            except Exception:
                pass

        elif engine == "mongodb":
            try:
                mg = MongoWireClient(host, port, timeout=timeout)
                hello = mg.run_command({"hello": 1})
                if hello.get("ok"):
                    build = mg.run_command({"buildInfo": 1})
                    ld = mg.run_command({"listDatabases": 1})
                    mg.close()
                    unauth = bool(ld.get("ok") == 1 or "databases" in ld)
                    auth_status = (
                        AuthRequirementStatus.NOT_REQUIRED if unauth else AuthRequirementStatus.REQUIRED
                    )
                    ver = str(build.get("version", "Unknown"))
                    risk = "Critical" if unauth else ("High" if exposure == ExposureScope.EXTERNAL else "Low")
                    return DiscoveryAsset(
                        target_host=host,
                        database_type="mongodb",
                        version=ver,
                        port=port,
                        service_status=ServiceStatus.OPEN,
                        exposure=exposure,
                        authentication=auth_status,
                        risk=risk,
                        banner=f"MongoDB {ver}",
                        metadata={"maxWireVersion": hello.get("maxWireVersion")},
                    )
                mg.close()
            except Exception:
                pass

        elif engine == "oracle":
            try:
                ora = OracleWireClient(host, port, timeout=timeout)
                tns = ora.probe_listener()
                if tns.reachable:
                    svcs = ora.discover_services()
                    risk = "High" if tns.unauth_command_exposed or exposure == ExposureScope.EXTERNAL else "Medium"
                    return DiscoveryAsset(
                        target_host=host,
                        database_type="oracle",
                        version=tns.tns_version or "Unknown",
                        port=port,
                        service_status=ServiceStatus.OPEN,
                        exposure=exposure,
                        authentication=AuthRequirementStatus.REQUIRED,
                        risk=risk,
                        instance_name=svcs[0] if svcs else "",
                        banner=tns.listener_banner,
                        metadata={
                            "unauth_command_exposed": tns.unauth_command_exposed,
                            "services": svcs,
                        },
                    )
            except Exception:
                pass

        elif engine == "redis":
            try:
                with socket.create_connection((host, port), timeout=timeout) as s:
                    s.settimeout(timeout)
                    s.sendall(b"*1\r\n$4\r\nPING\r\n")
                    resp = s.recv(512).decode("utf-8", errors="replace")
                    if "+PONG" in resp or "NOAUTH" in resp:
                        unauth = resp.startswith("+PONG")
                        return DiscoveryAsset(
                            target_host=host,
                            database_type="redis",
                            port=port,
                            service_status=ServiceStatus.OPEN,
                            exposure=exposure,
                            authentication=AuthRequirementStatus.NOT_REQUIRED
                            if unauth
                            else AuthRequirementStatus.REQUIRED,
                            risk="Critical" if unauth else "Low",
                            banner=resp.strip()[:80],
                        )
            except Exception:
                pass

        elif engine == "elasticsearch":
            try:
                with socket.create_connection((host, port), timeout=timeout) as s:
                    s.settimeout(timeout)
                    s.sendall(f"GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode("ascii"))
                    resp = s.recv(2048).decode("utf-8", errors="replace")
                    if "cluster_name" in resp or "You Know, for Search" in resp:
                        return DiscoveryAsset(
                            target_host=host,
                            database_type="elasticsearch",
                            port=port,
                            service_status=ServiceStatus.OPEN,
                            exposure=exposure,
                            authentication=AuthRequirementStatus.NOT_REQUIRED
                            if "200 OK" in resp
                            else AuthRequirementStatus.REQUIRED,
                            risk="Critical" if "200 OK" in resp else "Medium",
                            banner="Elasticsearch HTTP REST API",
                        )
            except Exception:
                pass

    # Fallback: port is open TCP but protocol did not match known DB banners
    return DiscoveryAsset(
        target_host=host,
        database_type=hint_engine or DEFAULT_DB_PORTS.get(port, "unknown"),
        port=port,
        service_status=ServiceStatus.OPEN,
        exposure=exposure,
        authentication=AuthRequirementStatus.UNKNOWN,
        risk="Medium" if exposure == ExposureScope.EXTERNAL else "Low",
        banner="Open TCP port (unidentified database protocol)",
    )


class DatabaseDiscoveryScanner:
    """Authorized multi-target network and file database discovery engine."""

    def __init__(self, safety_guard: SafetyGuard | None = None, timeout: float = 2.0, workers: int = 16) -> None:
        self.safety_guard = safety_guard
        self.timeout = timeout
        self.workers = workers

    def discover(
        self,
        raw_targets: list[str],
        port_spec: str | None = None,
        include_closed: bool = False,
    ) -> list[DiscoveryAsset]:
        expanded = parse_target_inputs(raw_targets)
        default_ports = parse_port_spec(port_spec)
        probes: list[tuple[str, int, str | None]] = []
        assets: list[DiscoveryAsset] = []

        for host, explicit_port, hint_engine in expanded:
            if self.safety_guard is not None:
                self.safety_guard.assert_target_in_scope(host)
            if hint_engine == "sqlite" or Path(host).suffix.lower() in (".sqlite", ".sqlite3", ".db"):
                p = Path(host)
                if p.exists():
                    assets.append(
                        DiscoveryAsset(
                            target_host=str(p),
                            database_type="sqlite",
                            version="3.x",
                            port=0,
                            service_status=ServiceStatus.OPEN,
                            exposure=ExposureScope.INTERNAL,
                            authentication=AuthRequirementStatus.NOT_REQUIRED,
                            risk="Medium",
                            banner=f"SQLite database file ({p.name})",
                        )
                    )
                continue

            target_ports = [explicit_port] if explicit_port else default_ports
            for prt in target_ports:
                probes.append((host, prt, hint_engine))

        with ThreadPoolExecutor(max_workers=max(1, min(self.workers, len(probes) or 1))) as pool:
            futures = {
                pool.submit(_probe_port_protocol, h, p, self.timeout, hint): (h, p, hint)
                for h, p, hint in probes
            }
            for fut in as_completed(futures):
                if self.safety_guard is not None:
                    self.safety_guard.check_active()
                res = fut.result()
                if res is not None and (include_closed or res.service_status == ServiceStatus.OPEN):
                    assets.append(res)

        assets.sort(key=lambda a: (a.target_host, a.port))
        return assets

    @staticmethod
    def to_target_assets(engagement_id: str, discovered: list[DiscoveryAsset]) -> list[TargetAsset]:
        targets: list[TargetAsset] = []
        for asset in discovered:
            if asset.service_status != ServiceStatus.OPEN:
                continue
            targets.append(
                TargetAsset(
                    engagement_id=engagement_id,
                    host=asset.target_host if asset.database_type != "sqlite" else "localhost",
                    port=asset.port,
                    database_type=asset.database_type,
                    instance_name=asset.instance_name,
                    sqlite_path=asset.target_host if asset.database_type == "sqlite" else "",
                    use_tls=asset.tls_required,
                )
            )
        return targets

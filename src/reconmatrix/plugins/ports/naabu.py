"""naabu (ProjectDiscovery) — fast port discovery against every resolved IP.

Reads its input from the IP-address repository (not from dnsx directly) and feeds
addresses over stdin, one per line — the same pattern dnsx/httpx follow.
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Iterator

from reconmatrix.application.plugins.base import Plugin, ScanContext
from reconmatrix.application.plugins.result import Command, RawOutput
from reconmatrix.core.domain.port import Port
from reconmatrix.core.enums import PipelineStage, Protocol, ScanMode

# Top-N ports per mode. AGGRESSIVE widens the sweep significantly. ``None`` means use
# naabu's own default (top 100) without passing an explicit -top-ports flag.
_NAABU_TOP_PORTS: dict[ScanMode, int | None] = {
    ScanMode.FAST: None,  # default: top 100
    ScanMode.NORMAL: None,
    ScanMode.DEEP: 1000,
    ScanMode.AGGRESSIVE: 1000,
}


class NaabuPlugin(Plugin[Port]):
    name = "naabu"
    stage = PipelineStage.PORT_DISCOVERY
    requires_binary = "naabu"
    timeout_seconds = 300
    max_retries = 0

    def skip_reason(self, ctx: ScanContext) -> str:
        return 'no resolved IPs to port-scan (DNS resolution / IP scope produced none)'

    def prepare(self, ctx: ScanContext) -> Command | None:
        ips = ctx.repos.ips.list_all()
        if not ips:
            return None
        stdin_data = "\n".join(ip.address for ip in ips) + "\n"
        mode = ctx.config.scan_mode if ctx.config else ScanMode.NORMAL
        argv = ["naabu", "-silent", "-json"]
        top_ports = _NAABU_TOP_PORTS.get(mode)
        if top_ports is not None:
            argv += ["-top-ports", str(top_ports)]
        if mode is ScanMode.AGGRESSIVE:
            # Service-version detection via naabu's built-in nmap integration. Only in
            # AGGRESSIVE because it meaningfully extends the port sweep's wall-clock.
            argv += ["-sV"]
        # naabu auto-detects piped stdin when neither -host nor -list is given (the
        # same convention dnsx/httpx follow); passing "-list -" makes it treat "-" as
        # a literal filename and fail with "open -: no such file or directory".
        return Command(
            plugin_name=self.name,
            argv=argv,
            stdin_data=stdin_data,
        )

    def parse(self, raw: RawOutput) -> Iterator[Port]:
        if not raw.succeeded:
            return
        with raw.log_path.open() as handle:
            for line in handle:
                line = line.strip()
                if not line:
                    continue
                try:
                    data = json.loads(line)
                except json.JSONDecodeError:
                    continue
                ip_address = data.get("ip") or data.get("host")
                port_number = data.get("port")
                if not ip_address or not port_number:
                    continue
                protocol_str = str(data.get("protocol") or "tcp").lower()
                try:
                    protocol = Protocol(protocol_str)
                except ValueError:
                    protocol = Protocol.TCP
                yield Port(
                    ip_address=ip_address,
                    port_number=int(port_number),
                    protocol=protocol,
                    source_plugin=self.name,
                )

    def report(self, parsed: Iterable[Port], ctx: ScanContext) -> int:
        count = 0
        for port in parsed:
            ip_id = ctx.repos.ips.get_id_by_address(port.ip_address)
            if ip_id is None:
                from reconmatrix.core.domain.host import IPAddress

                ip_id = ctx.repos.ips.upsert(IPAddress(address=port.ip_address))
            ctx.repos.ports.upsert(port, ip_id)
            count += 1
        return count

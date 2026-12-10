"""nmap — service/version/banner detection, run ONLY against ports naabu already found
open (never a blind full-range scan against every IP — that would defeat the point of
running naabu first).

nmap doesn't accept a per-target port list in one invocation, so this plugin overrides
``run()`` to invoke it once per IP (bounded, concurrency-limited) with that IP's exact
open-port list, parsing the ``-oX -`` XML output with the stdlib.
"""

from __future__ import annotations

import xml.etree.ElementTree as ElementTree
from collections.abc import Iterable, Iterator

from reconmatrix.application.plugins.base import Plugin, ScanContext
from reconmatrix.application.plugins.fanout import bounded_fanout
from reconmatrix.application.plugins.result import Command, RawOutput
from reconmatrix.core.domain.service import Service
from reconmatrix.core.enums import PipelineStage, Protocol

_MAX_CONCURRENT_SCANS = 4
_MAX_IPS_PER_SCAN = 50


class NmapPlugin(Plugin[Service]):
    name = "nmap"
    stage = PipelineStage.SERVICE_DETECTION
    requires_binary = "nmap"
    timeout_seconds = 120
    max_retries = 0
    weight = 2  # per-IP fan-out — throttle against lighter plugins

    def skip_reason(self, ctx: ScanContext) -> str:
        return 'no open ports to service-scan (port discovery found none)'

    def prepare(self, ctx: ScanContext) -> Command | None:
        ports_by_ip = ctx.repos.ports.list_open_ports_by_ip()
        if not ports_by_ip:
            return None
        return Command(plugin_name=self.name, argv=["nmap"])  # real work happens in run()

    async def run(self, command: Command, ctx: ScanContext) -> RawOutput:
        all_ports_by_ip = ctx.repos.ports.list_open_ports_by_ip()
        ports_by_ip = dict(list(all_ports_by_ip.items())[:_MAX_IPS_PER_SCAN])
        combined_log = ctx.workspace.raw_log_path(self.name)
        combined_log.parent.mkdir(parents=True, exist_ok=True)

        async def _scan(target: tuple[str, list[int]]) -> tuple[RawOutput, str | None]:
            ip, ports = target
            port_list = ",".join(str(p) for p in ports)
            sub_log = ctx.workspace.raw_log_path(f"{self.name}-{ip.replace(':', '_')}")
            sub_command = Command(
                plugin_name=self.name,
                argv=["nmap", "-Pn", "-sV", "--open", "-p", port_list, "-oX", "-", ip],
            )
            result = await ctx.process_runner.run(
                sub_command, sub_log, self.timeout_seconds, self.max_retries
            )
            text = sub_log.read_text(errors="replace") if result.succeeded else None
            return result, text

        fanout = await bounded_fanout(
            list(ports_by_ip.items()),
            _scan,
            concurrency=_MAX_CONCURRENT_SCANS,
            budget_seconds=ctx.config.fanout_budget_seconds if ctx.config else 0.0,
        )
        outcomes = fanout.results

        line_count = 0
        with combined_log.open("w") as out:
            for _, text in outcomes:
                if not text:
                    continue
                out.write(text)
                out.write("\n<!-- END -->\n")
                line_count += 1

        # Honest aggregate exit code: FAILED only if every per-IP scan failed (see
        # RawOutput.combine) so a wholesale nmap failure isn't checkpointed as SUCCESS.
        combined = RawOutput.combine(
            self.name,
            combined_log,
            [result for result, _ in outcomes],
            line_count=line_count,
            duration_seconds=sum(result.duration_seconds for result, _ in outcomes),
        )
        combined.note = fanout.note("IPs")
        return combined

    def parse(self, raw: RawOutput) -> Iterator[Service]:
        if not raw.log_path.exists():
            return
        text = raw.log_path.read_text(errors="replace")
        for block in text.split("<!-- END -->"):
            block = block.strip()
            if not block:
                continue
            try:
                root = ElementTree.fromstring(block)
            except ElementTree.ParseError:
                continue
            for host_el in root.findall("host"):
                address_el = host_el.find("address")
                if address_el is None:
                    continue
                ip_address = address_el.get("addr", "")
                ports_el = host_el.find("ports")
                if ports_el is None:
                    continue
                for port_el in ports_el.findall("port"):
                    port_number = port_el.get("portid")
                    protocol_str = port_el.get("protocol", "tcp")
                    if not port_number:
                        continue
                    service_el = port_el.find("service")
                    try:
                        protocol = Protocol(protocol_str)
                    except ValueError:
                        protocol = Protocol.TCP
                    yield Service(
                        ip_address=ip_address,
                        port_number=int(port_number),
                        protocol=protocol,
                        service_name=service_el.get("name") if service_el is not None else None,
                        product=service_el.get("product") if service_el is not None else None,
                        version=service_el.get("version") if service_el is not None else None,
                        banner=service_el.get("extrainfo") if service_el is not None else None,
                        source_plugin=self.name,
                    )

    def report(self, parsed: Iterable[Service], ctx: ScanContext) -> int:
        count = 0
        for service in parsed:
            ip_id = ctx.repos.ips.get_id_by_address(service.ip_address)
            if ip_id is None:
                continue
            port_id = ctx.repos.ports.get_id(ip_id, service.port_number, service.protocol)
            if port_id is None:
                continue
            ctx.repos.services.upsert(service, port_id)
            count += 1
        return count

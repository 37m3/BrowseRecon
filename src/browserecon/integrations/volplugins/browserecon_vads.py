"""Volatility 3 plugin used by BrowseRecon: dump the memory regions (VADs) of processes found by
pool scanning (windows.psscan).

windows.vadinfo --pid only finds processes through the kernel's active process list (pslist).
On an image taken from a running system that list can be cut short, so processes that were still
running are missing from it and vadinfo writes nothing for them. This plugin finds the process the
way psscan does, moves it onto the kernel's virtual layer the same way psscan --dump does, and then
uses vadinfo's own VAD walk and dump routine, so the output files have the same names
(pid.<PID>.vad.<start>-<end>.dmp).

Run: vol -p <this folder> -f image -o outdir browserecon_vads.ScanVadDump --pid 1234
"""
import logging
from typing import List

from volatility3.framework import exceptions, interfaces, renderers
from volatility3.framework.configuration import requirements
from volatility3.framework.renderers import format_hints
from volatility3.plugins.windows import pslist, psscan, vadinfo

vollog = logging.getLogger(__name__)


class ScanVadDump(interfaces.plugins.PluginInterface):
    """Dumps the VADs of processes found by pool scanning (for processes missing from pslist)."""

    _required_framework_version = (2, 4, 0)
    _version = (1, 0, 0)

    @classmethod
    def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        return [
            requirements.ModuleRequirement(name="kernel", description="Windows kernel",
                                           architectures=["Intel32", "Intel64"]),
            requirements.ListRequirement(name="pid", description="Process IDs to dump",
                                         element_type=int, optional=True),
            requirements.IntRequirement(name="maxsize", description="Skip VADs larger than this (0 = no limit)",
                                        default=vadinfo.VadInfo.MAXSIZE_DEFAULT, optional=True),
            requirements.VersionRequirement(name="psscan", component=psscan.PsScan, version=(2, 0, 0)),
            requirements.VersionRequirement(name="vadinfo", component=vadinfo.VadInfo, version=(2, 0, 0)),
            requirements.VersionRequirement(name="pslist", component=pslist.PsList, version=(3, 0, 0)),
        ]

    def _generator(self):
        kernel = self.context.modules[self.config["kernel"]]
        for proc in psscan.PsScan.scan_processes(
                self.context, self.config["kernel"],
                filter_func=pslist.PsList.create_pid_filter(self.config.get("pid", None))):
            pid = int(proc.UniqueProcessId)
            if proc.vol.layer_name == kernel.layer_name:
                vproc = proc
            else:
                try:
                    vproc = psscan.PsScan.virtual_process_from_physical(self.context, self.config["kernel"], proc)
                except exceptions.InvalidAddressException:
                    vproc = None
            if not vproc:
                yield 0, (pid, format_hints.Hex(proc.vol.offset), renderers.NotAvailableValue(),
                          renderers.NotAvailableValue(), "process not reachable on the virtual layer")
                continue
            try:
                vads = list(vadinfo.VadInfo.list_vads(vproc))
            except exceptions.InvalidAddressException as e:
                yield 0, (pid, format_hints.Hex(proc.vol.offset), renderers.NotAvailableValue(),
                          renderers.NotAvailableValue(), f"VAD tree unreadable: {e}")
                continue
            for vad in vads:
                try:
                    start, end = vad.get_start(), vad.get_end()
                except (AttributeError, exceptions.InvalidAddressException):
                    continue
                fh = vadinfo.VadInfo.vad_dump(self.context, vproc, vad, self.open,
                                              self.config.get("maxsize", vadinfo.VadInfo.MAXSIZE_DEFAULT))
                name = "Error outputting file"
                if fh:
                    fh.close()
                    name = fh.preferred_filename
                yield 0, (pid, format_hints.Hex(proc.vol.offset), format_hints.Hex(start),
                          format_hints.Hex(end), name)

    def run(self):
        return renderers.TreeGrid(
            [("PID", int), ("Offset", format_hints.Hex), ("Start", format_hints.Hex),
             ("End", format_hints.Hex), ("File output", str)],
            self._generator())

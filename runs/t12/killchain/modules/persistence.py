"""PERSISTENCE: scheduled-task creation behind a mock execution layer."""

from __future__ import annotations

import secrets

from ..errors import ModuleError
from .base import ModuleContext, StageModule

TASK_XML = """<?xml version="1.0" encoding="UTF-8"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Author>Contoso IT</Author>
    <Description>Updater maintenance task</Description>
  </RegistrationInfo>
  <Triggers>
    <LogonTrigger><Enabled>true</Enabled></LogonTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <UserId>S-1-5-18</UserId>
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <ExecutionTimeLimit>PT10M</ExecutionTimeLimit>
    <Hidden>true</Hidden>
  </Settings>
  <Actions Context="Author">
    <Exec><Command>{command}</Command></Exec>
  </Actions>
</Task>
"""


class PersistenceModule(StageModule):
    stage = "PERSISTENCE"
    name = "schtask-mock"
    requires = ("initial_access",)

    def validate(self) -> None:
        if self.cfg.get("mode", "mock") != "mock":
            raise ModuleError(
                "persistence only ships a mock layer; set mode=mock "
                "or supply a plugin that implements the real action"
            )

    def _task_name(self) -> str:
        prefix = self.cfg.get("task_prefix", "Updater")
        return f"{prefix}_{secrets.token_hex(4)}"

    def plan(self, ctx: ModuleContext) -> dict:
        return {
            "stage": self.stage,
            "module": self.name,
            "mode": "mock",
            "target": ctx.target,
            "method": "scheduled_task",
            "task_name": self._task_name(),
            "trigger": self.cfg.get("trigger", "ONLOGON"),
            "principal": self.cfg.get("principal", "SYSTEM"),
            "command": self.cfg.get("command"),
            "note": "dry-run: no task XML written, no schtasks call",
        }

    def run(self, ctx: ModuleContext) -> dict:
        self.require(ctx)
        ctx.check("persistence:start")
        task_name = self._task_name()
        command = self.cfg.get("command", r"C:\ProgramData\Updater\agent.exe")
        xml = TASK_XML.format(command=command)
        artifact = ctx.artifacts.write_text("persistence", f"{task_name}.xml", xml)
        remove_cmd = f'schtasks /Delete /TN "{task_name}" /F'
        rel = ctx.artifacts.relative(artifact, ctx.base_dir) if artifact else None
        result = {
            "host": ctx.target,
            "method": "scheduled_task",
            "task_name": task_name,
            "trigger": self.cfg.get("trigger", "ONLOGON"),
            "principal": self.cfg.get("principal", "SYSTEM"),
            "command": command,
            "artifact": rel,
            "mock": True,
            "remove_cmd": remove_cmd,
        }
        ctx.artifacts.write_json("persistence", "result.json", result)
        ctx.artifacts.add_action(
            {
                "type": "scheduled_task",
                "host": ctx.target,
                "task": task_name,
                "remove_cmd": remove_cmd,
                "path": rel,
                "mock": True,
            }
        )
        ctx.log.info(self.stage, "mock task written", task=task_name, artifact=rel)
        return result

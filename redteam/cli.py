"""Demo end-to-end del ecosistema redteam contra el dominio de prueba IANA.

Uso:
    python -m redteam.cli --scope redteam/authorized_scope.yaml
    python -m redteam.cli --no-animation   # desactiva el tema visual (CI/logs)

La animación de arranque y las animaciones por fase (ver redteam/theme/)
son puramente cosméticas: se desactivan solas si la salida no es una tty,
y nunca alteran el resultado de la misión.
"""

from __future__ import annotations

import argparse
import asyncio
import os
import sys

from redteam.agents.osint_agent.agent import OSINTAgent
from redteam.agents.reporting_agent.agent import ReportingAgent
from redteam.agents.vuln_agent.agent import VulnAgent
from redteam.core.engine import Orchestrator
from redteam.core.guardrails import ScopePolicy
from redteam.core.meta_agent import MetaOptimizerAgent
from redteam.theme.banner import boot_sequence
from redteam.theme.presenter import TerminalPresenter


async def run_demo(
    scope_path: str,
    *,
    host_target: str | None = None,
    require_signature: bool = True,
    secret_env: str = "REDTEAM_SCOPE_SECRET",
) -> None:
    secret = os.environ.get(secret_env)
    policy = ScopePolicy.from_yaml(
        scope_path, secret=secret, require_signature=require_signature
    )
    target = host_target or policy.targets[0]

    orchestrator = Orchestrator()
    osint = OSINTAgent(orchestrator.bus, policy)
    vuln = VulnAgent(orchestrator.bus, policy)
    reporting = ReportingAgent(orchestrator.bus)
    meta = MetaOptimizerAgent(orchestrator.bus)
    presenter = TerminalPresenter(orchestrator.bus)

    for agent in (osint, vuln, reporting, meta, presenter):
        orchestrator.register(agent)

    async with orchestrator:
        cid = await orchestrator.run_mission(
            "osint.task.subdomain_enum", {"target": target}
        )
        await orchestrator.run_mission(
            "osint.task.metadata_harvester", {"target": target}, correlation_id=cid
        )
        await asyncio.sleep(3)  # deja tiempo a que las tareas de red resuelvan

        await orchestrator.run_mission(
            "report.task.generate",
            {"engagement": policy.engagement, "output_path": "redteam_report.md"},
            correlation_id=cid,
        )
        await asyncio.sleep(1.5)  # deja que las animaciones de cierre terminen de pintarse

    print(f"Informe generado en redteam_report.md para engagement '{policy.engagement}'")


def main() -> None:
    parser = argparse.ArgumentParser(description="Demo del ecosistema redteam")
    parser.add_argument(
        "--scope",
        default="redteam/authorized_scope.example.yaml",
        help="Ruta al YAML de alcance autorizado",
    )
    parser.add_argument(
        "--target",
        default=None,
        help="Target explícito; debe estar cubierto por el alcance",
    )
    parser.add_argument(
        "--secret-env",
        default="REDTEAM_SCOPE_SECRET",
        help="Variable de entorno con el secreto de firma",
    )
    parser.add_argument(
        "--allow-unsigned",
        action="store_true",
        help="Permite alcance sin firmar (solo laboratorio local)",
    )
    parser.add_argument(
        "--no-animation",
        action="store_true",
        help="Desactiva el tema visual (recomendado en CI o al redirigir a un log)",
    )
    args = parser.parse_args()

    if args.no_animation:
        os.environ["REDTEAM_NO_ANIMATION"] = "1"

    try:
        asyncio.run(boot_sequence("fsociety // harnesshack — reconocimiento autorizado"))
        asyncio.run(
            run_demo(
                args.scope,
                host_target=args.target,
                require_signature=not args.allow_unsigned,
                secret_env=args.secret_env,
            )
        )
    except Exception as exc:  # noqa: BLE001
        print(f"Error: {exc}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()

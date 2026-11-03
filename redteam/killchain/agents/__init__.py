"""Agentes de la kill chain simulada, uno por fase del ciclo de vida."""

from redteam.killchain.agents.cleanup import ExfiltrationCleanupAgent
from redteam.killchain.agents.delivery import InitialAccessAgent
from redteam.killchain.agents.exploitation import ExploitationAgent
from redteam.killchain.agents.malware import MalwareDevAgent
from redteam.killchain.agents.post_exploit import PostExploitAgent
from redteam.killchain.agents.recon import OSINTScraperAgent
from redteam.killchain.agents.vulnerability import VulnerabilityAgent

__all__ = [
    "ExfiltrationCleanupAgent",
    "ExploitationAgent",
    "InitialAccessAgent",
    "MalwareDevAgent",
    "OSINTScraperAgent",
    "PostExploitAgent",
    "VulnerabilityAgent",
]

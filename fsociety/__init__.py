"""Fsociety security operations platform.

This package is the new, security-first core.  The historical ``redteam``
package remains available as a compatibility layer while the modules here
replace its distributed security controls.

Design constraints enforced by this package:

* authorization is default-deny and happens before every side effect;
* external network access is centralised in a single gateway;
* findings never claim more certainty than their evidence supports;
* every durable operation is recorded and replayable;
* the platform is local-first and works without an LLM or cloud service.
"""

from __future__ import annotations

__version__ = "0.4.0"

__all__ = ["__version__"]

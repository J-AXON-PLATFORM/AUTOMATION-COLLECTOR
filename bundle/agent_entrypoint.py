"""PyInstaller entrypoint for the J-AXON Agent bundle."""

import os
from importlib.resources import files

from jaxon_agent.__main__ import main
from jaxon_agent.contracts import AgentContractValidator


def verify_packaged_contracts() -> None:
    """Exercise the packaged Agent resource through importlib.resources."""
    fixture = (
        files("jaxon_agent")
        .joinpath(
            "contracts",
            "agent",
            "1.0",
            "examples",
            "valid",
            "snapshot.json",
        )
        .read_bytes()
    )
    AgentContractValidator().validate_before_emit(fixture)


if os.environ.get("JAXON_PACKAGING_SMOKE") == "1":
    verify_packaged_contracts()

raise SystemExit(main())

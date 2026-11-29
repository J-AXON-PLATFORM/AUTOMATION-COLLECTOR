"""PyInstaller entrypoint for the J-AXON Discovery Executor bundle."""

import os
from importlib.resources import files

from jaxon_discovery_executor.__main__ import main
from jaxon_discovery_executor.contracts import (
    DiscoveryJobContractValidator,
    DiscoveryResultContractValidator,
)


def verify_packaged_contracts() -> None:
    """Exercise both packaged Discovery resources through importlib.resources."""
    root = files("jaxon_discovery_executor").joinpath(
        "contracts", "discovery", "1.0", "examples", "valid"
    )
    DiscoveryJobContractValidator().validate_after_receive(
        root.joinpath("job-basic.json").read_bytes()
    )
    DiscoveryResultContractValidator().validate_before_emit(
        root.joinpath("result-basic-succeeded.json").read_bytes(),
        "192.0.2.0/24",
    )


if os.environ.get("JAXON_PACKAGING_SMOKE") == "1":
    verify_packaged_contracts()

raise SystemExit(main())

"""The ReDoS check on servers that are slow for other reasons."""

from unittest.mock import patch

import pytest

from checks import redos
from models import MCPServer
from utils.probe import track_probes

ATTACK = "attack"


async def check(normal, attack):
    """Run the check against a server with the given response times, in order."""
    times = {redos._BASELINE_INPUT: iter(normal), ATTACK: iter(attack)}

    async def timed(server, tool, param, value):
        return next(times[value])

    server = MCPServer(
        host="localhost", port=1, active_probing=True, tools=["t"],
        tool_schemas={"t": {"properties": {"v": {"type": "string", "pattern": "([a-z]+)+$"}}}},
    )
    with (
        patch.object(redos, "_timed_call", timed),
        patch.object(redos, "_worst_case_input", lambda pattern: ATTACK),
        track_probes() as log,
    ):
        return await redos.check_redos(server), log


@pytest.mark.parametrize("normal", [[0.01], [7.0, 0.01], [7.0, 7.0, 0.01]])
async def test_busy_server_does_not_hide_the_delay(normal):
    finding, _ = await check(normal, attack=[6.0, 5.0])
    assert finding.id == "MCP-DOS-002"


async def test_one_slow_answer_is_not_a_finding():
    finding, log = await check([0.01], attack=[6.0, 0.02])
    assert finding is None and not log.skip_reason


async def test_a_server_that_is_always_slow_is_not_judged():
    finding, log = await check([7.0, 7.0, 7.0], attack=[])
    assert finding is None and log.incomplete

"""Bounded request contract for the isolated facial terminal."""

from threading import Event
from uuid import UUID

from anyio import create_task_group
from pydantic import BaseModel, ConfigDict
from starlette.concurrency import run_in_threadpool


class FacialTerminalRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    request_id: UUID

    @classmethod
    async def read(cls, request):
        body = bytearray()
        async for chunk in request.stream():
            if len(body) + len(chunk) > 128:
                raise ValueError("Invalid facial terminal request")
            body.extend(chunk)
        value = cls.model_validate_json(body)
        if value.request_id.version != 4:
            raise ValueError("Invalid facial terminal request")
        return value.request_id


async def while_connected(request, operation, *, interrupt=None):
    """Signal a disconnect and wait for the bounded operation to clean up."""
    cancel = Event()

    async def monitor():
        while (await request.receive())["type"] != "http.disconnect":
            pass
        cancel.set()
        if interrupt is not None:
            interrupt()

    async with create_task_group() as group:
        group.start_soon(monitor)
        try:
            return await run_in_threadpool(operation, cancel)
        finally:
            group.cancel_scope.cancel()

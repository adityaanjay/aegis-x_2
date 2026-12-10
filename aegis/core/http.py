"""HTTP client: concurrency limits, adaptive throttling, retries, logging.

Every request passes through ScopeEnforcer. A custom httpx transport can be
injected for tests (deterministic, offline).
"""
from __future__ import annotations

import asyncio
import time
from typing import Any, Optional

import httpx

from .models import HTTPRequestRecord, HTTPResponseRecord, ScanConfig
from .scope import ScopeEnforcer, ScopeViolation

RETRYABLE_STATUS = {502, 503, 504}


class HttpClient:
    def __init__(
        self,
        config: ScanConfig,
        scope: ScopeEnforcer,
        transport: Optional[httpx.AsyncBaseTransport] = None,
    ):
        self.config = config
        self.scope = scope
        self._sem = asyncio.Semaphore(max(1, config.concurrency))
        self._min_interval = 1.0 / max(config.rate_limit_rps, 0.1)
        self._last_send = 0.0
        self._lock = asyncio.Lock()
        self.log: list[tuple[HTTPRequestRecord, HTTPResponseRecord]] = []
        self.errors: list[str] = []
        self._client = httpx.AsyncClient(
            transport=transport,
            follow_redirects=config.follow_redirects,
            timeout=config.timeout_seconds,
            headers={"User-Agent": config.user_agent},
        )

    async def aclose(self) -> None:
        await self._client.aclose()

    async def _throttle(self) -> None:
        async with self._lock:
            now = time.monotonic()
            wait = self._min_interval - (now - self._last_send)
            if wait > 0:
                await asyncio.sleep(wait)
            self._last_send = time.monotonic()

    async def request(
        self,
        method: str,
        url: str,
        *,
        headers: Optional[dict[str, str]] = None,
        content: Optional[str] = None,
        max_body: int = 2_000_000,
        allow_redirects: Optional[bool] = None,
    ) -> HTTPResponseRecord:
        """Perform a scoped request. Returns a record; network errors yield an
        empty record with status 0 instead of raising (crawler keeps going)."""
        self.scope.enforce(url)
        method = method.upper()
        req = HTTPRequestRecord(method=method, url=url, headers=headers or {}, body=content)
        attempts = 0
        last_error = ""
        follow = self.config.follow_redirects if allow_redirects is None else allow_redirects
        while attempts <= self.config.retries:
            attempts += 1
            await self._throttle()
            started = time.monotonic()
            try:
                async with self._sem:
                    resp = await self._client.request(
                        method,
                        url,
                        headers=headers,
                        content=content.encode("utf-8") if isinstance(content, str) else content,
                        follow_redirects=follow,
                    )
                elapsed = (time.monotonic() - started) * 1000.0
                body = resp.text[:max_body]
                record = HTTPResponseRecord(
                    status=resp.status_code,
                    headers={k.lower(): v for k, v in resp.headers.items()},
                    body=body,
                    elapsed_ms=round(elapsed, 2),
                    redirects=[str(h.url) for h in resp.history],
                )
                self.log.append((req, record))
                if resp.status_code in RETRYABLE_STATUS and attempts <= self.config.retries:
                    await asyncio.sleep(min(0.5 * (2 ** (attempts - 1)), 2))
                    continue
                return record
            except httpx.TimeoutException as exc:
                last_error = f"timeout: {exc.__class__.__name__}"
            except httpx.HTTPError as exc:
                last_error = f"{exc.__class__.__name__}: {exc}"
            except ScopeViolation:
                raise
            if attempts <= self.config.retries:
                await asyncio.sleep(min(0.5 * (2 ** (attempts - 1)), 2))
        self.errors.append(f"{method} {url} failed after {attempts} attempts: {last_error}")
        record = HTTPResponseRecord(status=0, body="")
        self.log.append((req, record))
        return record

    async def get(self, url: str, **kwargs: Any) -> HTTPResponseRecord:
        return await self.request("GET", url, **kwargs)

    async def head(self, url: str, **kwargs: Any) -> HTTPResponseRecord:
        return await self.request("HEAD", url, **kwargs)

    @property
    def requests_sent(self) -> int:
        return self.scope.requests_used

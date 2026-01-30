"""
SSE (Server-Sent Events) streaming addon for mitmproxy.

Intercepts text/event-stream responses and logs parsed SSE events with timing information.
Useful for debugging AI streaming APIs, chat applications, and real-time data feeds.

Usage:
    mitmproxy -s sse.py
    mitmdump -s sse.py

Output Format:
    ▶ SSE stream started: https://api.example.com/chat/stream
    Δ   523.4ms │ Σ    523.4ms
        data: {"type":"text-delta","delta":"Hello"}
    Δ     0.1ms │ Σ    523.5ms
        data: {"type":"text-delta","delta":" world"}
    ■ SSE stream ended: 2 events in 523.5ms

Timing:
    Δ (delta)   Time since previous chunk arrived from server
    Σ (total)   Time since stream started (response headers received)

    Times are captured when mitmproxy hands us each complete chunk, reflecting server send cadence + network latency.

SSE Fields Logged:
    event       Event type (e.g., 'message', 'error')
    id          Event ID for reconnection
    retry       Reconnection delay in milliseconds
    data        Event payload (JSON, text, etc.)

Handles:
    - Multiple concurrent SSE streams (per-flow state)
    - Both LF and CRLF line endings
    - Multi-line data fields
    - Keep-alive comments
"""

import logging
import time
from dataclasses import dataclass
from typing import Callable

from mitmproxy import http

# Metadata keys for per-flow state
_META_BUF = "sse_buf"
_META_START_MONO = "sse_start_mono"
_META_LAST_MONO = "sse_last_mono"
_META_EVENT_COUNT = "sse_event_count"
_META_IS_SSE = "sse_is_sse"


@dataclass
class SseEvent:
    """Parsed SSE event structure."""

    event: str | None = None
    id: str | None = None
    retry: int | None = None
    data: str = ""
    comments: list[str] | None = None

    def is_empty(self) -> bool:
        """Check if event has no meaningful content."""
        return not (self.data or self.event or self.id or self.retry is not None)


class SseEvents:
    """
    Mitmproxy addon that intercepts and logs SSE streams.

    Parses SSE events according to the spec and logs them with:
    - Delta from last event
    - Delta from stream start
    - Event type, id, retry, and data
    """

    def responseheaders(self, flow: http.HTTPFlow) -> None:
        """Hook: called when response headers are received."""
        if not self._is_sse_response(flow):
            return

        now_mono = time.perf_counter()

        # Initialize per-flow state
        flow.metadata[_META_IS_SSE] = True
        flow.metadata[_META_BUF] = b""
        flow.metadata[_META_START_MONO] = now_mono
        flow.metadata[_META_LAST_MONO] = now_mono
        flow.metadata[_META_EVENT_COUNT] = 0

        logging.info(f"▶ SSE stream started: {flow.request.url}")

        flow.response.stream = self._create_stream_callback(flow)

    def response(self, flow: http.HTTPFlow) -> None:
        """Hook: called when response is complete."""
        if not flow.metadata.get(_META_IS_SSE):
            return

        start_mono = flow.metadata.get(_META_START_MONO)
        event_count = flow.metadata.get(_META_EVENT_COUNT, 0)

        if start_mono is not None:
            duration_ms = (time.perf_counter() - start_mono) * 1000
            logging.info(f"■ SSE stream ended: {event_count} events in {duration_ms:.1f}ms")
        else:
            logging.info(f"■ SSE stream ended: {event_count} events")

    @staticmethod
    def _is_sse_response(flow: http.HTTPFlow) -> bool:
        """Check if response is an SSE stream."""
        if not flow.response:
            return False
        content_type = flow.response.headers.get("content-type", "")
        return "text/event-stream" in content_type

    def _create_stream_callback(self, flow: http.HTTPFlow) -> Callable[[bytes], bytes]:
        """Create the streaming callback for this flow."""

        def callback(chunk: bytes) -> bytes:
            return self._on_chunk(flow, chunk)

        return callback

    # --- SSE Parsing ---

    @staticmethod
    def _split_events(buf: bytes) -> tuple[list[bytes], bytes]:
        """
        Split buffer by SSE event delimiter (blank line).

        Handles both LF (\\n\\n) and CRLF (\\r\\n\\r\\n) line endings.
        Returns (complete_events, remaining_buffer).
        """
        events = []
        while True:
            idx_lf = buf.find(b"\n\n")
            idx_crlf = buf.find(b"\r\n\r\n")

            # No delimiter found
            if idx_lf == -1 and idx_crlf == -1:
                break

            # Find earliest delimiter
            if idx_crlf != -1 and (idx_lf == -1 or idx_crlf < idx_lf):
                idx, delim_len = idx_crlf, 4
            else:
                idx, delim_len = idx_lf, 2

            events.append(buf[:idx])
            buf = buf[idx + delim_len :]

        return events, buf

    @staticmethod
    def _parse_event(event_bytes: bytes) -> SseEvent:
        """
        Parse a single SSE event block.

        Implements SSE spec rules:
        - event/id/retry: last occurrence wins
        - data: multiple lines joined with '\\n'
        - Lines starting with ':' are comments
        - Field format: "field: value" (leading space in value is trimmed)
        """
        text = event_bytes.decode("utf-8", errors="replace")
        text = text.replace("\r\n", "\n").replace("\r", "\n")

        event_type = None
        event_id = None
        retry = None
        data_lines: list[str] = []
        comments: list[str] = []

        for line in text.split("\n"):
            if not line:
                continue

            # Comment line
            if line.startswith(":"):
                comments.append(line[1:])
                continue

            # Parse field: value
            if ":" in line:
                field, value = line.split(":", 1)
                value = value.removeprefix(" ")
            else:
                field, value = line, ""

            field = field.strip()

            if field == "event":
                event_type = value
            elif field == "id":
                event_id = value
            elif field == "retry":
                try:
                    retry = int(value)
                except ValueError:
                    pass  # Ignore invalid retry per SSE spec
            elif field == "data":
                data_lines.append(value)
            # Unknown fields are ignored per SSE spec

        return SseEvent(
            event=event_type,
            id=event_id,
            retry=retry,
            data="\n".join(data_lines),
            comments=comments if comments else None,
        )

    # --- Stream Processing ---

    def _on_chunk(self, flow: http.HTTPFlow, chunk: bytes) -> bytes:
        """Process incoming chunk, extract and log complete SSE events."""
        chunk_time = time.perf_counter()  # Capture arrival time

        try:
            buf = flow.metadata.get(_META_BUF, b"") + chunk
            events, buf = self._split_events(buf)
            flow.metadata[_META_BUF] = buf

            for event_bytes in events:
                if not event_bytes.strip():
                    continue  # Skip keep-alive (empty) events

                event = self._parse_event(event_bytes)
                if event.is_empty():
                    continue

                flow.metadata[_META_EVENT_COUNT] = flow.metadata.get(_META_EVENT_COUNT, 0) + 1
                self._log_event(flow, event, chunk_time)

        except Exception as e:
            logging.warning(f"SSE parse error: {e!r}")

        return chunk

    def _log_event(self, flow: http.HTTPFlow, event: SseEvent, event_time: float) -> None:
        """Log a parsed SSE event with timing information."""
        last_mono = flow.metadata.get(_META_LAST_MONO, event_time)
        start_mono = flow.metadata.get(_META_START_MONO, event_time)

        delta_last_ms = (event_time - last_mono) * 1000
        delta_start_ms = (event_time - start_mono) * 1000

        flow.metadata[_META_LAST_MONO] = event_time

        # Build log message with symbols: Δ = delta, Σ = total
        parts = [f"Δ {delta_last_ms:7.1f}ms", f"Σ {delta_start_ms:8.1f}ms"]

        if event.event is not None:
            parts.append(f"event={event.event!r}")
        if event.id is not None:
            parts.append(f"id={event.id!r}")
        if event.retry is not None:
            parts.append(f"retry={event.retry}ms")

        header = " │ ".join(parts)

        if event.data:
            logging.info(f"{header}\n    data: {event.data}")
        elif event.comments:
            logging.info(f"{header}\n    comments: {event.comments}")
        else:
            logging.info(header)


addons = [SseEvents()]

"""Loopback-only HTTP/3 carrier for the experimental native anchor probe.

This server is a test harness, not a Love anchor. The outer TLS certificate
is generated for this run and pinned by the test page. The subprocess runs
the real LP-20 inner TLS and composite binding checks.
"""
import argparse
import asyncio
import datetime
import ipaddress
from pathlib import Path

from aioquic.asyncio import QuicConnectionProtocol, serve
from aioquic.h3.connection import H3_ALPN, H3Connection
from aioquic.h3.events import HeadersReceived, WebTransportStreamDataReceived
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.events import ConnectionTerminated, ProtocolNegotiated
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID


class ProbeProtocol(QuicConnectionProtocol):
    def __init__(self, *args, anchor, **kwargs):
        super().__init__(*args, **kwargs)
        self.anchor = anchor
        self.http = None
        self.session = None
        self.stream = None
        self.worker = None
        self.queue = asyncio.Queue(maxsize=32)

    def quic_event_received(self, event):
        if isinstance(event, ProtocolNegotiated):
            self.http = H3Connection(self._quic, enable_webtransport=True)
        if isinstance(event, ConnectionTerminated):
            if self.worker and not self.worker.done():
                self.worker.cancel()
            return
        if self.http is None:
            return
        for http_event in self.http.handle_event(event):
            if isinstance(http_event, HeadersReceived):
                headers = dict(http_event.headers)
                if self.session is None and (
                    headers.get(b":method") == b"CONNECT"
                    and headers.get(b":protocol") == b"webtransport"
                    and headers.get(b":path") == b"/love/1"
                    and headers.get(b"origin") == b"http://127.0.0.1:18765"
                ):
                    self.session = http_event.stream_id
                    self.http.send_headers(self.session, [(b":status", b"200")])
                    print("WebTransport session accepted", flush=True)
                else:
                    self.http.send_headers(
                        http_event.stream_id, [(b":status", b"403")], end_stream=True
                    )
                self.transmit()
            elif isinstance(http_event, WebTransportStreamDataReceived):
                if (
                    http_event.session_id != self.session
                    or http_event.stream_id % 4 != 0
                    or (self.stream is not None and self.stream != http_event.stream_id)
                ):
                    self.close(error_code=1, reason_phrase="unexpected probe stream")
                    return
                if self.stream is None:
                    self.stream = http_event.stream_id
                    self.worker = asyncio.create_task(self.bridge(self.stream))
                try:
                    self.queue.put_nowait((http_event.data, http_event.stream_ended))
                except asyncio.QueueFull:
                    self.close(error_code=1, reason_phrase="probe queue full")

    async def bridge(self, stream_id):
        anchor = await asyncio.create_subprocess_exec(
            self.anchor,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )

        async def inbound():
            while True:
                data, end = await self.queue.get()
                if data:
                    anchor.stdin.write(data)
                    await anchor.stdin.drain()
                if end:
                    anchor.stdin.close()
                    return

        async def outbound():
            while data := await anchor.stdout.read(4096):
                self._quic.send_stream_data(stream_id, data)
                self.transmit()
            self._quic.send_stream_data(stream_id, b"", end_stream=True)
            self.transmit()

        tasks = [asyncio.create_task(inbound()), asyncio.create_task(outbound())]
        try:
            async with asyncio.timeout(30):
                await asyncio.gather(*tasks)
                error = await anchor.stderr.read()
                result = await anchor.wait()
                if result != 0 or b"anchor authenticated and exchanged payload" not in error:
                    raise RuntimeError(f"native probe exited {result}")
                print("PASS native anchor authenticated over WebTransport", flush=True)
        except (Exception, asyncio.CancelledError) as error:
            print(f"WebTransport probe stopped: {type(error).__name__}", flush=True)
            self.close(error_code=1, reason_phrase="probe failed")
        finally:
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            if anchor.returncode is None:
                anchor.kill()
                await anchor.wait()


async def run(anchor, pin_file):
    configuration = QuicConfiguration(
        is_client=False,
        alpn_protocols=H3_ALPN,
        max_datagram_frame_size=65536,
        max_data=65536,
        max_stream_data=32768,
        idle_timeout=45,
    )
    now = datetime.datetime.now(datetime.timezone.utc)
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "LP-20 loopback probe")])
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=1))
        .not_valid_after(now + datetime.timedelta(days=2))
        .add_extension(
            x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    configuration.certificate = certificate
    configuration.private_key = key
    server = await serve(
        "127.0.0.1",
        18443,
        configuration=configuration,
        create_protocol=lambda *args, **kwargs: ProbeProtocol(*args, anchor=anchor, **kwargs),
    )
    pin_file.write_text(certificate.fingerprint(hashes.SHA256()).hex() + "\n")
    print("WebTransport probe ready on UDP loopback 18443", flush=True)
    try:
        await asyncio.Future()
    finally:
        server.close()
        pin_file.unlink(missing_ok=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--anchor", required=True, type=Path)
    parser.add_argument("--pin-file", required=True, type=Path)
    args = parser.parse_args()
    asyncio.run(run(str(args.anchor.resolve(strict=True)), args.pin_file))

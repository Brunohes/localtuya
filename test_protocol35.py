"""Exercise protocol 3.5 with an independent loopback peer and synthetic keys."""
import asyncio
import hmac
import importlib.util
import json
import os
import struct
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

spec = importlib.util.spec_from_file_location(
    "pytuya", Path(__file__).resolve().parents[1] / "custom_components/localtuya/pytuya/__init__.py"
)
tuya = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tuya)

KEY = b"example-test-key"
HEADER = struct.Struct(">IHIII")


def response(key, sequence, command, data):
    iv = os.urandom(12)
    header = HEADER.pack(0x6699, 0, sequence, command, len(data) + 28)
    return header + iv + AESGCM(key).encrypt(iv, data, header[4:]) + bytes.fromhex("00009966")


class Protocol35Test(unittest.IsolatedAsyncioTestCase):
    def test_bad_tag(self):
        packet = bytearray(response(KEY, 1, 8, b"{}"))
        packet[-5] ^= 1
        with self.assertRaises(tuya.DecodeError):
            tuya.unpack_gcm(bytes(packet), KEY)

    async def test_lamp(self):
        finished = asyncio.get_running_loop().create_future()

        async def peer(reader, writer):
            key = KEY

            async def receive(command):
                header = await reader.readexactly(18)
                prefix, _, seq, cmd, length = HEADER.unpack(header)
                self.assertEqual((prefix, cmd), (0x6699, command))
                body = await reader.readexactly(length)
                self.assertEqual(await reader.readexactly(4), bytes.fromhex("00009966"))
                return seq, AESGCM(key).decrypt(body[:12], body[12:], header[4:])

            try:
                seq, client_nonce = await receive(3)
                remote_nonce = bytes(range(16))
                challenge = remote_nonce + hmac.digest(KEY, client_nonce, "sha256")
                packet = response(KEY, seq, 4, bytes(4) + challenge)
                writer.write(packet[:21])
                await asyncio.sleep(0.01)
                writer.write(packet[21:])
                _, proof = await receive(5)
                self.assertEqual(proof, hmac.digest(KEY, remote_nonce, "sha256"))
                mixed = bytes(a ^ b for a, b in zip(client_nonce, remote_nonce))
                key = AESGCM(KEY).encrypt(client_nonce[:12], mixed, None)[:16]
                seq, _ = await receive(16)
                writer.write(response(key, seq, 16, bytes(4) + b'{"data":{"dps":{"20":false}}}'))
                _, control = await receive(13)
                self.assertEqual(control[:15], b"3.5" + bytes(12))
                self.assertEqual(json.loads(control[15:])["data"]["dps"], {"20": True})
                writer.write(response(key, 0, 13, bytes(4)))
                finished.set_result(True)
            except Exception as exc:
                finished.set_exception(exc)
            finally:
                writer.close()

        async with await asyncio.start_server(peer, "127.0.0.1", 0) as server:
            device = await tuya.connect("127.0.0.1", "test", KEY.decode(), 3.5, False,
                                        port=server.sockets[0].getsockname()[1])
            try:
                self.assertEqual(await device.detect_available_dps(), {"20": False})
                await device.set_dp(True, 20)
                await asyncio.wait_for(finished, 2)
            finally:
                await device.close()

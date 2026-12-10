import base64
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
import zlib

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import numpy as np
import zxingcpp

import qr_receiver as qr


def plain_frames(name, data, chunk=96):
    sha = hashlib.sha256(data).digest()
    fid = struct.unpack_from('>I', sha)[0]
    total = max(1, (len(data) + chunk - 1) // chunk)
    name = name.encode()
    meta = struct.pack('>BIIHQ32sH', qr.T_META, fid, total, chunk, len(data), sha, len(name)) + name
    yield meta + struct.pack('>I', zlib.crc32(meta))
    for i in range(total):
        payload = data[i * chunk:(i + 1) * chunk]
        yield struct.pack('>BIIIHI', qr.T_DATA, fid, i, total, chunk, zlib.crc32(payload)) + payload


def decode(packed):
    n, pixels, expected = packed
    blocks = np.frombuffer(base64.b64decode(pixels), dtype=np.uint8).reshape(n, n)
    image = np.pad(255 * (1 - blocks), 4, constant_values=255)
    image = np.repeat(np.repeat(image, 4, axis=0), 4, axis=1)
    (hit,) = zxingcpp.read_barcodes(image, formats=zxingcpp.BarcodeFormat.QRCode)
    assert hit.bytes == base64.b64decode(expected)
    return hit.bytes


def wait_for_check(transfer):
    until = time.monotonic() + 5
    while transfer.verifying and time.monotonic() < until:
        time.sleep(0.01)
    if transfer.verifying:
        raise AssertionError('File verification did not finish')


class TransferTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        generator = Path(__file__).with_name('sender-fixtures.cjs')
        cls.fixtures = json.loads(subprocess.check_output(['node', str(generator)]))

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        self.rx = qr.Receiver(folder.name)
        self.addCleanup(self.close_receiver)

    def close_receiver(self):
        for transfer in self.rx.transfers.values():
            wait_for_check(transfer)
        self.rx.close()

    def feed(self, *frames):
        for raw in frames:
            self.rx.handle(raw, time.time())
        return self.rx.current

    def assert_completed(self, transfer, data):
        wait_for_check(transfer)
        self.assertTrue(transfer.done, transfer.status)
        self.assertEqual(Path(transfer.final_path).read_bytes(), data)

    def test_plain_resume_and_missing_completed_file(self):
        data = bytes(range(225))
        meta, first, second, last = plain_frames('plain.bin', data)
        transfer = self.feed(meta, last, first, first)
        self.assertEqual(transfer.missing_str(), '2')
        self.assertEqual(transfer.dups, 1)
        self.rx.close()
        self.rx = qr.Receiver(self.folder)
        transfer = self.feed(meta, second)
        self.assert_completed(transfer, data)
        Path(transfer.final_path).rename(self.folder / 'moved.bin')
        self.rx.close()
        self.rx = qr.Receiver(self.folder)
        self.assert_completed(self.feed(meta, first, second, last), data)

    def test_v2_resume_via_actual_qr_and_empty_file(self):
        for case in ('v2', 'empty'):
            with self.subTest(case=case):
                self.rx.set_password(None)
                fixture = self.fixtures[case]
                expected = base64.b64decode(fixture['bytes'])
                meta = decode(fixture['meta'])
                data = list(map(decode, fixture['data']))
                if case == 'v2':
                    self.feed(meta, data[1])
                    self.rx.close()
                    self.rx = qr.Receiver(self.folder)
                    self.assertEqual(self.feed(meta).missing_str(), '1, 3')
                transfer = self.feed(meta, *data)
                self.rx.set_password('wrong')
                self.assertTrue(transfer.pw_bad)
                self.rx.set_password(self.fixtures['password'])
                self.assert_completed(transfer, expected)

    def test_legacy_encryption_receives(self):
        data, name, password, chunk = b'legacy file', b'legacy.bin', b'synthetic legacy', 96
        sha = hashlib.sha256(data).digest()
        salt = hashlib.sha256(b'qr-transfer salt v1' + sha + password).digest()[:16]
        key = hashlib.pbkdf2_hmac('sha256', password, salt, qr.KDF_ITER, 32)
        fid = struct.unpack_from('>I', hashlib.sha256(b'qr-transfer fid v1' + key).digest())[0]
        aes = AESGCM(key)
        meta_header = struct.pack('>BIIHQ16sI', qr.T_EMETA, fid, 1, chunk, len(data), salt, qr.KDF_ITER)
        meta_secret = aes.encrypt(qr.META_NONCE, sha + struct.pack('>H', len(name)) + name, meta_header)
        meta = meta_header + struct.pack('>H', len(meta_secret)) + meta_secret
        data_header = struct.pack('>BIIIH', qr.T_EDATA, fid, 0, 1, chunk)
        payload = aes.encrypt(bytes(12), data, data_header)
        transfer = self.feed(meta + struct.pack('>I', zlib.crc32(meta)), data_header + struct.pack('>I', zlib.crc32(payload)) + payload)
        self.rx.set_password(password.decode())
        self.assert_completed(transfer, data)

    def test_publication_failure_cleans_plaintext_and_allows_retry(self):
        fixture = self.fixtures['v2']
        transfer = self.feed(decode(fixture['meta']), *map(decode, fixture['data']))
        with patch.object(qr, 'publish_file', side_effect=PermissionError('simulated publication failure')):
            self.rx.set_password(self.fixtures['password'])
            wait_for_check(transfer)
        self.assertFalse(transfer.done)
        self.assertTrue(transfer.check_failed)
        self.assertFalse(Path(transfer.dec_path).exists())
        self.assertTrue(Path(transfer.part_path).is_file())
        transfer.retry_check()
        self.assert_completed(transfer, base64.b64decode(fixture['bytes']))

    def test_corrupted_encrypted_part_can_be_sent_again(self):
        fixture = self.fixtures['v2']
        meta = decode(fixture['meta'])
        first, second, last = map(decode, fixture['data'])
        transfer = self.feed(meta, first, last)
        self.rx.close()
        with Path(transfer.part_path).open('r+b') as part:
            original = part.read(1)
            part.seek(0)
            part.write(bytes([original[0] ^ 1]))
        self.rx = qr.Receiver(self.folder)
        transfer = self.feed(meta, second)
        self.rx.set_password(self.fixtures['password'])
        wait_for_check(transfer)
        self.assertEqual(transfer.missing_str(), '1')
        self.assertFalse(Path(transfer.dec_path).exists())
        self.assert_completed(self.feed(first), base64.b64decode(fixture['bytes']))

    def test_simultaneous_finalization_keeps_existing_and_both_results(self):
        (self.folder / 'same.bin').write_bytes(b'existing')
        ready = threading.Barrier(2)
        publish = qr.publish_file

        def together(*args):
            ready.wait(timeout=3)
            return publish(*args)

        with patch.object(qr, 'publish_file', side_effect=together):
            a = self.feed(*plain_frames('same.bin', b'first'))
            b = self.feed(*plain_frames('same.bin', b'second'))
            self.assert_completed(a, b'first')
            self.assert_completed(b, b'second')
        self.assertEqual((self.folder / 'same.bin').read_bytes(), b'existing')
        self.assertNotEqual(a.final_path, b.final_path)

    def test_checksum_failure_persists_and_full_replay_recovers(self):
        data = bytes(range(225))
        meta, first, second, last = plain_frames('plain.bin', data)
        transfer = self.feed(meta, first, last)
        part = Path(transfer.part_path)
        self.rx.close()
        with part.open('r+b') as saved:
            saved.write(b'\xff')
        self.rx = qr.Receiver(self.folder)
        transfer = self.feed(meta, second)
        wait_for_check(transfer)
        self.assertTrue(transfer.needs_reset)
        self.rx.close()
        self.rx = qr.Receiver(self.folder)
        transfer = self.feed(meta)
        self.assertTrue(transfer.needs_reset)
        transfer.reset()
        self.assert_completed(self.feed(meta, first, second, last), data)

    def test_calibration_marker_counts_missing_tail(self):
        self.feed(*map(base64.b64decode, self.fixtures['calibrated']))
        self.assertEqual(self.rx.calib.summary()[:4], (7, 0, 7, 10))
        self.feed(base64.b64decode(self.fixtures['end']))
        self.assertEqual(self.rx.calib.summary()[:4], (7, 3, 10, 10))
        self.assertTrue(self.rx.calib.summary()[-1])

    def test_layout_accepts_large_files_and_rejects_inconsistent_sizes(self):
        size = 1_500_000_000
        chunk = 1703
        total = (size + chunk - 1) // chunk
        self.assertTrue(qr.valid_layout(total, chunk, size))
        self.assertFalse(qr.valid_layout(total + 1, chunk, size))
        self.assertFalse(qr.valid_layout(1, 0, size))
        self.assertFalse(qr.valid_layout(qr.MAX_PARTS + 1, chunk))


if __name__ == '__main__':
    unittest.main()

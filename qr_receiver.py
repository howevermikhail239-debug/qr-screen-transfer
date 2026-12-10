#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""QR-приёмник для qr-sender.html.

Читает выбранную область экрана, распознаёт QR-коды, собирает файл по частям
и сверяет SHA-256. Части пишутся сразу на диск по своему смещению, в памяти
хранится карта принятых частей. Состояние приёма сохраняется:
приёмник можно перезапустить и продолжить.

Установка:  pip install mss zxing-cpp numpy
Запуск:     python qr_receiver.py [--out ПАПКА] [--workers 3]
"""
import argparse
import base64
import ctypes
import hashlib
import json
import multiprocessing as mp
import os
import queue
import re
import shutil
import struct
import sys
import threading
import time
import zlib
from collections import deque

T_DATA, T_META, T_CALIB = 0xA1, 0xA2, 0xA3
T_EMETA, T_EDATA = 0xA4, 0xA5          # зашифрованная передача (AES-256-GCM), см. qr-sender.html
T_EMETA_V2, T_EDATA_V2, T_CALIB_END = 0xA6, 0xA7, 0xA8
DATA_HDR = 19
TAG = 16
EMETA_MIN = 41 + 32 + 2 + TAG + 4
META_NONCE = b'\xff' * 12
KDF_ITER = 600_000
MAX_PARTS = 32_000_000
MAX_CHUNK = 2934  # ёмкость QR v40-L в байтовом режиме за вычетом заголовка
MAX_FILE_SIZE = 64 << 30
MAX_TRANSFERS = 32
MAX_BITMAP_BYTES = 64 << 20
MAX_CALIB_CODES = 2_000_000
APP_DIR = os.path.dirname(os.path.abspath(__file__))
DEFAULT_OUT = os.path.join(APP_DIR, 'received')
IDLE_SEC = 3.0      # столько секунд без кодов передачи — считаем, что показ закончился


def set_dpi_aware():
    """Координаты окна и снимков экрана — в физических пикселях."""
    if sys.platform != 'win32':
        return
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(2)
    except Exception:
        try:
            ctypes.windll.user32.SetProcessDPIAware()
        except Exception:
            pass


def exclude_from_capture(widget):
    """Убрать окно из снимков экрана (Windows 10 2004+): на мониторе оно видно, а в снимке вместо него — то, что под ним.
    Так окно приёмника может лежать поверх видео и не закрывать коды. True — получилось."""
    if sys.platform != 'win32':
        return False
    try:
        u = ctypes.windll.user32
        hwnd = u.GetAncestor(widget.winfo_id(), 2)   # GA_ROOT — окно верхнего уровня
        return bool(u.SetWindowDisplayAffinity(hwnd, 0x11))   # WDA_EXCLUDEFROMCAPTURE
    except Exception:
        return False


def window_rect(widget):
    """Прямоугольник окна верхнего уровня в физических пикселях: (left, top, right, bottom)."""
    import ctypes.wintypes as wt
    r = wt.RECT()
    hwnd = ctypes.windll.user32.GetAncestor(widget.winfo_id(), 2)
    ctypes.windll.user32.GetWindowRect(hwnd, ctypes.byref(r))
    return r.left, r.top, r.right, r.bottom


def new_mss():
    import mss
    return getattr(mss, 'MSS', None)() if hasattr(mss, 'MSS') else mss.mss()


def fmt_bytes(n):
    for unit, k in (('ГБ', 1 << 30), ('МБ', 1 << 20), ('КБ', 1 << 10)):
        if n >= k:
            return f'{n / k:.2f} {unit}'
    return f'{n} Б'


# ---------------------------------------------------------------- протокол

def valid_layout(total, chunk, size=None):
    if (not 1 <= total <= MAX_PARTS or not 1 <= chunk <= MAX_CHUNK
            or (total - 1) * chunk >= MAX_FILE_SIZE):
        return False
    return size is None or (0 <= size <= MAX_FILE_SIZE and total == max(1, (size + chunk - 1) // chunk))


def parse_frame(b):
    """Разбирает содержимое одного QR. Возвращает dict или None (чужой/битый код)."""
    if not b:
        return None
    t = b[0]
    if t in (T_DATA, T_EDATA, T_EDATA_V2) and len(b) >= DATA_HDR:
        enc = {T_DATA: 0, T_EDATA: 1, T_EDATA_V2: 2}[t]
        fid, idx, total, chunk, crc = struct.unpack_from('>IIIHI', b, 1)
        payload = b[DATA_HDR:]
        extra = TAG if enc else 0
        if (not valid_layout(total, chunk) or idx >= total or not extra <= len(payload) <= chunk + extra
                or (len(payload) == extra and total != 1) or (idx < total - 1 and len(payload) != chunk + extra)
                or zlib.crc32(payload) & 0xFFFFFFFF != crc):
            return {'type': 'bad'}
        return {'type': 'data', 'enc': enc, 'fid': fid, 'idx': idx, 'total': total, 'chunk': chunk, 'payload': payload}
    if t in (T_EMETA, T_EMETA_V2) and len(b) >= EMETA_MIN:
        fid, total, chunk, hi, lo = struct.unpack_from('>IIHII', b, 1)
        it, elen = struct.unpack_from('>IH', b, 35)
        end = 41 + elen
        size = (hi << 32) | lo
        if not valid_layout(total, chunk, size) or it != KDF_ITER or elen < 34 + TAG or len(b) < end + 4 or \
                zlib.crc32(b[:end]) & 0xFFFFFFFF != struct.unpack_from('>I', b, end)[0]:
            return {'type': 'bad'}
        return {'type': 'meta', 'enc': 2 if t == T_EMETA_V2 else 1, 'fid': fid, 'total': total, 'chunk': chunk, 'size': size,
                'salt': b[19:35].hex(), 'iter': it, 'aad': b[:39].hex(), 'blob': b[41:end].hex()}
    if t == T_META and len(b) >= 57:
        fid, total, chunk, hi, lo = struct.unpack_from('>IIHII', b, 1)
        sha = b[19:51]
        (nlen,) = struct.unpack_from('>H', b, 51)
        end = 53 + nlen
        size = (hi << 32) | lo
        if not valid_layout(total, chunk, size) or len(b) < end + 4 or zlib.crc32(b[:end]) & 0xFFFFFFFF != struct.unpack_from('>I', b, end)[0]:
            return {'type': 'bad'}
        return {'type': 'meta', 'enc': False, 'fid': fid, 'total': total, 'chunk': chunk, 'size': size,
                'sha': sha.hex(), 'name': b[53:end].decode('utf-8', 'replace')}
    if t in (T_CALIB, T_CALIB_END) and len(b) >= 21:
        if zlib.crc32(b[:-4]) & 0xFFFFFFFF != struct.unpack_from('>I', b, len(b) - 4)[0]:
            return {'type': 'bad'}
        sid, seq, frames, slot, slots = struct.unpack_from('>IIIHH', b, 1)
        end = t == T_CALIB_END
        if (not 1 <= frames <= 1_000_000 or not 1 <= slots <= 65535 or frames * slots > MAX_CALIB_CODES
                or slot >= slots or (seq != frames if end else seq >= frames)):
            return {'type': 'bad'}
        return {'type': 'calib', 'sid': sid, 'seq': seq, 'frames': frames, 'slot': slot, 'slots': slots, 'len': len(b), 'end': end}
    return None


def missing_ranges(have):
    """[(a, b), ...] — непринятые индексы (с 0), включительно."""
    out, i, n = [], 0, len(have)
    while True:
        i = have.find(0, i)
        if i < 0:
            return out
        j = have.find(1, i)
        if j < 0:
            j = n
        out.append((i, j - 1))
        i = j


def ranges_to_str(r):
    """Нумерация с 1: «7, 19-24, 108»."""
    return ', '.join(str(a + 1) if a == b else f'{a + 1}-{b + 1}' for a, b in r)


def transfer_key(fid, chunk, enc):
    return f'{fid:08x}_{chunk}' + ('e2' if enc == 2 else 'e' if enc else '')


def safe_name(name):
    name = os.path.basename(name.replace('\\', '/')) or 'file.bin'
    name = re.sub(r'[<>:"/\\|?*\x00-\x1f]', '_', name).strip(' .') or 'file.bin'
    if re.fullmatch(r'(CON|PRN|AUX|NUL|COM[1-9¹²³]|LPT[1-9¹²³])', name.split('.', 1)[0], re.I):
        name = '_' + name
    if len(name.encode('utf-8')) > 230:
        base, ext = os.path.splitext(name)
        ext = ext.encode('utf-8')[:32].decode('utf-8', 'ignore')
        name = base.encode('utf-8')[:230 - len(ext.encode('utf-8'))].decode('utf-8', 'ignore') + ext
    return name


def publish_file(src, folder, name):
    """Переносит готовый файл, атомарно исключая перезапись имени."""
    base, ext = os.path.splitext(name)
    k = 0
    while True:
        dest = os.path.join(folder, f'{base} ({k}){ext}' if k else name)
        try:
            if os.name == 'nt':
                os.rename(src, dest)  # на Windows существующее имя вызывает FileExistsError
            else:
                os.link(src, dest)
        except FileExistsError:
            k += 1
            continue
        if os.name != 'nt':
            os.unlink(src)
        return dest


class Transfer:
    """Приём одного файла. Ключ — первые 4 байта SHA-256 и размер части."""

    def __init__(self, outdir, fid, total, chunk, enc=False):
        self.fid, self.total, self.chunk, self.enc = fid, total, chunk, enc
        self.key = transfer_key(fid, chunk, enc)
        self.slot = chunk + TAG if enc else chunk    # место части в .part (зашифрованные хранятся как пришли)
        self.outdir = outdir
        self.part_path = os.path.join(outdir, self.key + '.part')
        self.state_path = os.path.join(outdir, self.key + '.state.json')
        self.dec_path = os.path.join(outdir, self.key + '.dec')
        self.meta = None                # {'size', 'sha', 'name'}; у зашифрованной sha и name — после пароля
        self.emeta = None               # зашифрованная часть метаданных: salt, iter, aad, blob (hex)
        self.aes = None                 # ключ, если пароль подошёл
        self.pw_tried = None
        self.pw_bad = False
        self.have = bytearray(total)
        self.done = False
        self.final_path = None
        self.done_at = None
        self.status = 'приём'
        self.verifying = False
        self.needs_reset = False
        self.check_failed = False
        self.dups = 0
        self.bad = 0
        self.recent = deque()           # (время, байт) новых частей — для скорости
        self.first_new = None
        self.last_new = None
        self.new_bytes = 0
        self.dirty = False
        self.lock = threading.Lock()
        self._load()
        if self.enc:
            self.cleanup_dec()
        self.count = self.have.count(1)
        self.f = None
        if not self.done:
            self.f = open(self.part_path, 'r+b' if os.path.exists(self.part_path) else 'w+b')

    def _load(self):
        if not os.path.exists(self.state_path):
            return
        try:
            with open(self.state_path, 'r', encoding='utf-8') as fh:
                s = json.load(fh)
            if s.get('total') != self.total or s.get('chunk') != self.chunk:
                return
            if s.get('done') and not os.path.isfile(s.get('final_path') or ''):
                return
            decoder = zlib.decompressobj()
            have = decoder.decompress(base64.b64decode(s['have']), self.total + 1)
            if len(have) == self.total and decoder.eof and (s.get('done') or os.path.exists(self.part_path)):
                self.have = bytearray(have)
            self.meta = s.get('meta')
            self.emeta = s.get('emeta')
            if self.enc and self.meta:      # открытые поля зашифрованной передачи на диск не пишем
                self.meta = {'size': self.meta['size'], 'sha': None, 'name': None}
            self.done = bool(s.get('done'))
            self.needs_reset = bool(s.get('needs_reset'))
            self.final_path = s.get('final_path')
            if self.done:
                self.status = 'Готово (принят ранее)'
            elif self.needs_reset:
                self.status = 'ОШИБКА: SHA-256 не совпал — сбросьте приём этой передачи'
        except Exception:
            pass

    def save(self, force=False):
        with self.lock:
            if not force and (not self.dirty or self.verifying):
                return
            meta = self.meta
            if self.enc and meta:
                meta = {'size': meta['size'], 'sha': None, 'name': None}
            s = {'fid': self.fid, 'total': self.total, 'chunk': self.chunk, 'enc': self.enc, 'meta': meta,
                 'emeta': self.emeta, 'have': base64.b64encode(zlib.compress(bytes(self.have))).decode('ascii'),
                 'done': self.done, 'final_path': self.final_path, 'needs_reset': self.needs_reset}
            if self.f:
                self.f.flush()
            tmp = self.state_path + '.tmp'
            with open(tmp, 'w', encoding='utf-8') as fh:
                json.dump(s, fh)
            os.replace(tmp, self.state_path)
            self.dirty = False

    def set_meta(self, m):
        if self.enc:
            if self.emeta is None:
                self.emeta = {k: m[k] for k in ('salt', 'iter', 'aad', 'blob')}
                self.meta = {'size': m['size'], 'sha': None, 'name': None}
                self.dirty = True
        elif self.meta is None:
            self.meta = {'size': m['size'], 'sha': m['sha'], 'name': m['name']}
            self.dirty = True

    def unlock(self, password):
        """Проверить пароль по зашифрованным метаданным. True — пароль подошёл."""
        if not self.enc or self.aes:
            return bool(self.aes)
        if not self.emeta or not password or password == self.pw_tried:
            return False
        from cryptography.exceptions import InvalidTag
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        self.pw_tried = password
        e = self.emeta
        if e['iter'] != KDF_ITER:
            self.status = 'ОШИБКА: неподдерживаемые параметры шифрования'
            return False
        pw = password.encode('utf-8')
        key = hashlib.pbkdf2_hmac('sha256', pw, bytes.fromhex(e['salt']), e['iter'], 32)
        aes = AESGCM(key)
        try:
            secret = aes.decrypt(META_NONCE, bytes.fromhex(e['blob']), bytes.fromhex(e['aad']))
        except InvalidTag:
            self.pw_bad = True
            if self.status in ('приём', 'нужен пароль') or self.status.startswith('все части'):
                self.status = 'неверный пароль'
            return False
        domain = b'qr-transfer fid v2' if self.enc == 2 else b'qr-transfer fid v1'
        if hashlib.sha256(domain + key).digest()[:4] != struct.pack('>I', self.fid):
            self.pw_bad = True
            return False
        (nlen,) = struct.unpack_from('>H', secret, 32)
        if len(secret) != 34 + nlen:
            return False
        self.meta['sha'] = secret[:32].hex()
        self.meta['name'] = secret[34:34 + nlen].decode('utf-8', 'replace')
        self.aes = aes
        self.pw_bad = False
        if self.status == 'неверный пароль':
            self.status = 'приём'
        return True

    def add(self, idx, payload, t):
        if self.have[idx] or self.done or self.verifying or self.needs_reset:
            self.dups += 1
            return 'dup'
        last = idx == self.total - 1
        extra = TAG if self.enc else 0
        if (not last and len(payload) != self.chunk + extra) or \
                (last and self.meta and len(payload) != self.meta['size'] - idx * self.chunk + extra):
            self.bad += 1
            return 'bad'
        with self.lock:
            if self.f is None:
                self.f = open(self.part_path, 'r+b')
            self.f.seek(idx * self.slot)
            self.f.write(payload)
            self.have[idx] = 1
            self.count += 1
            self.dirty = True
        n = len(payload) - extra
        self.new_bytes += n
        self.recent.append((t, n))
        if self.first_new is None:
            self.first_new = t
        self.last_new = t
        return 'new'

    def rate(self, now, window=5.0):
        while self.recent and now - self.recent[0][0] > window:
            self.recent.popleft()
        cur = sum(n for _, n in self.recent) / window
        avg = self.new_bytes / (self.last_new - self.first_new) if self.last_new and self.last_new > self.first_new else 0
        return cur, avg

    def missing_str(self):
        return ranges_to_str(missing_ranges(self.have))

    def cleanup_dec(self):
        try:
            os.unlink(self.dec_path)
        except FileNotFoundError:
            pass

    def reset(self):
        if not self.needs_reset or self.verifying:
            return
        with self.lock:
            if self.f is None:
                self.f = open(self.part_path, 'r+b')
            self.have = bytearray(self.total)
            self.count = self.dups = self.bad = self.new_bytes = 0
            self.recent.clear()
            self.first_new = self.last_new = None
            self.meta = self.emeta = self.aes = self.pw_tried = None
            self.pw_bad = self.needs_reset = self.check_failed = False
            self.status = 'Приём сброшен — запустите полный показ файла'
            self.dirty = True
        self.save(force=True)

    def retry_check(self):
        if self.check_failed and not self.verifying:
            self.check_failed = False
            self.maybe_finish()

    def maybe_finish(self):
        if self.done or self.verifying or self.needs_reset or self.check_failed or self.count < self.total:
            return
        if not self.meta:
            self.status = 'все части есть, жду метаданные (SHA-256)'
            return
        if self.enc and not self.aes:
            self.status = 'все части есть — введите пароль' if not self.pw_bad else 'все части есть, но пароль неверный'
            return
        self.verifying = True
        self.status = 'расшифровываю и проверяю SHA-256…' if self.enc else 'проверяю SHA-256…'
        threading.Thread(target=self._verify_enc if self.enc else self._verify, daemon=True).start()

    def _verify_enc(self):
        """Расшифровать части в отдельный файл, проверить теги и SHA-256 открытого файла."""
        from cryptography.exceptions import InvalidTag
        try:
            size, h, broken = self.meta['size'], hashlib.sha256(), 0
            self.cleanup_dec()
            if shutil.disk_usage(self.outdir).free < size:
                raise OSError('недостаточно места для расшифрованного файла')
            self.close_part()
            data_type = T_EDATA_V2 if self.enc == 2 else T_EDATA
            with open(self.part_path, 'rb') as src, open(self.dec_path, 'xb') as dst:
                for idx in range(self.total):
                    plen = self.chunk if idx < self.total - 1 else size - idx * self.chunk
                    src.seek(idx * self.slot)
                    ct = src.read(plen + TAG)
                    aad = struct.pack('>BIIIH', data_type, self.fid, idx, self.total, self.chunk)
                    try:
                        pt = self.aes.decrypt(b'\0' * 8 + struct.pack('>I', idx), ct, aad)
                    except InvalidTag:
                        self.have[idx] = 0
                        self.count -= 1
                        broken += 1
                        continue
                    if not broken:
                        h.update(pt)
                        dst.write(pt)
            if broken:   # части испорчены, хотя CRC сошёлся: принять их заново
                self.status = f'ОШИБКА: {broken} частей не прошли проверку подлинности — повторите их'
                self.f = open(self.part_path, 'r+b')
                return
            got = h.hexdigest()
            if got == self.meta['sha']:
                self.final_path = publish_file(self.dec_path, self.outdir, safe_name(self.meta['name']))
                self.done_at = time.time()
                self.done = True
                self.status = 'Готово: расшифровано, SHA-256 совпал'
                try:
                    os.unlink(self.part_path)
                except OSError as e:
                    self.status += f' (не удалось удалить .part: {e})'
            else:
                self.checksum_failed()
                self.f = open(self.part_path, 'r+b')
        except Exception as e:
            self.status = f'ОШИБКА расшифровки: {e}'
            self.check_failed = self.count == self.total
        finally:
            try:
                self.cleanup_dec()
            except OSError as e:
                self.status += f' (не удалось удалить .dec: {e})'
            self.finish_check()

    def _verify(self):
        try:
            size = self.meta['size']
            self.close_part(size)
            h = hashlib.sha256()
            with open(self.part_path, 'rb') as fh:
                while True:
                    blk = fh.read(8 << 20)
                    if not blk:
                        break
                    h.update(blk)
            got = h.hexdigest()
            if got == self.meta['sha']:
                self.final_path = publish_file(self.part_path, self.outdir, safe_name(self.meta['name']))
                self.done_at = time.time()
                self.done = True
                self.status = 'Готово: SHA-256 совпал'
            else:
                self.checksum_failed()
                self.f = open(self.part_path, 'r+b')
        except Exception as e:
            self.status = f'ОШИБКА проверки: {e}'
            self.check_failed = True
        finally:
            self.finish_check()

    def close_part(self, size=None):
        with self.lock:
            if self.f is not None:
                if size is not None:
                    self.f.truncate(size)
                self.f.close()
                self.f = None

    def checksum_failed(self):
        self.needs_reset = True
        self.status = 'ОШИБКА: SHA-256 не совпал — сбросьте приём этой передачи'

    def finish_check(self):
        try:
            self.dirty = True
            self.save(force=True)
        except OSError as e:
            self.status += f' (не удалось сохранить состояние: {e})'
        finally:
            self.verifying = False


class Calib:
    def __init__(self, sid, frames, slots):
        self.sid, self.frames, self.slots = sid, frames, slots
        self.seen = set()
        self.max_seq = -1
        self.first = self.last = None
        self.last_activity = None
        self.code_len = 0
        self.finished = False

    def add(self, f, t):
        self.last_activity = t if self.last_activity is None else max(self.last_activity, t)
        if f.get('end'):
            self.finished = True
            self.code_len = f['len']
            return
        k = (f['seq'], f['slot'])
        if k in self.seen:
            return
        self.seen.add(k)
        self.max_seq = max(self.max_seq, f['seq'])
        self.code_len = f['len']
        if self.first is None:
            self.first = t
        self.last = t

    def summary(self):
        shown = self.frames if self.finished else self.max_seq + 1
        exp_now = shown * self.slots
        total = self.frames * self.slots
        got = len(self.seen)
        miss = exp_now - got
        rate = 0.0
        if self.last and self.first and self.last > self.first and self.max_seq > 0:
            # время от первого до последнего прочитанного кадра ≈ max_seq интервалов
            per_frame = (self.last - self.first) / max(1, self.max_seq)
            rate = got * (self.code_len - DATA_HDR) / (per_frame * shown)
        finished = self.finished or self.max_seq + 1 >= self.frames
        return got, miss, exp_now, total, rate, finished

    def per_slot(self):
        """Доля прочитанных кодов по позициям в кадре (слот 0 — левый верхний, дальше по строкам)."""
        shown = self.frames if self.finished else self.max_seq + 1
        if shown <= 0:
            return []
        cnt = [0] * self.slots
        for _, slot in self.seen:
            if slot < self.slots:
                cnt[slot] += 1
        return [c / shown for c in cnt]


class Receiver:
    """Логика приёма без GUI: принимает содержимое QR-кодов."""

    def __init__(self, outdir):
        self.outdir = outdir
        os.makedirs(outdir, exist_ok=True)
        self.transfers = {}
        self.current = None
        self.calib = None
        self.previous_calib = deque(maxlen=16)
        self.codes = 0
        self.bad = 0
        self.foreign = 0
        self.last_data = None           # время последнего кода передачи (DATA/META)
        self.last_done = None           # последний успешно принятый файл (Transfer)
        self.password = None            # пароль для зашифрованных передач (только в памяти)

    def busy(self):
        return any(tr.verifying for tr in self.transfers.values())

    def close(self):
        """Сохранить состояние и закрыть файлы .part (перед сменой папки)."""
        for tr in self.transfers.values():
            tr.save(force=True)
            tr.close_part()

    def transfer(self, fid, total, chunk, enc=False):
        key = transfer_key(fid, chunk, enc)
        tr = self.transfers.get(key)
        if tr is not None and tr.total != total:
            return None
        if tr is not None and tr.done and not os.path.isfile(tr.final_path or ''):
            tr = None
        if tr is None:
            existing = [t for k, t in self.transfers.items() if k != key]
            if len(existing) >= MAX_TRANSFERS or sum(t.total for t in existing) + total > MAX_BITMAP_BYTES:
                self.transfers = {k: t for k, t in self.transfers.items() if not t.done or t.dirty}
                existing = [t for k, t in self.transfers.items() if k != key]
                if len(existing) >= MAX_TRANSFERS or sum(t.total for t in existing) + total > MAX_BITMAP_BYTES:
                    return None
            tr = Transfer(self.outdir, fid, total, chunk, enc)
            self.transfers[key] = tr
            tr.unlock(self.password)
        self.current = tr
        return tr

    def set_password(self, password):
        self.password = password or None
        for tr in self.transfers.values():
            if tr.enc and not tr.aes:
                tr.pw_tried = None
                tr.unlock(self.password)
                tr.maybe_finish()

    def handle(self, raw, t):
        self.codes += 1
        f = parse_frame(raw)
        if f is None:
            self.foreign += 1
            return
        if f['type'] == 'bad':
            self.bad += 1
            return
        if f['type'] == 'calib':
            if self.calib is None or self.calib.sid != f['sid']:
                if f['sid'] in self.previous_calib or (self.calib and t < self.calib.last_activity):
                    return
                if self.calib:
                    self.previous_calib.append(self.calib.sid)
                self.calib = Calib(f['sid'], f['frames'], f['slots'])
            elif self.calib.frames != f['frames'] or self.calib.slots != f['slots']:
                self.bad += 1
                return
            self.calib.add(f, t)
            return
        tr = self.transfer(f['fid'], f['total'], f['chunk'], f['enc'])
        if tr is None:
            self.bad += 1
            return
        self.last_data = t
        if f['type'] == 'meta':
            tr.set_meta(f)
            tr.unlock(self.password)
        else:
            if tr.add(f['idx'], f['payload'], t) == 'bad':
                self.bad += 1
        tr.maybe_finish()

    def save_all(self, force=False):
        for tr in self.transfers.values():
            tr.save(force)


# ---------------------------------------------------------------- захват экрана (отдельные процессы)

def capture_worker(region, running, stop, out, wid, try_downscale):
    set_dpi_aware()
    import mss
    import numpy as np
    import zxingcpp
    fmt = zxingcpp.BarcodeFormat.QRCode
    kw = None
    for cand in (dict(formats=fmt, try_rotate=False, try_downscale=try_downscale, try_invert=False),
                 dict(formats=fmt, try_rotate=False, try_downscale=try_downscale),
                 dict(formats=fmt)):
        try:   # набор параметров зависит от версии zxing-cpp
            zxingcpp.read_barcodes(np.zeros((32, 32), np.uint8), **cand)
            kw = cand
            break
        except TypeError:
            pass
    with new_mss() as sct:
        while not stop.is_set():
            if not running.is_set():
                time.sleep(0.05)
                continue
            left, top, w, h = region[:]
            t0 = time.time()
            try:
                shot = sct.grab({'left': left, 'top': top, 'width': w, 'height': h})
                img = np.frombuffer(shot.bgra, np.uint8).reshape(shot.height, shot.width, 4)[:, :, 1]
                res = zxingcpp.read_barcodes(np.ascontiguousarray(img), **kw)
                payloads = [bytes(r.bytes) for r in res if getattr(r, 'valid', True)]
            except Exception as e:  # область за экраном и т.п.
                out.put(('err', wid, str(e)))
                time.sleep(0.5)
                continue
            out.put(('ok', wid, t0, time.time() - t0, payloads))


# ---------------------------------------------------------------- окно

def run_gui(args):
    import tkinter as tk
    from tkinter import ttk

    with new_mss() as s:
        mon_all = s.monitors[0]
        mon1 = s.monitors[1]

    # настройки (область и папка приёма) — рядом с программой
    cfg_path = os.path.join(APP_DIR, 'receiver.json')
    cfg = {}
    for p in (cfg_path, os.path.join(DEFAULT_OUT, 'receiver.json')):   # второй — место в старых версиях
        try:
            with open(p, 'r', encoding='utf-8') as fh:
                cfg = json.load(fh)
            break
        except Exception:
            pass
    out0 = args.out or cfg.get('out') or DEFAULT_OUT
    try:
        rx = Receiver(out0)
    except OSError:
        out0 = DEFAULT_OUT
        rx = Receiver(out0)
    reg0 = [mon1['left'], mon1['top'], mon1['width'], mon1['height']]
    r = cfg.get('region')
    if r and len(r) == 4 and r[2] >= 40 and r[3] >= 40:
        reg0 = [int(x) for x in r]

    def save_cfg():
        try:
            with open(cfg_path, 'w', encoding='utf-8') as fh:
                json.dump(cfg, fh, ensure_ascii=False)
        except Exception:
            pass
    region = mp.Array('i', reg0)
    running, stop = mp.Event(), mp.Event()
    q = mp.Queue(maxsize=1000)
    running.set()
    procs = [mp.Process(target=capture_worker, args=(region, running, stop, q, i, args.downscale), daemon=True)
             for i in range(args.workers)]
    for p in procs:
        p.start()

    root = tk.Tk()
    root.title('QR-приёмник')
    root.attributes('-topmost', True)
    pad = dict(padx=6, pady=2)
    mono = ('Consolas', 10)

    def lbl(parent, row, col=0, **kw):
        v = tk.StringVar()
        ttk.Label(parent, textvariable=v, font=mono, **kw).grid(row=row, column=col, sticky='w', **pad)
        return v

    f0 = ttk.Frame(root)
    f0.pack(fill='x', padx=6, pady=4)
    v_region = tk.StringVar()
    ttk.Label(f0, text='Область:').pack(side='left')
    ttk.Label(f0, textvariable=v_region, font=mono).pack(side='left', padx=6)
    ttk.Button(f0, text='Выбрать область', command=lambda: pick_region()).pack(side='left', padx=3)
    ttk.Button(f0, text='Весь экран', command=lambda: set_region(mon1['left'], mon1['top'], mon1['width'], mon1['height'])).pack(side='left', padx=3)
    b_pause = ttk.Button(f0, text='Пауза', command=lambda: toggle())
    b_pause.pack(side='left', padx=12)
    v_top = tk.BooleanVar(value=True)
    ttk.Checkbutton(f0, text='Поверх окон', variable=v_top,
                    command=lambda: root.attributes('-topmost', v_top.get())).pack(side='left', padx=3)

    fp = ttk.Frame(root)
    fp.pack(fill='x', padx=6, pady=(0, 4))
    ttk.Label(fp, text='Пароль:').pack(side='left')
    v_pw = tk.StringVar()
    e_pw = ttk.Entry(fp, textvariable=v_pw, width=28, show='•')
    e_pw.pack(side='left', padx=6)
    e_pw.bind('<Return>', lambda e: apply_pw())
    ttk.Button(fp, text='Применить', command=lambda: apply_pw()).pack(side='left', padx=3)
    v_pwshow = tk.BooleanVar(value=False)
    ttk.Checkbutton(fp, text='показать', variable=v_pwshow,
                    command=lambda: e_pw.config(show='' if v_pwshow.get() else '•')).pack(side='left', padx=3)
    v_pwinfo = tk.StringVar(value='нужен, только если передатчик шифрует файл')
    l_pwinfo = tk.Label(fp, textvariable=v_pwinfo, anchor='w', fg='#5d636b')
    l_pwinfo.pack(side='left', padx=8)

    fc = ttk.LabelFrame(root, text='Калибровка')
    fc.pack(fill='x', padx=6, pady=3)
    v_cal = lbl(fc, 0)
    v_slots = tk.StringVar()
    l_slots = tk.Label(fc, textvariable=v_slots, font=mono, anchor='w', justify='left')
    l_slots.grid(row=1, column=0, sticky='w', **pad)

    ft = ttk.LabelFrame(root, text='Передача')
    ft.pack(fill='x', padx=6, pady=3)
    v_file = lbl(ft, 0)
    v_parts = lbl(ft, 1)
    v_speed = lbl(ft, 2)
    v_status = tk.StringVar()
    st_label = tk.Label(ft, textvariable=v_status, font=('Consolas', 11, 'bold'), anchor='w')
    st_label.grid(row=3, column=0, sticky='w', **pad)

    # ---- пропуски: что не дошло и что с этим делать
    C_BAD, C_OK, C_MUT, C_WARN_BG = '#b3261e', '#1e7a34', '#5d636b', '#fff3c4'
    fg = tk.LabelFrame(root, text=' Пропуски ', font=('Segoe UI', 10, 'bold'), padx=6, pady=4)
    fg.pack(fill='x', padx=6, pady=3)
    fg_bg = fg.cget('bg')
    v_gcount = tk.StringVar(value='Передачи ещё не было')
    l_gcount = tk.Label(fg, textvariable=v_gcount, font=('Segoe UI', 14, 'bold'), anchor='w', fg=C_MUT)
    l_gcount.grid(row=0, column=0, columnspan=2, sticky='we')
    v_gaps = tk.StringVar()
    e_gaps = ttk.Entry(fg, textvariable=v_gaps, font=mono, state='readonly')
    e_gaps.grid(row=1, column=0, sticky='we', pady=4)
    b_copy = tk.Button(fg, text='Копировать номера', font=('Segoe UI', 11, 'bold'), padx=14, pady=4,
                       bg='#1b5fd1', fg='white', activebackground='#174fae', activeforeground='white',
                       relief='flat', cursor='hand2', command=lambda: copy_gaps())
    b_copy.grid(row=1, column=1, sticky='e', padx=(8, 0), pady=4)
    b_recover = ttk.Button(fg, text='Восстановить приём', state='disabled', command=lambda: recover())
    b_recover.grid(row=3, column=1, sticky='e', padx=(8, 0), pady=4)
    v_ghint = tk.StringVar()
    l_ghint = tk.Label(fg, textvariable=v_ghint, font=('Segoe UI', 10), anchor='w', justify='left', fg='#1d1f23')
    l_ghint.grid(row=2, column=0, columnspan=2, sticky='we')
    fg.columnconfigure(0, weight=1)

    # ---- куда сохраняются файлы
    fo = ttk.LabelFrame(root, text='Полученные файлы')
    fo.pack(fill='x', padx=6, pady=3)
    v_out = tk.StringVar()
    ttk.Label(fo, text='Папка:').grid(row=0, column=0, sticky='w', **pad)
    ttk.Label(fo, textvariable=v_out, font=mono).grid(row=0, column=1, sticky='w', **pad)
    fob = ttk.Frame(fo)
    fob.grid(row=0, column=2, sticky='e', **pad)
    ttk.Button(fob, text='Открыть папку', command=lambda: open_folder()).pack(side='left', padx=2)
    ttk.Button(fob, text='Сменить папку…', command=lambda: change_folder()).pack(side='left', padx=2)
    ttk.Label(fo, text='Последний:').grid(row=1, column=0, sticky='w', **pad)
    v_last = tk.StringVar(value='пока нет')
    ttk.Label(fo, textvariable=v_last, font=mono).grid(row=1, column=1, sticky='w', **pad)
    b_show = ttk.Button(fo, text='Показать файл', command=lambda: show_file(), state='disabled')
    b_show.grid(row=1, column=2, sticky='e', padx=8, pady=2)
    fo.columnconfigure(1, weight=1)

    fs = ttk.LabelFrame(root, text='Захват')
    fs.pack(fill='x', padx=6, pady=3)
    v_cap = lbl(fs, 0)
    v_msg = tk.StringVar()
    ttk.Label(root, textvariable=v_msg, foreground='#555').pack(fill='x', padx=8, pady=(0, 6))

    caps = deque()
    dec_ms = deque(maxlen=50)
    state = {'last_save': time.time(), 'gaps_at': 0.0, 'copied': None}

    def set_region(left, top, w, h):
        region[:] = [int(left), int(top), int(w), int(h)]
        v_region.set(f'{left},{top}  {w}×{h}')
        cfg['region'] = list(region[:])
        save_cfg()

    def open_folder():
        try:
            os.makedirs(rx.outdir, exist_ok=True)
            os.startfile(os.path.abspath(rx.outdir))
        except Exception as e:
            v_msg.set(f'Не удалось открыть папку: {e}')

    def show_file():
        tr = rx.last_done
        p = tr and tr.final_path
        if not p or not os.path.exists(p):
            v_msg.set('Файл не найден: возможно, его переместили или удалили.')
            return
        import subprocess
        subprocess.Popen(f'explorer /select,"{os.path.abspath(p)}"')

    def change_folder():
        nonlocal rx
        from tkinter import filedialog
        if rx.busy():
            v_msg.set('Идёт проверка SHA-256, смените папку после неё.')
            return
        d = filedialog.askdirectory(parent=root, initialdir=os.path.abspath(rx.outdir),
                                    title='Папка для принятых файлов')
        if not d:
            return
        d = os.path.normpath(d)
        if os.path.normcase(d) == os.path.normcase(os.path.abspath(rx.outdir)):
            return
        try:
            new = Receiver(d)
        except OSError as e:
            v_msg.set(f'Нельзя использовать эту папку: {e}')
            return
        rx.close()
        new.calib = rx.calib
        new.last_done = rx.last_done
        new.password = rx.password
        rx = new
        cfg['out'] = os.path.abspath(d)
        save_cfg()
        v_out.set(cfg['out'])
        v_msg.set('Папка приёма изменена. Незаконченный приём в старой папке продолжится, если вернуть её.')

    def toggle():
        if running.is_set():
            running.clear()
            b_pause.config(text='Продолжить')
            v_msg.set('Считывание приостановлено.')
        else:
            running.set()
            b_pause.config(text='Пауза')
            v_msg.set('Считывание идёт.')

    def pick_region():
        top = tk.Toplevel(root)
        top.overrideredirect(True)
        top.geometry(f"{mon_all['width']}x{mon_all['height']}+{mon_all['left']}+{mon_all['top']}")
        top.attributes('-alpha', 0.3)
        top.attributes('-topmost', True)
        c = tk.Canvas(top, cursor='cross', bg='black', highlightthickness=0)
        c.pack(fill='both', expand=True)
        c.create_text(mon_all['width'] // 2 - mon_all['left'] + mon1['left'], 40, fill='white', font=('Segoe UI', 16),
                      text='Обведите область с QR-кодами. Esc — отмена.')
        s = {}

        def press(e):
            s['x'], s['y'] = e.x_root, e.y_root
            s['r'] = c.create_rectangle(e.x, e.y, e.x, e.y, outline='red', width=3)

        def drag(e):
            if 'r' in s:
                c.coords(s['r'], s['x'] - mon_all['left'], s['y'] - mon_all['top'], e.x, e.y)

        def release(e):
            if 'x' not in s:
                return
            x0, x1 = sorted((s['x'], e.x_root))
            y0, y1 = sorted((s['y'], e.y_root))
            top.destroy()
            if x1 - x0 >= 40 and y1 - y0 >= 40:
                set_region(x0, y0, x1 - x0, y1 - y0)

        c.bind('<ButtonPress-1>', press)
        c.bind('<B1-Motion>', drag)
        c.bind('<ButtonRelease-1>', release)
        top.bind('<Escape>', lambda e: top.destroy())
        top.focus_force()

    def apply_pw():
        rx.set_password(v_pw.get())

    def update_pw_info(tr):
        if not rx.password:
            if tr and tr.enc and not tr.aes:
                v_pwinfo.set('файл зашифрован — введите пароль и нажмите «Применить»')
                l_pwinfo.config(fg=C_BAD)
            else:
                v_pwinfo.set('нужен, только если передатчик шифрует файл')
                l_pwinfo.config(fg=C_MUT)
        elif not tr or not tr.enc:
            v_pwinfo.set('пароль запомнен до закрытия программы')
            l_pwinfo.config(fg=C_MUT)
        elif tr.aes:
            v_pwinfo.set('пароль подошёл')
            l_pwinfo.config(fg=C_OK)
        elif tr.pw_bad:
            v_pwinfo.set('неверный пароль')
            l_pwinfo.config(fg=C_BAD)
        else:
            v_pwinfo.set('пароль проверится, когда придут метаданные')
            l_pwinfo.config(fg=C_MUT)

    def copy_gaps():
        tr = rx.current
        if not tr:
            v_msg.set('Передачи ещё не было.')
            return
        s = tr.missing_str()
        if not s:
            v_msg.set('Пропусков нет, копировать нечего.')
            return
        root.clipboard_clear()
        root.clipboard_append(s)
        root.update()
        state['copied'] = (tr.key, tr.count)
        v_msg.set(f'Скопировано в буфер обмена: номера {tr.total - tr.count} частей ({len(s)} символов).')

    def recover():
        from tkinter import messagebox
        tr = rx.current
        if tr is None or tr.verifying:
            return
        try:
            if tr.needs_reset and messagebox.askyesno('Сброс приёма', 'Запустить приём этого файла заново?', parent=root):
                tr.reset()
                state['copied'] = None
            elif tr.check_failed:
                tr.retry_check()
        except OSError as e:
            v_msg.set(f'Ошибка восстановления: {e}')

    def poll():
        now = time.time()
        t_end = now + 0.08
        try:
            while time.time() < t_end:
                item = q.get_nowait()
                if item[0] == 'err':
                    v_msg.set(f'захват {item[1]}: {item[2]}')
                    continue
                _, wid, t0, dt, payloads = item
                caps.append((t0, len(payloads)))
                dec_ms.append(dt * 1000)
                for p in payloads:
                    rx.handle(p, t0)
        except queue.Empty:
            pass
        except OSError as e:
            running.clear()
            b_pause.config(text='Продолжить')
            v_msg.set(f'Ошибка записи. Проверьте папку и свободное место: {e}')
        while caps and now - caps[0][0] > 3:
            caps.popleft()
        if now - state['last_save'] > 2:
            try:
                rx.save_all()
            except OSError as e:
                running.clear()
                b_pause.config(text='Продолжить')
                v_msg.set(f'Ошибка сохранения состояния: {e}')
            state['last_save'] = now
        update_view(now)
        root.after(100, poll)

    def check_overlap(now):
        """Если скрыть окно от снимков не удалось — предупредить, что оно закрывает область с кодами."""
        if 'hidden' not in state or state['hidden'] or now < state.get('ov_at', 0):
            return
        state['ov_at'] = now + 1.0
        try:
            l, t, r, b = window_rect(root)
        except Exception:
            return
        x, y, w, h = region[:]
        over = max(0, min(r, x + w) - max(l, x)) * max(0, min(b, y + h) - max(t, y))
        msg = ('Окно приёмника закрывает часть области с кодами: отодвиньте его или выберите область без него.'
               if over > 0.02 * w * h else '')
        if msg != state.get('ov_msg', ''):
            state['ov_msg'] = msg
            if msg:
                v_msg.set(msg)

    def update_view(now):
        check_overlap(now)
        cps = len(caps) / 3
        codes_ps = sum(n for _, n in caps) / 3
        v_cap.set(f'снимков/с {cps:5.1f}   кодов/с {codes_ps:6.1f}   снимок+распознавание {sum(dec_ms) / max(1, len(dec_ms)):5.0f} мс'
                  f'   потоков {len(procs)}   всего кодов {rx.codes}   битых {rx.bad}   чужих {rx.foreign}')
        c = rx.calib
        if c:
            got, miss, exp_now, total, rate, fin = c.summary()
            pct = 100 * miss / exp_now if exp_now else 0
            tail = '   [серия завершена]' if fin else '   [конец серии пока не подтверждён]' if now - c.last_activity > IDLE_SEC else ''
            v_cal.set(f'серия {c.sid:08x}: кадров {exp_now // c.slots}/{c.frames} × {c.slots}   прочитано {got} из {exp_now}   '
                      f'пропущено {miss} ({pct:.1f}%)   оценка {rate / 1024:.1f} КБ/с' + tail)
            ps = c.per_slot()
            if ps and c.slots > 1:
                if c.slots <= 12:
                    txt = 'прочитано по позициям (слева направо, сверху вниз):  ' + \
                          '  '.join(f'{i + 1}: {p * 100:.0f}%' for i, p in enumerate(ps))
                else:
                    worst = sorted(range(len(ps)), key=lambda i: ps[i])[:4]
                    txt = (f'прочитано по позициям: в среднем {sum(ps) / len(ps) * 100:.0f}%, хуже всех  ' +
                           '  '.join(f'№{i + 1}: {ps[i] * 100:.0f}%' for i in worst) +
                           '   (нумерация слева направо, сверху вниз)')
                avg = sum(ps) / len(ps)
                enough = c.max_seq >= 4
                dead = [i + 1 for i, p in enumerate(ps) if p == 0]
                live = [p for p in ps if p > 0]
                hint = ''
                if enough and dead:
                    hint = (f'\nПозиции {", ".join(map(str, dead))} не читаются совсем: их что-то закрывает '
                            '(окно, панель RDP или конференции) или они за краем области приёма.')
                if enough and live and sum(live) / len(live) < 0.8:
                    hint += ('\nОстальные коды тоже читаются плохо: коды слишком мелкие для канала. '
                             'Увеличьте «пикс. на модуль» в передатчике.')
                v_slots.set(txt + hint)
                # позиция заметно хуже средней — подсветить: причина, скорее всего, в месте на экране
                l_slots.config(fg=C_BAD if enough and (dead or min(ps) < avg - 0.15 or hint) else '#1d1f23')
            else:
                v_slots.set('')
        else:
            v_cal.set('нет данных')
            v_slots.set('')
        tr = rx.current
        b_recover.config(state='normal' if tr and (tr.needs_reset or tr.check_failed) and not tr.verifying else 'disabled',
                         text='Сбросить приём' if tr and tr.needs_reset else 'Повторить проверку')
        if tr:
            m = tr.meta
            if not m:
                name = '(метаданные ещё не приняты)'
            elif m['name'] is None:
                name = f"(имя зашифровано)  {fmt_bytes(m['size'])}"
            else:
                name = f"{m['name']}  {fmt_bytes(m['size'])}"
            v_file.set(f'{name}   ключ {tr.key}' + ('   зашифровано' if tr.enc else ''))
            miss = tr.total - tr.count
            reads = (tr.count + tr.dups) / tr.count if tr.count else 0
            v_parts.set(f'частей {tr.count} / {tr.total}   не хватает {miss}   '
                        f'каждая часть прочитана в среднем {reads:.1f} раза (повторы — это нормально)'
                        + (f'   отбраковано {tr.bad}' if tr.bad else ''))
            cur, avg = tr.rate(now)
            v_speed.set(f'полезная скорость: сейчас {cur / 1024:.1f} КБ/с, средняя {avg / 1024:.1f} КБ/с')
            v_status.set(tr.status + (f'   →  {tr.final_path}' if tr.done and tr.final_path else ''))
            st_label.config(fg=C_OK if tr.done else (C_BAD if 'ОШИБКА' in tr.status else '#1d1f23'))
            if now >= state['gaps_at']:
                state['gaps_at'] = now + 1.0
                g = tr.missing_str() if miss <= 200000 else f'(пропусков {miss}, строку даёт кнопка)'
                v_gaps.set(g if len(g) <= 400 else g[:400] + ' …')
            update_gaps(tr, miss, now)
        else:
            v_file.set('ожидаю данные')
        update_pw_info(tr)
        # последний принятый файл
        done = [t for t in rx.transfers.values() if t.done and t.final_path]
        if done:
            last = max(done, key=lambda t: t.done_at or 0)
            if last is not rx.last_done:
                rx.last_done = last
                v_last.set(os.path.basename(last.final_path) + (f"   {fmt_bytes(last.meta['size'])}" if last.meta else ''))
                b_show.config(state='normal')

    def update_gaps(tr, miss, now):
        idle = rx.last_data is None or now - rx.last_data > IDLE_SEC
        bg = fg_bg
        if tr.done:
            v_gcount.set('Пропусков нет — файл принят целиком')
            l_gcount.config(fg=C_OK)
            v_ghint.set('Ничего повторять не нужно. Файл — в блоке «Полученные файлы» ниже.')
            b_copy.config(state='disabled', bg='#9aa0a6')
        elif miss == 0:
            v_gcount.set('Все части получены')
            l_gcount.config(fg=C_OK)
            v_ghint.set(tr.status)
            b_copy.config(state='disabled', bg='#9aa0a6')
        else:
            v_gcount.set(f'Не хватает {miss} из {tr.total} частей')
            l_gcount.config(fg=C_BAD)
            b_copy.config(state='normal', bg='#1b5fd1')
            copied = state['copied'] == (tr.key, tr.count)
            if not idle:
                v_ghint.set('Идёт приём. Дождитесь конца показа: часть пропусков может закрыться сама.')
            elif copied:
                v_ghint.set('Номера скопированы. Вставьте их в передатчике в поле «Пропуски»\n'
                            'и нажмите «Повторить пропущенные».')
            else:
                bg = C_WARN_BG
                v_ghint.set('Показ закончился, но файл не полный.\n'
                            '1) Нажмите «Копировать номера».  2) Передайте строку на компьютер с передатчиком.\n'
                            '3) Вставьте её в поле «Пропуски» и нажмите «Повторить пропущенные».')
        for w in (fg, l_gcount, l_ghint):
            w.config(bg=bg)

    def on_close():
        if rx.busy():
            v_msg.set('Идёт проверка файла. Закройте окно после её завершения.')
            return
        try:
            rx.close()
        except OSError as e:
            v_msg.set(f'Не удалось сохранить состояние: {e}')
            return
        stop.set()
        root.destroy()

    set_region(*region[:])
    root.protocol('WM_DELETE_WINDOW', on_close)
    root.after(100, poll)
    v_out.set(os.path.abspath(rx.outdir))
    v_msg.set('Выберите область с QR-кодами и запустите показ на передатчике.')
    root.update()
    state['hidden'] = exclude_from_capture(root)
    root.mainloop()
    stop.set()
    for p in procs:
        p.join(timeout=2)


def main():
    ap = argparse.ArgumentParser(description='QR-приёмник')
    ap.add_argument('--out', default=None,
                    help='папка для принятых файлов (по умолчанию — выбранная в окне или received рядом с программой)')
    ap.add_argument('--workers', type=int, default=3, help='процессов захвата и распознавания')
    ap.add_argument('--downscale', action='store_true', help='пробовать уменьшенные копии кадра (для камеры)')
    args = ap.parse_args()
    set_dpi_aware()
    run_gui(args)


if __name__ == '__main__':
    mp.freeze_support()
    main()

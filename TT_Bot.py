# welcome to rubbit hole ;}
import telebot
import time
import random
import threading
import os
import string
import sqlite3
import logging
import hashlib
from argon2 import low_level
from Crypto.Cipher import AES
from functools import wraps
import requests
from telebot import apihelper

# ══════════════════════════════════════════════════════════════
# 0. TOR PROXY KONFİGÜRASYONU + KILL-SWITCH
# ══════════════════════════════════════════════════════════════

# Tor SOCKS5 proxy ayarları (DNS sızıntısını önlemek için socks5h)
TOR_PROXY = {
    'https': 'socks5h://127.0.0.1:9050',
    'http': 'socks5h://127.0.0.1:9050'
}

apihelper.proxy = TOR_PROXY

REQUESTS_PROXIES = {
    'https': 'socks5h://127.0.0.1:9050',
    'http': 'socks5h://127.0.0.1:9050'
}

TOR_CONNECTION_TIMEOUT = 60
TOR_CHECK_RETRIES = 5
TOR_CHECK_RETRY_DELAY = 5

def verify_tor_connection(verbose: bool = True) -> bool:
    for attempt in range(TOR_CHECK_RETRIES):
        try:
            response = requests.get(
                'https://check.torproject.org/api/ip',
                proxies=REQUESTS_PROXIES,
                timeout=TOR_CONNECTION_TIMEOUT
            )
            data = response.json()
            
            if data.get('IsTor', False):
                if verbose:
                    logger.info(f"✅ TOR Aktif. Çıkış IP: {data.get('IP')}")
                return True
            else:
                if verbose:
                    logger.warning(f"⚠️ TOR pasif. Çıkış IP: {data.get('IP')} (Tor değil)")
                return False
                
        except requests.exceptions.Timeout:
            if verbose:
                logger.warning(
                    f"⏱️ Tor bağlantı zaman aşımı (deneme {attempt + 1}/{TOR_CHECK_RETRIES})"
                )
        except requests.exceptions.ConnectionError as e:
            if verbose:
                logger.warning(
                    f"🔌 Tor bağlantı hatası (deneme {attempt + 1}/{TOR_CHECK_RETRIES}): {e}"
                )
        except Exception as e:
            if verbose:
                logger.error(f"❓ Tor kontrolü beklenmeyen hata: {e}")
        
        if attempt < TOR_CHECK_RETRIES - 1:
            time.sleep(TOR_CHECK_RETRY_DELAY)
    
    return False

def critical_audit(event: str, detail: str = "") -> None:

    ts_line = f"{time.strftime('%Y-%m-%d %H:%M:%S')} [CRITICAL] {event} | {detail}"
    
    # Şifreli audit log'a yaz (anahtar varsa)
    if _audit_key is not None:
        enc_line = _encrypt_log_line(ts_line)
        with _audit_lock:
            with open("audit_encrypted.log", "a", encoding="utf-8") as fh:
                fh.write(enc_line + "\n")
    else:
        with open("audit_encrypted.log", "a", encoding="utf-8") as fh:
            fh.write(ts_line + "\n")
    
    logger.critical(ts_line)

# ══════════════════════════════════════════════════════════════
# 1. LOGLAMA
# ══════════════════════════════════════════════════════════════

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[
        logging.FileHandler("bot.log", encoding="utf-8"),
        logging.StreamHandler(),
    ],
)
logger = logging.getLogger(__name__)

# ── Şifreli audit logu ──────────────────────────────────────
# _audit_key: admin giriş sonrası LOG_PASS ile türetilir.
# None iken audit satırları düz metin olarak dosyaya yazılır.
_audit_key: bytes | None = None
_audit_lock = threading.Lock()


def set_audit_key(password: str) -> None:
    global _audit_key
    _audit_key = hashlib.sha256(password.encode()).digest()


def _encrypt_log_line(line: str) -> str:
    if _audit_key is None:
        return line
    nonce = os.urandom(12)
    cipher = AES.new(_audit_key, AES.MODE_GCM, nonce=nonce)
    ct, tag = cipher.encrypt_and_digest(line.encode())
    return (nonce + tag + ct).hex()


def decrypt_audit_log(encrypted_hex: str, password: str) -> str:
    key  = hashlib.sha256(password.encode()).digest()
    data = bytes.fromhex(encrypted_hex)
    nonce, tag, ct = data[:12], data[12:28], data[28:]
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    return cipher.decrypt_and_verify(ct, tag).decode()


def audit(event: str, user_id: int | None = None, detail: str = "") -> None:

    parts = [f"[AUDIT] {event}"]
    if user_id:
        parts.append(f"UID={user_id}")
    if detail:
        parts.append(detail)
    plain = " | ".join(parts)
    logger.info(plain)

    ts_line  = f"{time.strftime('%Y-%m-%d %H:%M:%S')} {plain}"
    enc_line = _encrypt_log_line(ts_line)
    with _audit_lock:
        with open("audit_encrypted.log", "a", encoding="utf-8") as fh:
            fh.write(enc_line + "\n")


# ══════════════════════════════════════════════════════════════
# 2. VERİTABANI  (SQLite)
# ══════════════════════════════════════════════════════════════

DB_PATH = "bot_data.db"


def db_connect() -> sqlite3.Connection:
    return sqlite3.connect(DB_PATH, check_same_thread=False)


def db_init() -> None:
    with db_connect() as conn:
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS blocked_users (
                user_id    INTEGER PRIMARY KEY,
                block_type TEXT    NOT NULL,
                blocked_at REAL    NOT NULL
            );
            CREATE TABLE IF NOT EXISTS used_nonces (
                nonce   TEXT PRIMARY KEY,
                used_at REAL NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_nonces_time
                ON used_nonces (used_at);
        """)
        conn.commit()
    logger.info("Veritabanı başlatıldı.")


def db_add_blocked(user_id: int, block_type: str) -> None:
    with db_connect() as conn:
        conn.execute(
            "INSERT OR REPLACE INTO blocked_users "
            "(user_id, block_type, blocked_at) VALUES (?, ?, ?)",
            (user_id, block_type, time.time()),
        )
        conn.commit()


def db_remove_blocked(user_id: int) -> None:
    with db_connect() as conn:
        conn.execute("DELETE FROM blocked_users WHERE user_id = ?", (user_id,))
        conn.commit()


def db_load_blocked() -> tuple[set, set]:
    spy, permanent = set(), set()
    with db_connect() as conn:
        for row in conn.execute("SELECT user_id, block_type FROM blocked_users"):
            (spy if row[1] == "spy" else permanent).add(row[0])
    return spy, permanent


# ── Nonce yönetimi (Replay Attack koruması) ─────────────────

REPLAY_WINDOW = 300   # saniye — bu süreden eski mesajlar reddedilir


def db_is_nonce_used(nonce: str) -> bool:
    with db_connect() as conn:
        return conn.execute(
            "SELECT 1 FROM used_nonces WHERE nonce = ?", (nonce,)
        ).fetchone() is not None


def db_mark_nonce(nonce: str) -> None:
    with db_connect() as conn:
        conn.execute(
            "INSERT OR IGNORE INTO used_nonces (nonce, used_at) VALUES (?, ?)",
            (nonce, time.time()),
        )
        conn.commit()


def db_purge_old_nonces() -> None:
    cutoff = time.time() - REPLAY_WINDOW
    with db_connect() as conn:
        conn.execute("DELETE FROM used_nonces WHERE used_at < ?", (cutoff,))
        conn.commit()


db_init()


# ══════════════════════════════════════════════════════════════
# 3. VaultPro — AES-256-GCM + Argon2id + Replay Koruması
# ══════════════════════════════════════════════════════════════
#
# Şifreli mesaj formatı (hex):
#   [16 B salt | 12 B nonce | 16 B GCM-tag | 8 B timestamp | şifreli içerik]
#
# • Timestamp düz metne gömülür, GCM tag ile bütünlüğü korunur.
#   Saldırgan timestamp'i değiştiremez (MAC bozulur).
# • Şifre çözme başarılı olursa nonce DB'ye kaydedilir;
#   aynı cipher bloğu ikinci kez işlenemez.
# ─────────────────────────────────────────────────────────────

class VaultPro:
    def __init__(self, keys: list[str]) -> None:
        if len(keys) != 7:
            raise ValueError("Tam olarak 7 anahtar gereklidir.")
        for i, k in enumerate(keys):
            if len(k) < 24:
                raise ValueError(f"Anahtar {i + 1} en az 24 karakter olmalıdır.")
            if not all(c in string.printable for c in k):
                raise ValueError(f"Anahtar {i + 1} geçersiz karakter içeriyor.")
        self.keys = keys

    def _master_key(self, salt: bytes) -> bytes:
        return low_level.hash_secret_raw(
            secret="".join(self.keys).encode(),
            salt=salt,
            time_cost=3,
            memory_cost=65536,
            parallelism=4,
            hash_len=32,
            type=low_level.Type.ID,
        )

    # ── Şifreleme ────────────────────────────────────────────
    def encrypt(self, plaintext: str) -> str:
        salt      = os.urandom(16)
        nonce     = os.urandom(12)
        timestamp = int(time.time()).to_bytes(8, "big")
        payload   = timestamp + plaintext.encode()         # ts ilk 8 byte
        cipher    = AES.new(self._master_key(salt), AES.MODE_GCM, nonce=nonce)
        ct, tag   = cipher.encrypt_and_digest(payload)
        return (salt + nonce + tag + ct).hex()

    # ── Şifre çözme ──────────────────────────────────────────
    def decrypt(self, hex_data: str) -> tuple[bool, str]:
        # — Hex parse —
        try:
            raw = bytes.fromhex(hex_data)
        except ValueError:
            logger.debug("[DECRYPT] Geçersiz hex.")
            return False, "hex_invalid"

        # salt(16) + nonce(12) + tag(16) + timestamp(8) = 52 B minimum
        if len(raw) < 52:
            logger.debug("[DECRYPT] Veri çok kısa.")
            return False, "data_too_short"

        salt       = raw[:16]
        nonce      = raw[16:28]
        tag        = raw[28:44]
        ciphertext = raw[44:]
        nonce_hex  = nonce.hex()

        # — Replay: nonce DB kontrolü —
        if db_is_nonce_used(nonce_hex):
            logger.warning(f"[DECRYPT] Replay saldırısı! nonce={nonce_hex}")
            audit("REPLAY_ATTACK_DETECTED", detail=f"nonce={nonce_hex}")
            return False, "replay"

        # — AES-GCM şifre çözme —
        try:
            cipher    = AES.new(self._master_key(salt), AES.MODE_GCM, nonce=nonce)
            decrypted = cipher.decrypt_and_verify(ciphertext, tag)
        except ValueError:
            logger.debug("[DECRYPT] MAC hatası — yanlış anahtar veya bozuk veri.")
            return False, "mac_error"
        except Exception as exc:
            logger.debug(f"[DECRYPT] Beklenmeyen hata: {exc}")
            return False, "unknown_error"

        # — Timestamp kontrolü —
        try:
            msg_time  = int.from_bytes(decrypted[:8], "big")
            plaintext = decrypted[8:].decode()
            age       = int(time.time()) - msg_time
        except Exception:
            return False, "unknown_error"

        # Çok eski veya ileri tarihli (>30 s) mesajı reddet
        if age > REPLAY_WINDOW or age < -30:
            logger.info(f"[DECRYPT] Bayat/sahte mesaj reddedildi. age={age}s")
            audit("STALE_MESSAGE_REJECTED", detail=f"age={age}s nonce={nonce_hex}")
            return False, "stale"

        # — Nonce'u kullanıldı olarak kaydet —
        db_mark_nonce(nonce_hex)
        return True, plaintext


# ══════════════════════════════════════════════════════════════
# 4. AYARLAR
# ══════════════════════════════════════════════════════════════

TOKEN      = "Bot-Token" # Bot token
GROUP_ID   = "-100xxxxxxxxxx" # Grup id

BOT_PASS   = "33333"  # normal kullanıcı girişi
ADMIN_PASS = "66666"  # admin girişi
GOD_PASS   = "22222"  # ← MUTLAKA DEĞİŞTİRİN
LOG_PASS   = "11111"  # ← MUTLAKA DEĞİŞTİRİN  (şifreli audit anahtarı)

SESSION_TIMEOUT = 1800   # 30 dakika (saniye)
BRUTE_WINDOW    = 300    # brute-force penceresi (saniye)
BRUTE_MAX       = 5      # max yanlış deneme
MSG_TTL         = 90     # çözülmüş mesaj ömrü (saniye)

# Tor için polling timeout ayarları (Tor gecikmesine dayanıklı)
POLLING_TIMEOUT = 90          # normal polling timeout
POLLING_LONG_TIMEOUT = 90     # long polling timeout
POLLING_RETRY_DELAY = 10      # bağlantı koparsa bekleme süresi

bot = telebot.TeleBot(TOKEN)

# ══════════════════════════════════════════════════════════════
# 5. RAM DURUMLARI
# ══════════════════════════════════════════════════════════════

user_data              : dict = {}   # {uid: {vault, ch, msgs, last_active}}
verified_users         : set  = set()
verified_admins        : set  = set()
god_users              : set  = set()
spy_users              : set
permenant_blocked_users: set
spy_users, permenant_blocked_users = db_load_blocked()

spam_tracker    : dict = {}
failed_attempts : dict = {}
cooldown_users  : dict = {}

# threading.Event: set() → bot duraklatılmış, clear() → aktif
_bot_paused = threading.Event()

logger.info(
    f"Başlangıç → Spy: {len(spy_users)}, "
    f"Kalıcı engel: {len(permenant_blocked_users)}"
)

# ══════════════════════════════════════════════════════════════
# TOR BAĞLANTI KONTROLÜ (KILL-SWITCH)
# ══════════════════════════════════════════════════════════════
# Bot döngüsüne girmeden ÖNCE Tor bağlantısını doğrula
# Bu olmadan bot KESİNLİKLE başlamaz!

logger.info("🔍 Tor bağlantısı kontrol ediliyor...")

if not verify_tor_connection(verbose=True):
    critical_audit(
        "SECURITY_HALT",
        detail="Tor connection not detected. Bot execution blocked."
    )
    error_msg = (
        "\n" + "="*60 + "\n"
        "🚨 GÜVENLİK HATASI: Tor bağlantısı sağlanamadı!\n"
        "🚨 Bot gerçek IP üzerinden bağlanma riskine karşı durduruldu.\n"
        "\n"
        "ÇÖZÜM ÖNERİLERİ:\n"
        "  1. Tor servisinin çalıştığından emin olun: sudo systemctl status tor\n"
        "  2. Tor portunun dinlendiğini kontrol edin: netstat -an | grep 9050\n"
        "  3. Bridge kullanıyorsanız torrc dosyasını kontrol edin\n"
        "  4. Tor'u yeniden başlatın: sudo systemctl restart tor\n"
        "  5. Tor bağlantı testi yapın: curl --socks5-hostname 127.0.0.1:9050 https://check.torproject.org/api/ip\n"
        "="*60
    )
    logger.critical(error_msg)
    
    # Audit log'a yaz
    with open("audit_encrypted.log", "a", encoding="utf-8") as fh:
        fh.write(f"{time.strftime('%Y-%m-%d %H:%M:%S')} [CRITICAL] SECURITY_HALT | {error_msg}\n")
    
    # Botu kesin olarak durdur
    exit("HATA: Güvenli bağlantı sağlanamadı! Bot başlatılamıyor.")

logger.info("✅ Tor güvenlik kontrolü başarılı. Bot başlatılıyor...")
critical_audit("BOT_STARTED", detail="Tor proxy active, kill-switch passed")


# ══════════════════════════════════════════════════════════════
# 6. YARDIMCI FONKSİYONLAR
# ══════════════════════════════════════════════════════════════

def safe_delete(chat_id: int, message_id: int) -> None:
    try:
        bot.delete_message(chat_id, message_id)
    except Exception:
        pass


def delete_after(chat_id: int, message_id: int, delay: int = MSG_TTL) -> None:
    def _worker():
        time.sleep(delay)
        safe_delete(chat_id, message_id)
    threading.Thread(target=_worker, daemon=True).start()


def kick_user(uid: int) -> None:
    verified_users.discard(uid)
    verified_admins.discard(uid)
    god_users.discard(uid)
    if uid in user_data:
        for m_id in user_data[uid].get("msgs", []):
            safe_delete(uid, m_id)
        del user_data[uid]


# ══════════════════════════════════════════════════════════════
# 7. DECORATOR'LAR
# ══════════════════════════════════════════════════════════════

def admin_only(func):
    @wraps(func)
    def wrapper(message, *args, **kwargs):
        uid = message.from_user.id
        if uid in verified_admins or uid in god_users:
            return func(message, *args, **kwargs)
        bot.reply_to(message, "⛔ Bu komut sadece adminlere özeldir.")
        audit("UNAUTH_ADMIN_CMD", uid, f"cmd={message.text.split()[0]}")
    return wrapper


def god_only(func):
    @wraps(func)
    def wrapper(message, *args, **kwargs):
        uid = message.from_user.id
        if uid in god_users:
            return func(message, *args, **kwargs)
        bot.reply_to(message, "⛔ Bu komut sadece GOD yetkisine özeldir.")
        audit("UNAUTH_GOD_CMD", uid, f"cmd={message.text.split()[0]}")
    return wrapper


# ══════════════════════════════════════════════════════════════
# 8. ARKA PLAN THREAD'LERİ
# ══════════════════════════════════════════════════════════════

def _session_timeout_worker():
    while True:
        time.sleep(60)
        now     = time.time()
        expired = [
            uid for uid in list(verified_users)
            if now - user_data.get(uid, {}).get("last_active", 0) > SESSION_TIMEOUT
        ]
        for uid in expired:
            verified_users.discard(uid)
            if uid in user_data:
                for m_id in user_data[uid].get("msgs", []):
                    safe_delete(uid, m_id)
                del user_data[uid]
            try:
                bot.send_message(uid, "⏱️ Oturum zaman aşımı. `/g SIFRE` ile tekrar giriş yapın.")
            except Exception:
                pass
            audit("SESSION_TIMEOUT", uid)


def _noise_worker():
    while True:
        time.sleep(random.randint(60, 100))
        ch      = random.randint(1,10)
        ch1     = random.randint(1,10)
        ch2     = random.randint(1,10)
        payload = "".join(random.choices(string.hexdigits.lower(), k=160))
        payload1="".join(random.choices(string.hexdigits.lower(), k=160))
        payload2="".join(random.choices(string.hexdigits.lower(), k=160))
        try:
            bot.send_message(GROUP_ID, f"C{ch}: {payload}")
            bot.send_message(GROUP_ID,f"{ch1}: {payload1}")
            bot.send_message(GROUP_ID,f"{ch2}: {payload2}")
        except Exception:
            pass


def _nonce_purge_worker():
    while True:
        time.sleep(REPLAY_WINDOW)
        db_purge_old_nonces()
        logger.debug("[NONCE] Eski nonce'lar temizlendi.")


def _tor_health_monitor():
    while True:
        time.sleep(300)  # 5 dakikada bir kontrol
        
        if not verify_tor_connection(verbose=False):
            critical_audit(
                "TOR_CONNECTION_LOST",
                detail="Tor connection appears to be down. Bot may be exposed!"
            )
            logger.error("🚨 TOR BAĞLANTISI KOPTU! Bot risk altında!")
        else:
            logger.debug("✅ Tor bağlantı sağlık kontrolü başarılı")


threading.Thread(target=_session_timeout_worker, daemon=True).start()
threading.Thread(target=_noise_worker, daemon=True).start()
threading.Thread(target=_nonce_purge_worker, daemon=True).start()
threading.Thread(target=_tor_health_monitor, daemon=True).start()


# ══════════════════════════════════════════════════════════════
# 9. GÜVENLİK FİLTRESİ  (is_safe)
# ══════════════════════════════════════════════════════════════

def is_safe(message) -> bool:
    uid = message.from_user.id
    now = time.time()

    # ── Bot duraklatılmış mı? ────────────────────────────────
    if _bot_paused.is_set() and uid not in god_users:
        return False   # god dışındaki tüm istekler sessizce reddedilir

    # ── Spy ─────────────────────────────────────────────────
    if uid in spy_users:
        try:
            bot.send_message(
                uid,
                "🚨 *GÜVENLİK UYARISI*\n\n"
                "Sistem tarafından *SPY* olarak tespit edildiniz.\n"
                "Bu hesabın sisteme erişimi kalıcı olarak engellenmiştir.\n\n"
                "_Daha fazla bağlantı girişimi kayıt altına alınmaktadır._",
                parse_mode="Markdown",
            )
        except Exception:
            pass
        audit("SPY_ACCESS_ATTEMPT", uid)
        return False

    # ── Kalıcı engel ────────────────────────────────────────
    if uid in permenant_blocked_users:
        try:
            bot.send_message(uid, f"🚫 Erişiminiz kalıcı olarak engellenmiştir. ID: `{uid}`")
        except Exception:
            pass
        audit("PBLOCKED_ACCESS_ATTEMPT", uid)
        return False

    # ── Brute-force cooldown ─────────────────────────────────
    if uid in cooldown_users:
        if now < cooldown_users[uid]:
            kalan = int(cooldown_users[uid] - now)
            bot.send_message(uid, f"🔐 Çok fazla yanlış deneme. {kalan} saniye bekleyin.")
            return False
        del cooldown_users[uid]
        failed_attempts.pop(uid, None)

    # ── Anti-spam (3 sn / 5 mesaj) ───────────────────────────
    recent = [t for t in spam_tracker.get(uid, []) if now - t < 3]
    recent.append(now)
    spam_tracker[uid] = recent
    if len(recent) > 5:
        audit("SPAM_BLOCK", uid)
        return False

    # ── Giriş kontrolü ──────────────────────────────────────
    cmd = (message.text or "").split()[0].lower() if message.text else ""
    open_cmds = {"/g", "/s", "/h"}
    if (
        cmd not in open_cmds
        and uid not in verified_users
        and uid not in verified_admins
        and uid not in god_users
    ):
        bot.send_message(uid, "🔒 Kilitli. `/g [SIFRE]` yazın.")
        return False

    # ── Son aktiflik zamanını güncelle ───────────────────────
    if uid in user_data:
        user_data[uid]["last_active"] = now

    return True


# ══════════════════════════════════════════════════════════════
# 10. KOMUT HANDLER'LARI
# ══════════════════════════════════════════════════════════════

# ── /s  ─────────────────────────────────────────────────────
@bot.message_handler(commands=["s"])
def cmd_s(message):
    if not is_safe(message):
        return
    bot.reply_to(message, "🛡️ *E2EE Aktif*\nGiriş: `/g SIFRE`", parse_mode="Markdown")


# ── /g  (giriş) ─────────────────────────────────────────────
@bot.message_handler(commands=["g"])
def cmd_g(message):
    uid = message.from_user.id
    now = time.time()

    if uid in spy_users:
        try:
            bot.send_message(
                uid,
                "🚨 *GÜVENLİK UYARISI*\n\n"
                "Sistem tarafından *SPY* olarak tespit edildiniz.",
                parse_mode="Markdown",
            )
        except Exception:
            pass
        return

    if uid in permenant_blocked_users:
        try:
            bot.send_message(uid, f"🚫 Erişiminiz kalıcı olarak engellenmiştir. ID: `{uid}`")
        except Exception:
            pass
        return

    if uid in cooldown_users:
        if now < cooldown_users[uid]:
            kalan = int(cooldown_users[uid] - now)
            bot.send_message(uid, f"🔐 Çok fazla yanlış deneme. {kalan} saniye bekleyin.")
            return
        del cooldown_users[uid]
        failed_attempts.pop(uid, None)

    args = message.text.split()
    if len(args) < 2:
        return bot.reply_to(message, "Şifre eksik. Kullanım: `/g SIFRE`")

    safe_delete(message.chat.id, message.message_id)

    # ── GOD girişi ───────────────────────────────────────────
    if args[1] == GOD_PASS:
        god_users.add(uid)
        verified_admins.discard(uid)   # çakışmayı önle
        verified_users.discard(uid)
        user_data.setdefault(uid, {"msgs": [], "ch": 1})["last_active"] = now
        failed_attempts.pop(uid, None)
        audit("LOGIN_SUCCESS", uid, "role=god")
        bot.send_message(uid, "⚡ GOD olarak giriş yapıldı. Tüm yetkiler aktif.")

    # ── Admin girişi ─────────────────────────────────────────
    elif args[1] == ADMIN_PASS:
        verified_admins.add(uid)
        user_data.setdefault(uid, {"msgs": [], "ch": 1})["last_active"] = now
        failed_attempts.pop(uid, None)
        audit("LOGIN_SUCCESS", uid, "role=admin")

        # Log şifresi iste
        msg = bot.send_message(
            uid,
            "✅ Admin olarak giriş yapıldı.\n\n"
            "🔑 Şifreli audit logu için *log şifrenizi* girin\n"
            "(atlamak için `/skip` yazın):",
            parse_mode="Markdown",
        )
        bot.register_next_step_handler(msg, _process_log_password)

    # ── User girişi ──────────────────────────────────────────
    elif args[1] == BOT_PASS:
        verified_users.add(uid)
        user_data.setdefault(uid, {"msgs": [], "ch": 1})["last_active"] = now
        failed_attempts.pop(uid, None)
        audit("LOGIN_SUCCESS", uid, "role=user")
        bot.send_message(uid, "✅ Giriş yapıldı. `/setup` ile anahtarları girin.")

    # ── Yanlış şifre ─────────────────────────────────────────
    else:
        attempts = [t for t in failed_attempts.get(uid, []) if now - t < BRUTE_WINDOW]
        attempts.append(now)
        failed_attempts[uid] = attempts
        remaining = BRUTE_MAX - len(attempts)
        audit("LOGIN_FAIL", uid, f"remaining={max(remaining, 0)}")

        if remaining > 0:
            bot.send_message(uid, f"❌ Yanlış şifre. Kalan hak: {remaining}")
        else:
            cooldown_users[uid] = now + BRUTE_WINDOW
            failed_attempts[uid] = []
            audit("BRUTE_FORCE_COOLDOWN", uid)
            bot.send_message(
                uid,
                f"🔐 Çok fazla yanlış deneme! "
                f"{BRUTE_WINDOW // 60} dakika erişiminiz askıya alındı.",
            )


def _process_log_password(message):
    uid = message.from_user.id
    safe_delete(message.chat.id, message.message_id)

    if message.text and message.text.strip().lower() != "/skip":
        if message.text.strip() == LOG_PASS:
            set_audit_key(message.text.strip())
            bot.send_message(uid, "🔐 Log şifresi doğrulandı. Audit log şifrelemesi aktif.")
            audit("AUDIT_KEY_SET", uid)
        else:
            bot.send_message(uid, "⚠️ Log şifresi yanlış. Audit log şifresiz devam ediyor.")
    else:
        bot.send_message(uid, "ℹ️ Log şifresi atlandı.")


# ── /setup  ──────────────────────────────────────────────────
@bot.message_handler(commands=["setup"])
def cmd_setup(message):
    if not is_safe(message):
        return
    safe_delete(message.chat.id, message.message_id)
    msg = bot.send_message(
        message.from_user.id,
        "🔑 7 anahtarı *alt alta* (satır satır) girin:",
        parse_mode="Markdown",
    )
    bot.register_next_step_handler(msg, _process_keys)


def _process_keys(message):
    uid = message.from_user.id
    safe_delete(message.chat.id, message.message_id)
    try:
        keys = [k.strip() for k in message.text.split("\n") if k.strip()]
        user_data.setdefault(uid, {"msgs": [], "ch": 1, "last_active": time.time()})
        user_data[uid]["vault"] = VaultPro(keys)
        audit("VAULT_SETUP", uid)
        bot.send_message(uid, "🔓 Anahtarlar tanımlandı. `/c [1-10]` ile kanal seçin.")
    except Exception as exc:
        audit("VAULT_SETUP_FAIL", uid, str(exc))
        bot.send_message(uid, f"❌ Hata: {exc}")


# ── /c  (kanal seç) ──────────────────────────────────────────
@bot.message_handler(commands=["c"])
def cmd_c(message):
    if not is_safe(message):
        return
    safe_delete(message.chat.id, message.message_id)
    uid = message.from_user.id
    try:
        ch = int(message.text.split()[1])
        if 1 <= ch <= 10:
            user_data[uid]["ch"] = ch
            bot.send_message(uid, f"📡 Kanal {ch} aktif.")
        else:
            bot.send_message(uid, "⚠️ Kanal 1-10 arasında olmalıdır.")
    except (IndexError, ValueError):
        bot.send_message(uid, "Örnek: `/c 5`")


# ── /wr  (şifreli mesaj gönder) ──────────────────────────────
@bot.message_handler(commands=["wr"])
def cmd_wr(message):
    if not is_safe(message):
        return
    uid = message.from_user.id

    if uid not in user_data or "vault" not in user_data[uid]:
        safe_delete(message.chat.id, message.message_id)
        return bot.send_message(uid, "⚠️ Önce `/setup` ile anahtarları girin.")

    text = message.text.replace("/wr", "", 1).strip()
    if not text:
        return bot.reply_to(message, "💡 Kullanım: `/wr mesajınız`")

    safe_delete(message.chat.id, message.message_id)

    try:
        encrypted = user_data[uid]["vault"].encrypt(text)
        ch        = user_data[uid].get("ch", 1)
        bot.send_message(GROUP_ID, f"C{ch}: {encrypted}")
        bot.send_message(uid, "✅ Mesaj şifrelendi ve gruba iletildi.")
        audit("MSG_SENT", uid, f"channel=C{ch}")
    except Exception as exc:
        audit("ENCRYPT_ERROR", uid, str(exc))
        bot.send_message(uid, f"❌ Şifreleme hatası: {exc}")


# ── /exit  ───────────────────────────────────────────────────
@bot.message_handler(commands=["exit"])
def cmd_exit(message):
    if not is_safe(message):
        return
    uid = message.from_user.id
    safe_delete(message.chat.id, message.message_id)

    if uid in god_users:
        role = "god"
        god_users.discard(uid)
    elif uid in verified_admins:
        role = "admin"
        verified_admins.discard(uid)
    elif uid in verified_users:
        role = "user"
        verified_users.discard(uid)
    else:
        return

    if uid in user_data:
        for m_id in user_data[uid].get("msgs", []):
            safe_delete(uid, m_id)
        del user_data[uid]

    audit("LOGOUT", uid, f"role={role}")
    bot.send_message(uid, "🚪 Çıkış yapıldı. Oturum verileri temizlendi.")


# ── /h  (yardım) ─────────────────────────────────────────────
@bot.message_handler(commands=["h"])
def cmd_help(message):
    uid = message.from_user.id
    safe_delete(message.chat.id, message.message_id)

    if uid not in verified_users and uid not in verified_admins and uid not in god_users:
        bot.send_message(uid, "🔒 Giriş yapın.\n`/s` = başlat\n`/g` = giriş")
        return

    base = (
        "📖 *KOMUTLAR*\n\n"
        "`/s`       — botu başlat\n"
        "`/g`       — şifre ile giriş\n"
        "`/exit`    — güvenli çıkış\n"
        "`/setup`   — vault anahtarlarını tanımla\n"
        "`/c [N]`   — kanal seç (1–10)\n"
        "`/wr`      — şifreli mesaj gönder\n"
        "`/h`       — bu yardım menüsü\n"
    )
    admin_extra = (
        "\n👑 *ADMIN KOMUTLARI*\n\n"
        "`/table`    — aktif kullanıcıları listele\n"
        "`/block`    — oturumu kapat (geçici)\n"
        "`/pblock`   — kalıcı engelle\n"
        "`/spy`      — spy olarak işaretle\n"
    )
    god_extra = (
        "\n⚡ *GOD KOMUTLARI*\n\n"
        "`/pause`    — botu durdur\n"
        "`/resume`   — botu yeniden başlat\n"
        "`/godlist`  — god listesini göster\n"
        "_( + tüm admin komutları )_\n"
    )

    text = base
    if uid in verified_admins or uid in god_users:
        text += admin_extra
    if uid in god_users:
        text += god_extra

    bot.send_message(uid, text, parse_mode="Markdown")


# ══════════════════════════════════════════════════════════════
# ADMIN KOMUTLARI
# ══════════════════════════════════════════════════════════════

@bot.message_handler(commands=["table"])
@admin_only
def cmd_table(message):
    if not is_safe(message):
        return
    uid = message.from_user.id
    safe_delete(message.chat.id, message.message_id)
    audit("ADMIN_TABLE", uid)

    lines = (
        [f"⚡ God   ID: `{i}`" for i in god_users]
        + [f"👑 Admin ID: `{i}`" for i in verified_admins]
        + [f"👤 User  ID: `{i}`" for i in verified_users]
        + [f"🕵️ Spy   ID: `{i}`" for i in spy_users]
        + [f"🚫 Pblk  ID: `{i}`" for i in permenant_blocked_users]
    )
    bot.send_message(
        uid,
        "\n".join(lines) if lines else "ℹ️ Kayıtlı kullanıcı yok.",
        parse_mode="Markdown",
    )


@bot.message_handler(commands=["block"])
@admin_only
def cmd_block(message):
    if not is_safe(message):
        return
    uid  = message.from_user.id
    safe_delete(message.chat.id, message.message_id)
    args = message.text.split()
    if len(args) < 2:
        return bot.send_message(uid, "Kullanım: `/block [user_id]`")
    try:
        target = int(args[1])
    except ValueError:
        return bot.send_message(uid, "⚠️ Geçersiz ID.")

    if target in god_users:
        return bot.send_message(uid, "⛔ GOD kullanıcısı engellenemez.")

    was_active = target in verified_users or target in verified_admins
    kick_user(target)

    if was_active:
        audit("BLOCK", uid, f"target={target}")
        bot.send_message(uid, f"✅ Kullanıcı `{target}` sistemden atıldı.", parse_mode="Markdown")
    else:
        bot.send_message(uid, f"⚠️ Kullanıcı aktif değil: `{target}`", parse_mode="Markdown")


@bot.message_handler(commands=["pblock"])
@admin_only
def cmd_pblock(message):
    if not is_safe(message):
        return
    uid  = message.from_user.id
    safe_delete(message.chat.id, message.message_id)
    args = message.text.split()
    if len(args) < 2:
        return bot.send_message(uid, "Kullanım: `/pblock [user_id]`")
    try:
        target = int(args[1])
    except ValueError:
        return bot.send_message(uid, "⚠️ Geçersiz ID.")

    if target in god_users:
        return bot.send_message(uid, "⛔ GOD kullanıcısı engellenemez.")

    permenant_blocked_users.add(target)
    db_add_blocked(target, "permanent")
    kick_user(target)

    try:
        bot.send_message(target, "🚫 Sistem erişiminiz kalıcı olarak engellenmiştir.")
    except Exception:
        pass

    audit("PBLOCK", uid, f"target={target}")
    bot.send_message(uid, f"✅ Kullanıcı `{target}` kalıcı olarak engellendi.", parse_mode="Markdown")


@bot.message_handler(commands=["spy"])
@admin_only
def cmd_spy(message):
    if not is_safe(message):
        return
    uid  = message.from_user.id
    safe_delete(message.chat.id, message.message_id)
    args = message.text.split()
    if len(args) < 2:
        return bot.send_message(uid, "Kullanım: `/spy [user_id]`")
    try:
        target = int(args[1])
    except ValueError:
        return bot.send_message(uid, "⚠️ Geçersiz ID.")

    if target in god_users:
        return bot.send_message(uid, "⛔ GOD kullanıcısı spy olarak işaretlenemez.")

    spy_users.add(target)
    db_add_blocked(target, "spy")
    permenant_blocked_users.discard(target)
    kick_user(target)

    try:
        bot.send_message(
            target,
            "🚨 *GÜVENLİK UYARISI*\n\n"
            "Sistem tarafından *SPY* olarak tespit edildiniz.\n"
            "Bu hesabın sisteme erişimi kalıcı olarak engellenmiştir.\n\n"
            "_Daha fazla bağlantı girişimi kayıt altına alınmaktadır._",
            parse_mode="Markdown",
        )
    except Exception:
        pass

    audit("SPY_MARK", uid, f"target={target}")
    bot.send_message(uid, f"🕵️ Kullanıcı `{target}` spy olarak işaretlendi.", parse_mode="Markdown")


# ══════════════════════════════════════════════════════════════
# GOD KOMUTLARI
# ══════════════════════════════════════════════════════════════

@bot.message_handler(commands=["pause"])
@god_only
def cmd_pause(message):
    uid = message.from_user.id
    safe_delete(message.chat.id, message.message_id)

    if _bot_paused.is_set():
        return bot.send_message(uid, "⚠️ Bot zaten duraklatılmış durumda.")

    _bot_paused.set()
    audit("BOT_PAUSED", uid)
    logger.warning(f"[GOD] Bot duraklatıldı. UID={uid}")
    bot.send_message(uid, "⏸️ Bot duraklatıldı. Devam ettirmek için `/resume` kullanın.")


@bot.message_handler(commands=["resume"])
@god_only
def cmd_resume(message):
    uid = message.from_user.id
    safe_delete(message.chat.id, message.message_id)

    if not _bot_paused.is_set():
        return bot.send_message(uid, "⚠️ Bot zaten çalışıyor.")

    _bot_paused.clear()
    audit("BOT_RESUMED", uid)
    logger.info(f"[GOD] Bot yeniden başlatıldı. UID={uid}")
    bot.send_message(uid, "▶️ Bot yeniden aktif.")


@bot.message_handler(commands=["godlist"])
@god_only
def cmd_godlist(message):
    uid = message.from_user.id
    safe_delete(message.chat.id, message.message_id)
    if god_users:
        lines = "\n".join(f"⚡ `{g}`" for g in god_users)
        bot.send_message(uid, f"*GOD LİSTESİ*\n{lines}", parse_mode="Markdown")
    else:
        bot.send_message(uid, "ℹ️ God listesi boş.")


# ══════════════════════════════════════════════════════════════
# 11. DÜZENLENMIŞ MESAJ HANDLER'I
# ══════════════════════════════════════════════════════════════

@bot.edited_message_handler(func=lambda m: True)
def handle_edited(message):
    if not message.text:
        return

    uid = message.from_user.id

    # Grup içi düzenleme — işleme, sadece logla
    if str(message.chat.id) == GROUP_ID:
        logger.info(
            f"[EDITED] Grup mesajı düzenlendi, atlandı. "
            f"UID={uid} MSG_ID={message.message_id}"
        )
        audit("GROUP_MSG_EDITED_IGNORED", uid, f"msg_id={message.message_id}")
        return

    # Özel mesaj düzenlemesi — kullanıcıya bildir
    if uid in verified_users or uid in verified_admins or uid in god_users:
        bot.send_message(
            uid,
            "⚠️ *Düzenlenen mesajlar işlenmez.*\n"
            "Yeni bir mesaj göndermek için `/wr` komutunu kullanın.",
            parse_mode="Markdown",
        )
    audit("PRIVATE_MSG_EDITED", uid)


# ══════════════════════════════════════════════════════════════
# 12. RÖLE SİSTEMİ  (self-destruct + replay + stale korumalı)
# ══════════════════════════════════════════════════════════════

@bot.message_handler(func=lambda m: True)
def handle_relay(message):
    # Özel mesajlarda güvenlik kontrolü
    if message.chat.type == "private" and not is_safe(message):
        return

    text = message.text or ""
    if ":" not in text or len(text) < 60:
        return

    prefix, payload = text.split(":", 1)
    prefix  = prefix.strip().upper()
    payload = payload.strip()

    for uid, data in list(user_data.items()):
        if prefix != f"C{data.get('ch')}":
            continue
        if uid not in verified_users:
            continue
        if "vault" not in data:
            continue

        success, result = data["vault"].decrypt(payload)

        if success:
            sent = bot.send_message(
                uid,
                f"📩 *[{prefix}]* _({MSG_TTL}s sonra silinir)_\n\n{result}",
                parse_mode="Markdown",
            )
            data["msgs"].append(sent.message_id)
            delete_after(uid, sent.message_id, delay=MSG_TTL)

        elif result == "replay":
            warn = bot.send_message(
                uid,
                "🔁 *Replay saldırısı tespit edildi!*\n"
                "Bu mesaj daha önce işlendi ve reddedildi.",
                parse_mode="Markdown",
            )
            delete_after(uid, warn.message_id, delay=30)

        elif result == "stale":
            warn = bot.send_message(
                uid,
                f"⏰ *Bayat mesaj reddedildi.*\n"
                f"Mesaj {REPLAY_WINDOW // 60} dakikadan eski veya zaman damgası tutarsız.",
                parse_mode="Markdown",
            )
            delete_after(uid, warn.message_id, delay=30)

        else:
            # mac_error / hex_invalid → muhtemelen gürültü; sessizce logla
            logger.debug(
                f"[RELAY] Decrypt başarısız → {result} | uid={uid} | prefix={prefix}"
            )


# ══════════════════════════════════════════════════════════════
# BAŞLAT (Tor uyumlu polling)
# ══════════════════════════════════════════════════════════════

logger.info("Bot başlatılıyor (Tor proxy üzerinden)...")
critical_audit("BOT_START", detail="Starting bot with Tor proxy and kill-switch")

# Tor için optimize edilmiş polling parametreleri
try:
    bot.infinity_polling(
        timeout=POLLING_TIMEOUT,
        long_polling_timeout=POLLING_LONG_TIMEOUT,
        restart_on_change=False
    )
except Exception as e:
    logger.critical(f"Bot polling hatası: {e}")
    critical_audit("BOT_CRASH", detail=str(e))
    raise
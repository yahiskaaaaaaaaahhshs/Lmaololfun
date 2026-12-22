import asyncio
import os
import re
import time
from collections import defaultdict, deque

from aiohttp import web
from aiogram import Bot, Dispatcher, F
from aiogram.enums import ParseMode
from aiogram.filters import Command
from aiogram.types import Message
from aiogram.client.default import DefaultBotProperties

from gates import braintree, stripe
from tools import tools
from config import (
    BOT_TOKEN, COOLDOWN_SECONDS, HOURLY_CARD_LIMIT,
    AUTH_RETRY, HCAPTCHA_TOKEN, XSrf_TOKEN,
)

START_TIME = time.time()
dp = Dispatcher()

_cooldown: dict[int, float] = {}
_hourly: dict[int, deque] = defaultdict(deque)
_processing: set[int] = set()

_auth_lock = asyncio.Lock()
_auth_cache = {"auth": None, "merch": None, "ts": 0.0}
AUTH_TTL = 600

_BOLD_MAP = str.maketrans(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
    "𝑨𝑩𝑪𝑫𝑬𝑭𝑮𝑯𝑰𝑱𝑲𝑳𝑴𝑵𝑶𝑷𝑸𝑹𝑺𝑻𝑼𝑽𝑾𝑿𝒀𝒁𝒂𝒃𝒄𝒅𝒆𝒇𝒈𝒉𝒊𝒋𝒌𝒍𝒎𝒏𝒐𝒑𝒒𝒓𝒔𝒕𝒖𝒗𝒘𝒙𝒚𝒛𝟎𝟏𝟐𝟑𝟒𝟓𝟔𝟕𝟖𝟗",
)


def _b(s: str) -> str:
    return str(s).translate(_BOLD_MAP)


_CARD_RE = re.compile(r"(\d{13,19})\s*[|/]\s*(\d{1,2})\s*[|/]\s*(\d{2,4})\s*[|/]\s*(\d{3,4})")
_BIN_RE = re.compile(r"\b(\d{6,19})\b")


def extract_card(text: str) -> str | None:
    if not text:
        return None
    m = _CARD_RE.search(text)
    if not m:
        return None
    cc, mm, yy, cvv = m.group(1), m.group(2).zfill(2), m.group(3), m.group(4)
    return f"{cc}|{mm}|{yy}|{cvv}"


def extract_bin(text: str) -> str | None:
    if not text:
        return None
    m = _BIN_RE.search(text)
    if not m:
        return None
    return m.group(1)[:6] if len(m.group(1)) >= 6 else None


def _fmt_uptime() -> str:
    delta = int(time.time() - START_TIME)
    d, rem = divmod(delta, 86400)
    h, rem = divmod(rem, 3600)
    m, s = divmod(rem, 60)
    parts = []
    if d:
        parts.append(f"{d}d")
    if h:
        parts.append(f"{h}h")
    parts.append(f"{m}m")
    parts.append(f"{s}s")
    return " ".join(parts)


def _can_use(user_id: int) -> tuple[bool, int]:
    now = time.time()
    if user_id in _cooldown:
        left = COOLDOWN_SECONDS - (now - _cooldown[user_id])
        if left > 0:
            return False, int(left) + 1
    dq = _hourly[user_id]
    while dq and now - dq[0] > 3600:
        dq.popleft()
    if len(dq) >= HOURLY_CARD_LIMIT:
        return False, 0
    return True, 0


def _mark_use(user_id: int) -> None:
    now = time.time()
    _cooldown[user_id] = now
    _hourly[user_id].append(now)


async def _get_auth() -> tuple[str | None, str | None]:
    async with _auth_lock:
        now = time.time()
        if _auth_cache["auth"] and now - _auth_cache["ts"] < AUTH_TTL:
            return _auth_cache["auth"], _auth_cache["merch"]
        sess = braintree.requests.Session()
        sess.headers.update({
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/148.0.0.0 Safari/537.36",
            "Accept": "text/html,application/xhtml+xml",
            "Accept-Language": "en-GB,en;q=0.9",
        })
        auth = merch = None
        for _ in range(AUTH_RETRY + 1):
            try:
                auth, merch = await asyncio.get_event_loop().run_in_executor(
                    None, braintree.extract_auth, sess
                )
            except Exception:
                auth, merch = None, None
            if auth:
                break
        if auth:
            _auth_cache["auth"] = auth
            _auth_cache["merch"] = merch
            _auth_cache["ts"] = time.time()
        return auth, merch


def _build_ui(card_str: str, r: dict, gateway: str = "Braintree 3DS") -> str:
    status = r["status"]
    if status == "PASSED":
        header = "『 𝑷𝑨𝑺𝑺𝑬𝑫 』 ✔️"
    elif status == "OTP_REQUIRED":
        header = "『 𝑶𝑻𝑷_𝑹𝑬𝑸𝑼𝑰𝑹𝑬𝑫 』 🔐"
    elif status in ("NOT_ENROLLED", "FAILED"):
        header = "『 𝑹𝑬𝑱𝑬𝑪𝑻𝑬𝑫 』 ✖"
    elif status == "ERROR":
        header = "『 𝑬𝑹𝑹𝑶𝑹 』 ⚠️"
    else:
        header = f"『 {_b(status)} 』 ❓"

    bin_info = r.get("bin_info") or "Unknown"
    issuer, country = "Unknown", "Unknown"
    if bin_info and "·" in bin_info:
        _, _, right = bin_info.partition("·")
        bank_cc = right.strip()
        if "(" in bank_cc and bank_cc.endswith(")"):
            issuer = bank_cc[: bank_cc.rfind("(")].strip()
            country = bank_cc[bank_cc.rfind("(") + 1 : -1].strip()
        else:
            issuer = bank_cc
    elif bin_info:
        issuer = bin_info

    score = r.get("score", 0)
    rating = r.get("rating", "-")
    why = r.get("reasons", "") or "-"
    elapsed = r.get("time", 0.0)

    if status in ("NOT_ENROLLED", "FAILED"):
        return (
            f"{header}\n\n"
            f"➤ {_b('Card')} : <code>{card_str}</code>\n"
            f"➤ {_b('Gateway')} : {gateway}\n"
            f"➤ {_b('Response')} : {r.get('message', '-')}\n"
            f"{_b('Why')} : {why}\n"
            f"Fraud Score: {score}/100 ({rating})\n"
            f"╭━━「 {_b('INFO')} 」\n"
            f"┃ ◇ {_b('Issuer')} ⌇ {issuer}\n"
            f"┃ ◇ {_b('Country')} ⌇ {country}\n"
            f"╰━━━━━━━━\n"
            f"◉ {_b('Time')} ⌇ ({elapsed:.2f}) {_b('Seconds')}"
        )

    return (
        f"{header}\n\n"
        f"➤ {_b('Card')} ⌇ <code>{card_str}</code>\n"
        f"➤ {_b('Gateway')} ⌇ {gateway}\n"
        f"➤ {_b('Response')} ⌇ {_b(r.get('message', '-'))}\n\n"
        f"╭━━「 {_b('INFO')} 」\n"
        f"┃ ◇ {_b('Issuer')} ⌇ {issuer}\n"
        f"┃ ◇ {_b('Country')} ⌇ {country}\n"
        f"╰━━━━━━━━\n\n"
        f"◉ {_b('Time')} ⌇ ({elapsed:.2f}) {_b('Seconds')}"
    )


@dp.message(Command("start"))
async def cmd_start(msg: Message):
    text = (
        "<b>Welcome To @SoenxV1Bot</b>\n\n"
        "<b>Gates</b>\n"
        "Braintree 3ds Lookup : <code>/vbv</code>\n"
        "Usage <code>/vbv Cc|mm|yyyy|Cvv</code>\n"
        "Stripe $0.5 : <code>/au</code>\n"
        "Usage : <code>/au CC|mm|yyyy|Cvv</code>\n\n"
        "<b>Tools</b>\n\n"
        "Bin Info : <code>/bin</code>\n"
        "Usage <code>/bin 123456</code>\n"
        "Card Generator : <code>/gen</code>\n"
        "Usage : <code>/gen 123456</code>\n\n"
        "<b>Updates</b>: <a href='https://t.me/SoenxV1'>@SoenxV1</a>"
    )
    await msg.reply(text, parse_mode=ParseMode.HTML, disable_web_page_preview=True)


@dp.message(Command("uptime"))
async def cmd_uptime(msg: Message):
    await msg.reply(f"Uptime: {_fmt_uptime()}")


@dp.message(F.document)
async def on_document(msg: Message):
    name = (msg.document.file_name or "").lower()
    if name.endswith(".txt"):
        await msg.reply("Please send text, currently I don't accept .txt files")
    else:
        await msg.reply("Unsupported file. Please send cards as text.")


def _get_command_text(msg: Message) -> str | None:
    text = (msg.text or "").strip()
    parts = text.split(None, 1)
    if len(parts) == 2 and parts[1].strip():
        return parts[1].strip()
    if msg.reply_to_message and msg.reply_to_message.text:
        return msg.reply_to_message.text.strip()
    return None


@dp.message(F.text)
async def on_text(msg: Message):
    text = (msg.text or "").strip()
    if not text:
        return
    if text.startswith("/vbv") or text.startswith(".vbv"):
        await handle_vbv(msg)
    elif text.startswith("/au") or text.startswith(".au"):
        await handle_au(msg)
    elif text.startswith("/gen") or text.startswith(".gen"):
        await handle_gen(msg)
    elif text.startswith("/bin") or text.startswith(".bin"):
        await handle_bin(msg)


async def handle_vbv(msg: Message):
    uid = msg.from_user.id
    if uid in _processing:
        await msg.reply("Your card is processing right now, please wait for this check to complete")
        return
    src = _get_command_text(msg)
    card = extract_card(src or "")
    if not card:
        await msg.reply("Card number is invalid")
        return
    allowed, wait_s = _can_use(uid)
    if not allowed:
        if wait_s > 0:
            await msg.reply(f"Do Not Honour : wait {wait_s}s to use another command")
        return
    _mark_use(uid)
    _processing.add(uid)
    try:
        proc = await msg.reply("Processing Please wait...\n[1/2] Val***te***...")
        if not braintree.luhn_ok(card.split("|")[0]):
            await proc.edit_text(
                "『 𝑰𝑵𝑽𝑨𝑳𝑰𝑫 』 ✖\n\n"
                f"➤ {_b('Card')} ⌇ <code>{card}</code>\n"
                f"➤ {_b('Response')} ⌇ Card number is invalid",
                parse_mode=ParseMode.HTML,
            )
            return
        await proc.edit_text("Processing Please wait...\n[1/2] Val***te***... done\n[2/2] Aut**h***...")
        auth, merch = await _get_auth()
        if not auth:
            await proc.edit_text(
                "『 𝑺𝑰𝑻𝑬 𝑫𝑬𝑨𝑫 』 ⚠️\n\n"
                f"➤ {_b('Gateway')} ⌇ Braintree 3DS\n"
                f"➤ {_b('Note')} ⌇ Site is dead — contact admin to renew fast",
                parse_mode=ParseMode.HTML,
            )
            return
        sess = braintree.requests.Session()
        sess.headers.update({
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/148.0.0.0 Safari/537.36",
            "Accept": "text/html,application/xhtml+xml",
            "Accept-Language": "en-GB,en;q=0.9",
        })
        try:
            r = await asyncio.get_event_loop().run_in_executor(
                None, braintree.check_card, sess, auth, merch, card
            )
        except Exception:
            await proc.edit_text(
                "『 𝑬𝑹𝑹𝑶𝑹 』 ⚠️\n\n"
                f"➤ {_b('Card')} ⌇ <code>{card}</code>\n"
                f"➤ {_b('Gateway')} ⌇ Braintree 3DS\n"
                f"➤ {_b('Response')} ⌇ Internal error, try again",
                parse_mode=ParseMode.HTML,
            )
            return
        await proc.edit_text(_build_ui(card, r, "Braintree 3DS"), parse_mode=ParseMode.HTML)
    finally:
        _processing.discard(uid)


async def handle_au(msg: Message):
    uid = msg.from_user.id
    if uid in _processing:
        await msg.reply("Your card is processing right now, please wait for this check to complete")
        return
    src = _get_command_text(msg)
    card = extract_card(src or "")
    if not card:
        await msg.reply("Card number is invalid")
        return
    allowed, wait_s = _can_use(uid)
    if not allowed:
        if wait_s > 0:
            await msg.reply(f"Do Not Honour : wait {wait_s}s to use another command")
        return
    _mark_use(uid)
    _processing.add(uid)
    try:
        proc = await msg.reply("Processing Please wait...\n[1/2] Val***te***...")
        if not braintree.luhn_ok(card.split("|")[0]):
            await proc.edit_text(
                "『 𝑰𝑵𝑽𝑨𝑳𝑰𝑫 』 ✖\n\n"
                f"➤ {_b('Card')} ⌇ <code>{card}</code>\n"
                f"➤ {_b('Response')} ⌇ Card number is invalid",
                parse_mode=ParseMode.HTML,
            )
            return
        await proc.edit_text("Processing Please wait...\n[1/2] Val***te***... done\n[2/2] Str**e***...")
        try:
            r = await asyncio.get_event_loop().run_in_executor(
                None, stripe.check_card_stripe, card, HCAPTCHA_TOKEN, XSrf_TOKEN
            )
        except Exception:
            await proc.edit_text(
                "『 𝑬𝑹𝑹𝑶𝑹 』 ⚠️\n\n"
                f"➤ {_b('Card')} ⌇ <code>{card}</code>\n"
                f"➤ {_b('Gateway')} ⌇ Stripe $0.5\n"
                f"➤ {_b('Response')} ⌇ Internal error, try again",
                parse_mode=ParseMode.HTML,
            )
            return
        await proc.edit_text(_build_ui(card, r, "Stripe $0.5"), parse_mode=ParseMode.HTML)
    finally:
        _processing.discard(uid)


async def handle_gen(msg: Message):
    src = _get_command_text(msg)
    if not src:
        await msg.reply(
            "Usage : <code>/gen 443476</code>\n"
            "With expiry : <code>/gen 443476|01|2029</code>\n"
            "With CVV : <code>/gen 443476|01|2029|123</code>\n"
            "With amount : <code>/gen 443476 50</code>",
            parse_mode=ParseMode.HTML,
        )
        return
    first = src.split()[0]
    parts = first.split("|")
    bin_str = parts[0]
    mes = parts[1] if len(parts) > 1 else None
    ano = parts[2] if len(parts) > 2 else None
    cvv = parts[3] if len(parts) > 3 else None
    amount = 10
    try:
        amount = int(src.split()[1])
    except (IndexError, ValueError):
        pass
    if amount > 10000:
        await msg.reply("Limit Reached — maximum amount is 10000")
        return
    proc = await msg.reply("Generating...")
    t0 = time.time()
    cards = await asyncio.get_event_loop().run_in_executor(
        None, tools.generate_cards, bin_str, amount, mes, ano, cvv
    )
    if not cards:
        await proc.edit_text("Invalid BIN format")
        return
    info = await asyncio.get_event_loop().run_in_executor(None, braintree.lookup_bin_full, bin_str[:6])
    brand = info.get("brand", "UNKNOWN")
    typ = info.get("type", "UNKNOWN")
    level = info.get("level", "UNKNOWN")
    bank = info.get("bank", "GENERIC")
    country = info.get("country", "Unknown")
    flag = info.get("flag", "")
    elapsed = time.time() - t0
    if amount == 10:
        blocks = "\n".join(f"<code>{c}</code>" for c in cards)
        text = (
            f"⊗ 𝐂𝐂 𝐆𝐞𝐧𝐚𝐫𝐚𝐭𝐞𝐝 𝐒𝐮𝐜𝐜𝐞𝐬𝐬𝐟𝐮𝐥𝐥𝐲 ⊗\n"
            f"𝗕𝗶𝗻: <code>{bin_str}</code>\n"
            f"𝗔𝗺𝗼𝘂𝗻𝘁: <code>{amount}</code>\n\n"
            f"{blocks}\n"
            f"𝗜𝗻𝗳𝗼: <code>{brand} - {typ} - {level}</code>\n"
            f"𝗕𝗮𝗻𝗸: <code>{bank}</code> 🏛\n"
            f"𝗖𝗼𝘂𝗻𝘁𝗿𝘆: <code>{country} - {flag}</code>\n\n"
            f"𝗧𝗶𝗺𝗲: <code>{elapsed:.2f} ꜱᴇᴄᴏɴᴅꜱ</code>\n"
            f"𝗚𝗲𝗻 𝗕𝘆: <a href='tg://user?id={msg.from_user.id}'>{msg.from_user.first_name}</a>"
        )
        await proc.edit_text(text, parse_mode=ParseMode.HTML)
    else:
        await proc.edit_text(
            f"Generated {amount} cards for BIN <code>{bin_str}</code>\n"
            f"Info: <code>{brand} - {typ} - {level}</code>\n"
            f"Bank: <code>{bank}</code> 🏛\n"
            f"Country: <code>{country} - {flag}</code>\n"
            f"Time: <code>{elapsed:.2f}s</code>\n\n"
            + "\n".join(f"<code>{c}</code>" for c in cards[:50]),
            parse_mode=ParseMode.HTML,
        )


async def handle_bin(msg: Message):
    src = _get_command_text(msg)
    if not src:
        await msg.reply("Usage : <code>/bin 123456</code>", parse_mode=ParseMode.HTML)
        return
    bin_str = extract_bin(src)
    if not bin_str:
        await msg.reply("Invalid BIN — send 6 digit BIN or full card number")
        return
    proc = await msg.reply("Fetching BIN info...")
    info = await asyncio.get_event_loop().run_in_executor(None, braintree.lookup_bin_full, bin_str)
    if not info:
        await proc.edit_text("BIN info not found")
        return
    brand = info.get("brand", "UNKNOWN")
    typ = info.get("type", "UNKNOWN")
    level = info.get("level", "UNKNOWN")
    bank = info.get("bank", "GENERIC")
    country = info.get("country", "Unknown")
    flag = info.get("flag", "")
    currency = info.get("currency", "")
    text = (
        f"『 𝑩𝑰𝑵 𝑰𝑵𝑭𝑶 』 🔎\n"
        f"\n"
        f"➤ {_b('BIN')} ⌇ <code>{bin_str}</code>\n"
        f"➤ {_b('Brand')} ⌇ {brand}\n"
        f"➤ {_b('Type')} ⌇ {typ}\n"
        f"➤ {_b('Level')} ⌇ {level}\n"
        f"➤ {_b('Bank')} ⌇ {bank} 🏛\n"
        f"➤ {_b('Country')} ⌇ {country} {flag}\n"
        f"➤ {_b('Currency')} ⌇ {currency}\n"
    )
    await proc.edit_text(text, parse_mode=ParseMode.HTML)


async def handle(request):
    return web.Response(text="Bot is running!")


async def main():
    bot = Bot(token=BOT_TOKEN, default=DefaultBotProperties(parse_mode=ParseMode.HTML))

    port = int(os.environ.get("PORT", 8080))
    app = web.Application()
    app.router.add_get("/", handle)
    app.router.add_get("/health", handle)
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "0.0.0.0", port)
    await site.start()

    await dp.start_polling(bot)


if __name__ == "__main__":
    asyncio.run(main())

import os
import html
import io
import sys
import logging
import requests
import threading
from http.server import HTTPServer, BaseHTTPRequestHandler

sys.path.insert(0, os.path.dirname(__file__))
from decoder import full_decode

from telegram import Update, ReplyKeyboardMarkup, KeyboardButton
from telegram.ext import (
    Application, CommandHandler, MessageHandler,
    filters, ContextTypes, ConversationHandler
)

logging.basicConfig(
    format="%(asctime)s [%(levelname)s] %(message)s",
    level=logging.INFO
)
logger = logging.getLogger(__name__)

BOT_TOKEN = os.environ.get("BOT_TOKEN")

WAITING_FOR_DECODE  = 1
WAITING_FOR_SOURCE  = 2
WAITING_FOR_ENCRYPT = 3

MAIN_MENU = ReplyKeyboardMarkup(
    [
        [KeyboardButton("🌐 Source Code"),   KeyboardButton("🔒 HTML Decode")],
        [KeyboardButton("🔥 Firebase"),      KeyboardButton("🐙 GitHub")],
        [KeyboardButton("🔒 HTML Encrypt"),  KeyboardButton("🔍 Find User")],
        [KeyboardButton("👤 User Info"),     KeyboardButton("📊 Stats")],
        [KeyboardButton("ℹ️ Bot Info"),      KeyboardButton("📞 Contact")],
    ],
    resize_keyboard=True,
)

FETCH_HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/120.0.0.0 Safari/537.36"
    )
}


# ── helpers ──────────────────────────────────────────────────────────────────

def _buf(content: str, filename: str) -> io.BytesIO:
    buf = io.BytesIO(content.encode("utf-8"))
    buf.name = filename
    return buf


async def _send_file(update: Update, content: str, filename: str, caption: str):
    buf = _buf(content, filename)
    await update.message.reply_document(
        document=buf,
        filename=filename,
        caption=caption[:1020],
        reply_markup=MAIN_MENU,
    )


async def _download_file(update: Update, context: ContextTypes.DEFAULT_TYPE) -> str | None:
    """Download file attachment and return its text content, or None."""
    msg = update.message
    doc = msg.document
    if doc is None:
        return None
    allowed = {".php", ".html", ".htm", ".txt", ".js"}
    ext = os.path.splitext(doc.file_name or "")[1].lower()
    if ext not in allowed and doc.mime_type not in (
        "text/plain", "text/html", "application/x-php",
        "application/octet-stream", "application/php"
    ):
        return None
    tg_file = await context.bot.get_file(doc.file_id)
    buf = io.BytesIO()
    await tg_file.download_to_memory(buf)
    buf.seek(0)
    raw = buf.read()
    for enc in ("utf-8", "latin-1", "cp1252"):
        try:
            return raw.decode(enc)
        except Exception:
            pass
    return raw.decode("utf-8", errors="replace")


# ── /start ────────────────────────────────────────────────────────────────────

async def start(update: Update, context: ContextTypes.DEFAULT_TYPE):
    welcome_text = (
        "✨ 👾 VERSION X BOT ✨\n\n"
        "স্বাগতম • V E R S I O N • X 👋\n\n"
        "নিচের বাতামগুলো থেকে টুল সিলেক্ট করুন:"
    )
    photo_path = os.path.join(os.path.dirname(__file__), "welcome.jpg")
    if os.path.exists(photo_path):
        with open(photo_path, "rb") as photo:
            await update.message.reply_photo(
                photo=photo, caption=welcome_text, reply_markup=MAIN_MENU
            )
    else:
        await update.message.reply_text(welcome_text, reply_markup=MAIN_MENU)


# ── HTML Decode ───────────────────────────────────────────────────────────────

async def html_decode_ask(update: Update, context: ContextTypes.DEFAULT_TYPE):
    await update.message.reply_text(
        "🔒 *HTML Decode — Multi-Layer*\n\n"
        "তিনটি উপায়ে পাঠাতে পারো:\n\n"
        "1️⃣ *URL* দাও → পেজের source নিয়ে decode করব\n"
        "2️⃣ *File attach* করো → `.php` `.html` `.txt` `.js` file\n"
        "3️⃣ *Code paste* করো → সরাসরি code লিখে পাঠাও\n\n"
        "⚠️ বড় file হলে অবশ্যই file attach করে পাঠাও!\n\n"
        "✅ *Supported obfuscation types:*\n"
        "• PHPKobo (stream-cipher, base64 wrapper)\n"
        "• PHPKodo (gzinflate/rot13/base64 chains)\n"
        "• PHPCabbo (variable obfuscation)\n"
        "• Dean Edwards Packer (p,a,c,k,e,r)\n"
        "• JS Obfuscator.io (\\_0x hex strings)\n"
        "• eval(atob) • eval(unescape)\n"
        "• document.write(atob/unescape)\n"
        "• var \\_sec = atob(...) pattern\n"
        "• String.fromCharCode(...)\n"
        "• Raw Base64 • gzinflate • str\\_rot13\n"
        "• HTML entities • Hex/Unicode (\\\\xNN \\\\uNNNN)\n"
        "• URL encoding (%XX)\n"
        "• Multi-layer (up to 20 passes) ✅\n\n"
        "বাতিল করতে /cancel",
        parse_mode="Markdown",
    )
    return WAITING_FOR_DECODE


async def _run_decode(update: Update, raw: str, source_label: str):
    """Decode raw content and send result as .html file."""
    logger.info("Decoding %d chars from %s", len(raw), source_label)
    decoded, methods = full_decode(raw)
    logger.info("Methods applied: %s", methods)

    changed = decoded != raw
    methods_text = "\n".join(f"  • {m}" for m in methods)

    if not changed:
        caption = (
            "⚠️ *Decode করা যায়নি*\n\n"
            "কোনো obfuscation pattern পাওয়া যায়নি।\n"
            "File টি হয়তো:\n"
            "  • আগে থেকেই plain code\n"
            "  • অন্য ধরনের obfuscation\n\n"
            f"🔍 Tried:\n{methods_text}"
        )
    else:
        caption = f"✅ *Decode সম্পন্ন!*\n\n🔍 Applied:\n{methods_text}"

    await _send_file(update, decoded, "decoded.html", caption)


async def html_decode_process(update: Update, context: ContextTypes.DEFAULT_TYPE):
    msg = update.message

    # Case 1: File attached
    if msg.document:
        content = await _download_file(update, context)
        if content is None:
            await msg.reply_text(
                "❌ শুধু `.php` `.html` `.txt` `.js` file পাঠাও।",
                reply_markup=MAIN_MENU,
            )
            return ConversationHandler.END
        status = await msg.reply_text("⚙️ File পড়ছি ও decode করছি...")
        await _run_decode(update, content, "file")
        await status.delete()
        return ConversationHandler.END

    # Case 2: Text (URL or pasted code)
    text = (msg.text or "").strip()
    if not text:
        await msg.reply_text("❌ কিছু পাঠাও।", reply_markup=MAIN_MENU)
        return ConversationHandler.END

    if text.startswith("http://") or text.startswith("https://"):
        status = await msg.reply_text("⏳ URL থেকে source নিচ্ছি...")
        try:
            resp = requests.get(text, headers=FETCH_HEADERS, timeout=20)
            resp.raise_for_status()
            raw = resp.content.decode("utf-8", errors="replace")
        except Exception as e:
            await status.edit_text(f"❌ ত্রুটি: {e}")
            await msg.reply_text("Menu:", reply_markup=MAIN_MENU)
            return ConversationHandler.END
        await status.edit_text("⚙️ Decode করছি...")
        await _run_decode(update, raw, "url")
        await status.delete()
    else:
        if len(text) >= 4090:
            await msg.reply_text(
                "⚠️ Text অনেক বড় — Telegram কেটে দিতে পারে!\n"
                "File attach করে পাঠানো ভালো।"
            )
        status = await msg.reply_text("⚙️ Decode করছি...")
        await _run_decode(update, text, "text")
        await status.delete()

    return ConversationHandler.END


# ── Source Code ───────────────────────────────────────────────────────────────

async def source_code_ask(update: Update, context: ContextTypes.DEFAULT_TYPE):
    await update.message.reply_text(
        "🌐 *Source Code Viewer*\n\n"
        "যেকোনো website-এর URL পাঠাও,\n"
        "সম্পূর্ণ source code file হিসেবে পাবে।\n\n"
        "বাতিল করতে /cancel",
        parse_mode="Markdown",
    )
    return WAITING_FOR_SOURCE


async def source_code_process(update: Update, context: ContextTypes.DEFAULT_TYPE):
    text = (update.message.text or "").strip()
    if not (text.startswith("http://") or text.startswith("https://")):
        await update.message.reply_text(
            "❌ সঠিক URL দাও (https:// দিয়ে শুরু)।", reply_markup=MAIN_MENU
        )
        return ConversationHandler.END

    status = await update.message.reply_text("⏳ source code নিচ্ছি...")
    try:
        resp = requests.get(text, headers=FETCH_HEADERS, timeout=20)
        resp.raise_for_status()
        source = resp.content.decode("utf-8", errors="replace")
    except Exception as e:
        await status.edit_text(f"❌ ত্রুটি: {e}")
        await update.message.reply_text("Menu:", reply_markup=MAIN_MENU)
        return ConversationHandler.END

    await status.delete()
    await _send_file(
        update, source, "source.html",
        f"✅ *Source Code*\n🔗 {text[:200]}\n\nসম্পূর্ণ source code।"
    )
    return ConversationHandler.END


# ── HTML Encrypt ──────────────────────────────────────────────────────────────

async def html_encrypt_ask(update: Update, context: ContextTypes.DEFAULT_TYPE):
    await update.message.reply_text(
        "🔒 *HTML Encrypt*\n\n"
        "HTML code পাঠাও — HTML entities দিয়ে encode করে দেব।\n\n"
        "বাতিল করতে /cancel",
        parse_mode="Markdown",
    )
    return WAITING_FOR_ENCRYPT


async def html_encrypt_process(update: Update, context: ContextTypes.DEFAULT_TYPE):
    msg = update.message

    # Support file attachment too
    if msg.document:
        content = await _download_file(update, context)
        if content:
            encoded = html.escape(content)
            await _send_file(update, encoded, "encoded.html", "✅ *HTML Encode সম্পন্ন!* (file থেকে)")
            return ConversationHandler.END

    text = (msg.text or "").strip()
    if not text:
        await msg.reply_text("❌ কিছু পাঠাও।", reply_markup=MAIN_MENU)
        return ConversationHandler.END

    encoded = html.escape(text)
    await _send_file(update, encoded, "encoded.html", "✅ *HTML Encode সম্পন্ন!*")
    return ConversationHandler.END


# ── Cancel ────────────────────────────────────────────────────────────────────

async def cancel(update: Update, context: ContextTypes.DEFAULT_TYPE):
    await update.message.reply_text("❌ বাতিল করা হয়েছে।", reply_markup=MAIN_MENU)
    return ConversationHandler.END


# ── Other menu buttons ────────────────────────────────────────────────────────

async def firebase_info(update: Update, context: ContextTypes.DEFAULT_TYPE):
    await update.message.reply_text(
        "🔥 *Firebase Tool*\n\nশীঘ্রই আসছে...\nStay tuned! 🚀",
        parse_mode="Markdown", reply_markup=MAIN_MENU
    )


async def github_info(update: Update, context: ContextTypes.DEFAULT_TYPE):
    await update.message.reply_text(
        "🐙 *GitHub Tool*\n\nশীঘ্রই আসছে...\nStay tuned! 🚀",
        parse_mode="Markdown", reply_markup=MAIN_MENU
    )


async def find_user(update: Update, context: ContextTypes.DEFAULT_TYPE):
    await update.message.reply_text(
        "🔍 *Find User*\n\nশীঘ্রই আসছে...\nStay tuned! 🚀",
        parse_mode="Markdown", reply_markup=MAIN_MENU
    )


async def user_info(update: Update, context: ContextTypes.DEFAULT_TYPE):
    user = update.effective_user
    info = (
        f"👤 *User Info*\n\n"
        f"🆔 ID: `{user.id}`\n"
        f"👤 নাম: {user.full_name}\n"
        f"📛 Username: @{user.username or 'নেই'}\n"
        f"🌐 ভাষা: {user.language_code or 'অজানা'}\n"
        f"🤖 Bot: {'হ্যাঁ' if user.is_bot else 'না'}\n"
        f"👑 Premium: {'হ্যাঁ' if getattr(user, 'is_premium', False) else 'না'}"
    )
    await update.message.reply_text(info, parse_mode="Markdown", reply_markup=MAIN_MENU)


async def stats(update: Update, context: ContextTypes.DEFAULT_TYPE):
    await update.message.reply_text(
        "📊 *Stats*\n\nশীঘ্রই আসছে...\nStay tuned! 🚀",
        parse_mode="Markdown", reply_markup=MAIN_MENU
    )


async def bot_info_cmd(update: Update, context: ContextTypes.DEFAULT_TYPE):
    await update.message.reply_text(
        "ℹ️ *Bot Info*\n\n"
        "🤖 নাম: VERSION X BOT\n"
        "📌 Version: X\n"
        "⚙️ Features:\n"
        "  • 🔒 HTML Decode (URL / File / Text)\n"
        "  • 🌐 Source Code Viewer\n"
        "  • 🔒 HTML Encrypt\n"
        "  • 👤 User Info\n"
        "  • 🔥 Firebase (coming soon)\n"
        "  • 🐙 GitHub (coming soon)\n"
        "  • 🔍 Find User (coming soon)\n"
        "  • 📊 Stats (coming soon)\n\n"
        "💬 Decode করতে পারে:\n"
        "PHPKodo • PHPCabbo • Base64 • gzinflate\n"
        "str\\_rot13 • HTML entities • Hex • URL encoding • JS eval/atob",
        parse_mode="Markdown", reply_markup=MAIN_MENU,
    )


async def contact(update: Update, context: ContextTypes.DEFAULT_TYPE):
    await update.message.reply_text(
        "📞 *Contact*\n\nশীঘ্রই আসছে...\nStay tuned! 🚀",
        parse_mode="Markdown", reply_markup=MAIN_MENU
    )


# ── Health Check Server (Render free tier এর জন্য) ───────────────────────────

class HealthHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"OK")

    def log_message(self, *args):
        pass


def run_health_server():
    port = int(os.environ.get("PORT", 8080))
    server = HTTPServer(("0.0.0.0", port), HealthHandler)
    logger.info("Health server running on port %d", port)
    server.serve_forever()


# ── Main ──────────────────────────────────────────────────────────────────────

def main():
    threading.Thread(target=run_health_server, daemon=True).start()

    app = Application.builder().token(BOT_TOKEN).build()

    # Conversation: HTML Decode
    decode_conv = ConversationHandler(
        entry_points=[MessageHandler(filters.Regex("^🔒 HTML Decode$"), html_decode_ask)],
        states={
            WAITING_FOR_DECODE: [
                MessageHandler(filters.Document.ALL, html_decode_process),
                MessageHandler(filters.TEXT & ~filters.COMMAND, html_decode_process),
            ],
        },
        fallbacks=[CommandHandler("cancel", cancel)],
    )

    # Conversation: Source Code
    source_conv = ConversationHandler(
        entry_points=[MessageHandler(filters.Regex("^🌐 Source Code$"), source_code_ask)],
        states={
            WAITING_FOR_SOURCE: [
                MessageHandler(filters.TEXT & ~filters.COMMAND, source_code_process),
            ]
        },
        fallbacks=[CommandHandler("cancel", cancel)],
    )

    # Conversation: HTML Encrypt
    encrypt_conv = ConversationHandler(
        entry_points=[MessageHandler(filters.Regex("^🔒 HTML Encrypt$"), html_encrypt_ask)],
        states={
            WAITING_FOR_ENCRYPT: [
                MessageHandler(filters.Document.ALL, html_encrypt_process),
                MessageHandler(filters.TEXT & ~filters.COMMAND, html_encrypt_process),
            ]
        },
        fallbacks=[CommandHandler("cancel", cancel)],
    )

    app.add_handler(CommandHandler("start", start))
    app.add_handler(decode_conv)
    app.add_handler(source_conv)
    app.add_handler(encrypt_conv)

    app.add_handler(MessageHandler(filters.Regex("^🔥 Firebase$"),     firebase_info))
    app.add_handler(MessageHandler(filters.Regex("^🐙 GitHub$"),       github_info))
    app.add_handler(MessageHandler(filters.Regex("^🔍 Find User$"),    find_user))
    app.add_handler(MessageHandler(filters.Regex("^👤 User Info$"),    user_info))
    app.add_handler(MessageHandler(filters.Regex("^📊 Stats$"),        stats))
    app.add_handler(MessageHandler(filters.Regex("^ℹ️ Bot Info$"),     bot_info_cmd))
    app.add_handler(MessageHandler(filters.Regex("^📞 Contact$"),      contact))

    logger.info("✅ Bot চালু হয়েছে...")
    print("✅ Bot চালু হয়েছে...")
    app.run_polling(allowed_updates=Update.ALL_TYPES)


if __name__ == "__main__":
    main()

"""GAB-X Security Service - a Telegram moderation bot built on aiogram 3.

Features
- Gemini AI moderation of text and photos (spam, advertisement, abuse, scam).
- Auto protection: flood control, warning ladder, auto mute and auto ban.
- Suspicious bot detection for newly added bots.
- Commands: /start /ban /unban /mute /unmute /warn /warnings /kick
  plus /panel /stats /logs /addsuper /delsuper /help.
- CEO (owner) control over every connected group and channel.
- Super Admins with global rights, group admins limited to their own chat.
- All chat commands work only in connected chats, for chat admins and staff.
- CEO-only private panel: chat list, chat details and removing the bot from a chat.
- Separate chat panel for group admins with live statistics and logs.
- Uzbek, Russian and English interface.
- SQLite storage, webhook (Render) and polling (local) runtime.

Environment variables
- BOT_TOKEN            required, Telegram bot token
- GEMINI_API_KEY       optional, Gemini API key (fallback scanner is used without it)
- GEMINI_MODEL         default gemini-3.5-flash-lite
- CEO_ID               default 847670656
- DB_PATH              default gabx.db
- WEBHOOK_BASE_URL     public https URL of this service; empty means polling
- WEBHOOK_SECRET       optional secret for the webhook path
- WEBHOOK_PATH         default /webhook
- PORT                 default 8080
- WARN_LIMIT           default 3
- AUTO_MUTE_MINUTES    default 15
- FLOOD_LIMIT          default 6 messages
- FLOOD_WINDOW         default 10 seconds
"""

from __future__ import annotations

import asyncio
import html
import logging
import os
import re
import sys
import time
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from io import BytesIO
from typing import Any, Optional

from aiogram import Bot, Dispatcher, F, Router
from aiogram.client.default import DefaultBotProperties
from aiogram.enums import ChatMemberStatus, ChatType, ParseMode
from aiogram.exceptions import TelegramAPIError, TelegramBadRequest, TelegramForbiddenError
from aiogram.filters import Command, CommandStart
from aiogram.types import (
    BotCommand,
    CallbackQuery,
    ChatMemberUpdated,
    ChatPermissions,
    ErrorEvent,
    InlineKeyboardButton,
    InlineKeyboardMarkup,
    LinkPreviewOptions,
    Message,
    User,
)
from aiogram.webhook.aiohttp_server import SimpleRequestHandler, setup_application
from aiohttp import web

from database import Database
from gemini import GeminiModerator, ModerationResult

# --------------------------------------------------------------------- config

def _env_int(name: str, default: int) -> int:
    raw = os.getenv(name, "").strip()
    if not raw:
        return default
    try:
        return int(raw)
    except ValueError:
        logging.getLogger(__name__).warning("Bad value for %s: %s", name, raw)
        return default


BOT_TOKEN = os.getenv("BOT_TOKEN", "").strip()
GEMINI_API_KEY = os.getenv("GEMINI_API_KEY", "").strip()
GEMINI_MODEL = os.getenv("GEMINI_MODEL", "gemini-3.5-flash-lite").strip()
CEO_ID = _env_int("CEO_ID", 847670656)
# CEO_ID=0 (or a negative value) turns the CEO role off: no CEO panel,
# no CEO-only commands and no CEO notifications.
CEO_ENABLED = CEO_ID > 0
DB_PATH = os.getenv("DB_PATH", "gabx.db").strip() or "gabx.db"
# BOT_BRAND replaces the "GAB-X" name in every user-facing text (3 languages).
BOT_BRAND = os.getenv("BOT_BRAND", "GAB-X").strip() or "GAB-X"
WEBHOOK_BASE_URL = os.getenv("WEBHOOK_BASE_URL", "").strip().rstrip("/")
WEBHOOK_SECRET = os.getenv("WEBHOOK_SECRET", "").strip()
WEBHOOK_PATH = os.getenv("WEBHOOK_PATH", "/webhook").strip() or "/webhook"
if not WEBHOOK_PATH.startswith("/"):
    WEBHOOK_PATH = "/" + WEBHOOK_PATH
PORT = _env_int("PORT", 8080)
WARN_LIMIT = max(1, _env_int("WARN_LIMIT", 3))
AUTO_MUTE_MINUTES = max(1, _env_int("AUTO_MUTE_MINUTES", 15))
FLOOD_LIMIT = max(2, _env_int("FLOOD_LIMIT", 6))
FLOOD_WINDOW = max(2, _env_int("FLOOD_WINDOW", 10))
MAX_MUTE_DAYS = 365
DEFAULT_LANG = "uz"
LANGUAGES = ("uz", "ru", "en")
LANG_NAMES = {"uz": "O'zbekcha", "ru": "Русский", "en": "English"}

logging.basicConfig(
    level=os.getenv("LOG_LEVEL", "INFO").upper(),
    format="%(asctime)s | %(levelname)-8s | %(name)s | %(message)s",
)
log = logging.getLogger("gabx")

# ---------------------------------------------------------------------- texts

TEXTS: dict[str, dict[str, str]] = {
    "uz": {
        "welcome_title": "🛡 <b>GAB-X XAVFSIZLIK XIZMATI</b>",
        "welcome_text": (
            "Spam, reklama, haqorat va firibgarlikdan himoya.\n\n"
            "Botni guruhingiz yoki kanalingizga qo'shing — himoya darhol boshlanadi.\n\n"
            "<b>Buyruqlar:</b>\n"
            "/ban /unban /mute /unmute /warn /warnings /kick\n"
            "/panel /stats /logs /help"
        ),
        "btn_add": "➕ Guruhga qo'shish",
        "btn_panel": "🛠 Boshqaruv paneli",
        "btn_stats": "📊 Statistika",
        "btn_chats": "🗂 Chatlar",
        "btn_staff": "👑 Adminlar",
        "btn_logs": "📝 Loglar",
        "btn_settings": "⚙️ Sozlamalar",
        "btn_back": "⬅️ Orqaga",
        "btn_refresh": "🔄 Yangilash",
        "btn_close": "✖️ Yopish",
        "btn_antispam": "🛡 Spam himoyasi: {state}",
        "lang_prompt": "🌐 Tilni tanlang:",
        "lang_saved": "✅ Til o'zgartirildi.",
        "state_on": "yoqilgan",
        "state_off": "o'chirilgan",
        "group_welcome": (
            "🛡 <b>GAB-X xavfsizlik xizmati</b> ushbu chatga ulandi.\n"
            "Meni admin qiling («Xabarlarni o'chirish» va «A'zolarni cheklash») — "
            "himoya avtomatik ishlaydi.\n\nBoshqaruv: /panel"
        ),
        "need_rights": "⚠️ Menga admin huquqi bering: «Xabarlarni o'chirish» va «A'zolarni cheklash».",
        "not_admin": "⛔ Bu buyruq faqat guruh adminlari uchun.",
        "staff_only": "⛔ Bu buyruq faqat CEO va Super Adminlar uchun.",
        "ceo_only": "⛔ Bu buyruq faqat CEO uchun.",
        "ceo_disabled": "ℹ️ Bu botda CEO yo'q. Boshqaruv guruh adminlarida.",
        "group_only": "ℹ️ Bu buyruq faqat guruhda ishlaydi.",
        "private_only": "ℹ️ Bu buyruq faqat bot bilan shaxsiy chatda ishlaydi.",
        "need_target": "⚠️ Foydalanuvchini tanlang: xabariga javob bering yoki ID / @username yozing.",
        "protected_user": "🛡 Bu foydalanuvchi himoyalangan: CEO, Super Admin yoki guruh admini.",
        "user_not_found": "⚠️ Foydalanuvchi topilmadi yoki guruhda yo'q.",
        "reason_none": "ko'rsatilmagan",
        "ban_ok": "🔨 <b>{name}</b> guruhdan ban qilindi.\nSabab: {reason}",
        "unban_ok": "✅ <b>{name}</b> bandan chiqarildi.",
        "mute_ok": "🔇 <b>{name}</b> mute qilindi: {duration}.\nSabab: {reason}",
        "unmute_ok": "🔊 <b>{name}</b> mute'dan chiqarildi.",
        "kick_ok": "👢 <b>{name}</b> guruhdan chiqarildi.",
        "warn_ok": "⚠️ <b>{name}</b> ogohlantirildi ({count}/{limit}).\nSabab: {reason}",
        "warn_banned": "🚫 <b>{name}</b> {limit} ta ogohlantirish oldi va ban qilindi.\nSabab: {reason}",
        "warnings_title": "⚠️ <b>Ogohlantirishlar</b>\nFoydalanuvchi: <b>{name}</b>\nJami: {count}/{limit}\n\n{items}",
        "warnings_empty": "✅ <b>{name}</b> uchun ogohlantirish yo'q.",
        "warnings_cleared": "🧽 <b>{name}</b> ogohlantirishlari tozalandi.",
        "bad_duration": "⚠️ Vaqt formati noto'g'ri. Misol: 10m, 2h, 1d.",
        "action_error": "❌ Amal bajarilmadi: {error}",
        "auto_deleted": "🧹 <b>{category}</b> aniqlandi, xabar o'chirildi.\n<b>{name}</b> ogohlantirildi ({count}/{limit}).\nAI: {reason}",
        "auto_muted": "🔇 <b>{name}</b> {duration} ga mute qilindi.\nSabab: {reason}",
        "auto_banned": "🚫 <b>{name}</b> ban qilindi.\nSabab: {reason}",
        "flood_muted": "🌊 <b>{name}</b> juda ko'p xabar yubordi — {duration} mute.",
        "bot_kicked": "🤖 Shubhali bot chiqarildi: <b>{name}</b>\nQo'shgan: {adder} (admin emas).",
        "bot_added": "🤖 Chatga bot qo'shildi: <b>{name}</b>\nQo'shgan: {adder}.",
        "chat_connected": "➕ <b>Yangi chat ulandi</b>\nNomi: {title}\nTuri: {ctype}\nID: <code>{chat_id}</code>\nVaqt: {when} UTC",
        "chat_disconnected": "➖ <b>Chat uzildi</b>\nNomi: {title}\nID: <code>{chat_id}</code>",
        "chat_promoted": "⬆️ <b>Bot admin bo'ldi</b>\nNomi: {title}\nID: <code>{chat_id}</code>",
        "ceo_ban_alert": "🚫 <b>Avtomatik ban</b>\nChat: {title}\nFoydalanuvchi: {name} (<code>{user_id}</code>)\nSabab: {reason}",
        "channel_deleted": "🧹 <b>Kanal posti o'chirildi</b>\nKanal: {title}\nSabab: {reason}",
        "panel_title": "🛠 <b>GAB-X boshqaruv paneli</b>\nRol: <b>{role}</b>\n\n{stats}",
        "panel_group_title": "🛠 <b>GAB-X chat paneli</b>\nChat: <b>{title}</b>\n\n{stats}",
        "stats_block": (
            "🗂 Chatlar: <b>{chats}</b> (faol: {active})\n"
            "👤 Foydalanuvchilar: <b>{users}</b>\n"
            "👑 Adminlar: <b>{staff}</b>\n"
            "⚠️ Ogohlantirishlar: <b>{warnings}</b>\n"
            "🤖 Avto-harakatlar: <b>{actions}</b>\n"
            "📝 Loglar: <b>{logs}</b>"
        ),
        "group_stats_block": (
            "👥 A'zolar: <b>{members}</b>\n"
            "⚠️ Ogohlantirishlar: <b>{warnings}</b>\n"
            "📝 Loglar: <b>{logs}</b>\n"
            "🛡 Spam himoyasi: <b>{antispam}</b>\n"
            "🤖 AI: <b>{ai}</b>"
        ),
        "chats_title": "🗂 <b>Chatlar</b> (jami: {count})\n\n{items}",
        "chats_empty": "Hozircha chatlar yo'q.",
        "staff_title": "👑 <b>Adminlar</b>\n\n{items}",
        "staff_empty": "Super Adminlar yo'q.",
        "logs_title": "📝 <b>Oxirgi loglar</b>\n\n{items}",
        "logs_empty": "Loglar yo'q.",
        "settings_title": "⚙️ <b>Sozlamalar</b>\n\n{items}",
        "settings_block": (
            "Ogohlantirish chegarasi: <b>{warn_limit}</b>\n"
            "Avto-mute: <b>{mute} daqiqa</b>\n"
            "Flood: <b>{flood} xabar / {window} soniya</b>\n"
            "AI model: <b>{model}</b>\n"
            "AI holati: <b>{ai}</b>\n"
            "Baza: <code>{db}</code>\n\n"
            "Chat sozlamalari guruh panelida o'zgartiriladi."
        ),
        "no_access": "⛔ Ruxsat yo'q.",
        "stale_panel": "Panel eskirgan. /panel ni qayta yuboring.",
        "super_added": "✅ <b>{name}</b> (<code>{user_id}</code>) Super Admin qilindi.",
        "super_removed": "✅ <b>{name}</b> (<code>{user_id}</code>) Super Adminlikdan chiqarildi.",
        "super_missing": "⚠️ Bu foydalanuvchi Super Admin emas.",
        "ceo_protected": "🛡 CEO hisobini o'zgartirib bo'lmaydi.",
        "self_target": "⚠️ O'zingizga qarshi amal ishlatib bo'lmaydi.",
        "btn_leave": "❌ Botni chatdan chiqarish",
        "leave_confirm": "⚠️ Bot <b>{title}</b> chatidan chiqarilsinmi?\nHimoya to'xtaydi.",
        "btn_yes": "✅ Ha, chiqarish",
        "btn_no": "↩️ Yo'q",
        "leave_done": "✅ Bot <b>{title}</b> chatidan chiqarildi.",
        "leave_failed": "❌ Chiqarib bo'lmadi: {error}",
        "chats_page": "🗂 <b>Chatlar</b> — sahifa {page}/{pages} (jami: {count})",
        "chat_detail": "🗂 <b>{title}</b>\n\nID: <code>{chat_id}</code>\nTuri: {ctype}\nTil: {chat_lang}\nHolat: {state}\nA'zolar: {members}\nOgohlantirishlar: {warnings}\nLoglar: {logs}\nUlangan: {created} UTC",
        "cat_spam": "spam",
        "cat_advertisement": "reklama",
        "cat_abuse": "haqorat yoki taqiqlangan kontent",
        "cat_scam": "firibgarlik",
        "cat_none": "toza",
        "help_title": "📖 <b>GAB-X buyruqlari</b>",
        "help_text": (
            "<b>Moderatsiya (admin):</b>\n"
            "/ban — ban qilish (javob yoki ID)\n"
            "/unban — bandan chiqarish\n"
            "/mute [vaqt] — mute, masalan /mute 30m\n"
            "/unmute — mute'dan chiqarish\n"
            "/warn [sabab] — ogohlantirish\n"
            "/warnings — ogohlantirishlar ro'yxati\n"
            "/kick — guruhdan chiqarish\n\n"
            "<b>Boshqaruv:</b>\n"
            "/panel — panel\n"
            "/stats — statistika\n"
            "/logs — loglar\n"
            "/help — yordam"
        ),
        "help_ceo": (
            "\n<b>CEO:</b>\n"
            "/addsuper — Super Admin qo'shish\n"
            "/delsuper — Super Adminni olish"
        ),
        "role_ceo": "CEO",
        "role_superadmin": "Super Admin",
        "role_admin": "Guruh admini",
        "log_line": "• <code>{time}</code> | <b>{action}</b> | {details}",
        "chat_line": "• <b>{title}</b>\n  <code>{chat_id}</code> | {ctype} | {lang} | {state}",
        "staff_line": "• {role} — <b>{name}</b> <code>{user_id}</code>",
        "warn_item": "{date} — {reason}",
        "start_group_hint": "Panel: /panel • Yordam: /help",
    },
    "ru": {
        "welcome_title": "🛡 <b>GAB-X СЛУЖБА БЕЗОПАСНОСТИ</b>",
        "welcome_text": (
            "Защита от спама, рекламы, оскорблений и мошенничества.\n\n"
            "Добавьте бота в группу или канал — защита начнётся сразу.\n\n"
            "<b>Команды:</b>\n"
            "/ban /unban /mute /unmute /warn /warnings /kick\n"
            "/panel /stats /logs /help"
        ),
        "btn_add": "➕ Добавить в группу",
        "btn_panel": "🛠 Панель управления",
        "btn_stats": "📊 Статистика",
        "btn_chats": "🗂 Чаты",
        "btn_staff": "👑 Админы",
        "btn_logs": "📝 Логи",
        "btn_settings": "⚙️ Настройки",
        "btn_back": "⬅️ Назад",
        "btn_refresh": "🔄 Обновить",
        "btn_close": "✖️ Закрыть",
        "btn_antispam": "🛡 Защита от спама: {state}",
        "lang_prompt": "🌐 Выберите язык:",
        "lang_saved": "✅ Язык изменён.",
        "state_on": "вкл",
        "state_off": "выкл",
        "group_welcome": (
            "🛡 <b>GAB-X</b> подключён к этому чату.\n"
            "Сделайте меня админом («Удаление сообщений» и «Блокировка участников») — "
            "защита заработает автоматически.\n\nПанель: /panel"
        ),
        "need_rights": "⚠️ Дайте мне права админа: «Удаление сообщений» и «Блокировка участников».",
        "not_admin": "⛔ Команда доступна только админам группы.",
        "staff_only": "⛔ Команда доступна только CEO и Супер Админам.",
        "ceo_only": "⛔ Команда доступна только CEO.",
        "ceo_disabled": "ℹ️ В этом боте нет CEO. Управление у админов групп.",
        "group_only": "ℹ️ Команда работает только в группе.",
        "private_only": "ℹ️ Команда работает только в личном чате с ботом.",
        "need_target": "⚠️ Укажите пользователя: ответьте на сообщение или напишите ID / @username.",
        "protected_user": "🛡 Пользователь защищён: CEO, Супер Админ или админ группы.",
        "user_not_found": "⚠️ Пользователь не найден или его нет в группе.",
        "reason_none": "не указана",
        "ban_ok": "🔨 <b>{name}</b> забанен.\nПричина: {reason}",
        "unban_ok": "✅ <b>{name}</b> разбанен.",
        "mute_ok": "🔇 <b>{name}</b> заглушен: {duration}.\nПричина: {reason}",
        "unmute_ok": "🔊 <b>{name}</b> снова может писать.",
        "kick_ok": "👢 <b>{name}</b> удалён из группы.",
        "warn_ok": "⚠️ <b>{name}</b> получил предупреждение ({count}/{limit}).\nПричина: {reason}",
        "warn_banned": "🚫 <b>{name}</b> получил {limit} предупреждений и забанен.\nПричина: {reason}",
        "warnings_title": "⚠️ <b>Предупреждения</b>\nПользователь: <b>{name}</b>\nВсего: {count}/{limit}\n\n{items}",
        "warnings_empty": "✅ У <b>{name}</b> нет предупреждений.",
        "warnings_cleared": "🧽 Предупреждения <b>{name}</b> сброшены.",
        "bad_duration": "⚠️ Неверный формат времени. Пример: 10m, 2h, 1d.",
        "action_error": "❌ Действие не выполнено: {error}",
        "auto_deleted": "🧹 Обнаружено: <b>{category}</b>. Сообщение удалено.\n<b>{name}</b> получил предупреждение ({count}/{limit}).\nAI: {reason}",
        "auto_muted": "🔇 <b>{name}</b> заглушен на {duration}.\nПричина: {reason}",
        "auto_banned": "🚫 <b>{name}</b> забанен.\nПричина: {reason}",
        "flood_muted": "🌊 <b>{name}</b> отправил слишком много сообщений — мут {duration}.",
        "bot_kicked": "🤖 Подозрительный бот удалён: <b>{name}</b>\nДобавил: {adder} (не админ).",
        "bot_added": "🤖 В чат добавлен бот: <b>{name}</b>\nДобавил: {adder}.",
        "chat_connected": "➕ <b>Новый чат подключён</b>\nНазвание: {title}\nТип: {ctype}\nID: <code>{chat_id}</code>\nВремя: {when} UTC",
        "chat_disconnected": "➖ <b>Чат отключён</b>\nНазвание: {title}\nID: <code>{chat_id}</code>",
        "chat_promoted": "⬆️ <b>Бот стал админом</b>\nНазвание: {title}\nID: <code>{chat_id}</code>",
        "ceo_ban_alert": "🚫 <b>Авто-бан</b>\nЧат: {title}\nПользователь: {name} (<code>{user_id}</code>)\nПричина: {reason}",
        "channel_deleted": "🧹 <b>Пост канала удалён</b>\nКанал: {title}\nПричина: {reason}",
        "panel_title": "🛠 <b>Панель GAB-X</b>\nРоль: <b>{role}</b>\n\n{stats}",
        "panel_group_title": "🛠 <b>Панель чата GAB-X</b>\nЧат: <b>{title}</b>\n\n{stats}",
        "stats_block": (
            "🗂 Чаты: <b>{chats}</b> (активных: {active})\n"
            "👤 Пользователи: <b>{users}</b>\n"
            "👑 Админы: <b>{staff}</b>\n"
            "⚠️ Предупреждения: <b>{warnings}</b>\n"
            "🤖 Авто-действия: <b>{actions}</b>\n"
            "📝 Логи: <b>{logs}</b>"
        ),
        "group_stats_block": (
            "👥 Участники: <b>{members}</b>\n"
            "⚠️ Предупреждения: <b>{warnings}</b>\n"
            "📝 Логи: <b>{logs}</b>\n"
            "🛡 Защита: <b>{antispam}</b>\n"
            "🤖 AI: <b>{ai}</b>"
        ),
        "chats_title": "🗂 <b>Чаты</b> (всего: {count})\n\n{items}",
        "chats_empty": "Чатов пока нет.",
        "staff_title": "👑 <b>Админы</b>\n\n{items}",
        "staff_empty": "Супер Админов нет.",
        "logs_title": "📝 <b>Последние логи</b>\n\n{items}",
        "logs_empty": "Логов нет.",
        "settings_title": "⚙️ <b>Настройки</b>\n\n{items}",
        "settings_block": (
            "Порог предупреждений: <b>{warn_limit}</b>\n"
            "Авто-мут: <b>{mute} мин</b>\n"
            "Флуд: <b>{flood} сообщений / {window} сек</b>\n"
            "Модель AI: <b>{model}</b>\n"
            "Статус AI: <b>{ai}</b>\n"
            "База: <code>{db}</code>\n\n"
            "Настройки чата меняются в панели группы."
        ),
        "no_access": "⛔ Нет доступа.",
        "stale_panel": "Панель устарела. Отправьте /panel снова.",
        "super_added": "✅ <b>{name}</b> (<code>{user_id}</code>) стал Супер Админом.",
        "super_removed": "✅ <b>{name}</b> (<code>{user_id}</code>) больше не Супер Админ.",
        "super_missing": "⚠️ Этот пользователь не Супер Админ.",
        "ceo_protected": "🛡 Аккаунт CEO изменить нельзя.",
        "self_target": "⚠️ Нельзя применить это к себе.",
        "btn_leave": "❌ Убрать бота из чата",
        "leave_confirm": "⚠️ Убрать бота из чата <b>{title}</b>?\nЗащита остановится.",
        "btn_yes": "✅ Да, убрать",
        "btn_no": "↩️ Нет",
        "leave_done": "✅ Бот убран из чата <b>{title}</b>.",
        "leave_failed": "❌ Не удалось: {error}",
        "chats_page": "🗂 <b>Чаты</b> — страница {page}/{pages} (всего: {count})",
        "chat_detail": "🗂 <b>{title}</b>\n\nID: <code>{chat_id}</code>\nТип: {ctype}\nЯзык: {chat_lang}\nСтатус: {state}\nУчастники: {members}\nПредупреждения: {warnings}\nЛоги: {logs}\nПодключён: {created} UTC",
        "cat_spam": "спам",
        "cat_advertisement": "реклама",
        "cat_abuse": "оскорбление или запрещённый контент",
        "cat_scam": "мошенничество",
        "cat_none": "чисто",
        "help_title": "📖 <b>Команды GAB-X</b>",
        "help_text": (
            "<b>Модерация (админ):</b>\n"
            "/ban — бан (ответ или ID)\n"
            "/unban — разбан\n"
            "/mute [время] — мут, например /mute 30m\n"
            "/unmute — снять мут\n"
            "/warn [причина] — предупреждение\n"
            "/warnings — список предупреждений\n"
            "/kick — удалить из группы\n\n"
            "<b>Управление:</b>\n"
            "/panel — панель\n"
            "/stats — статистика\n"
            "/logs — логи\n"
            "/help — помощь"
        ),
        "help_ceo": (
            "\n<b>CEO:</b>\n"
            "/addsuper — добавить Супер Админа\n"
            "/delsuper — убрать Супер Админа"
        ),
        "role_ceo": "CEO",
        "role_superadmin": "Супер Админ",
        "role_admin": "Админ группы",
        "log_line": "• <code>{time}</code> | <b>{action}</b> | {details}",
        "chat_line": "• <b>{title}</b>\n  <code>{chat_id}</code> | {ctype} | {lang} | {state}",
        "staff_line": "• {role} — <b>{name}</b> <code>{user_id}</code>",
        "warn_item": "{date} — {reason}",
        "start_group_hint": "Панель: /panel • Помощь: /help",
    },
    "en": {
        "welcome_title": "🛡 <b>GAB-X SECURITY SERVICE</b>",
        "welcome_text": (
            "Protection from spam, advertising, abuse and scams.\n\n"
            "Add the bot to your group or channel — protection starts at once.\n\n"
            "<b>Commands:</b>\n"
            "/ban /unban /mute /unmute /warn /warnings /kick\n"
            "/panel /stats /logs /help"
        ),
        "btn_add": "➕ Add to group",
        "btn_panel": "🛠 Control panel",
        "btn_stats": "📊 Statistics",
        "btn_chats": "🗂 Chats",
        "btn_staff": "👑 Admins",
        "btn_logs": "📝 Logs",
        "btn_settings": "⚙️ Settings",
        "btn_back": "⬅️ Back",
        "btn_refresh": "🔄 Refresh",
        "btn_close": "✖️ Close",
        "btn_antispam": "🛡 Spam protection: {state}",
        "lang_prompt": "🌐 Choose a language:",
        "lang_saved": "✅ Language changed.",
        "state_on": "on",
        "state_off": "off",
        "group_welcome": (
            "🛡 <b>GAB-X security service</b> is connected to this chat.\n"
            "Make me an admin («Delete messages» and «Restrict members») — "
            "protection works automatically.\n\nPanel: /panel"
        ),
        "need_rights": "⚠️ Give me admin rights: «Delete messages» and «Restrict members».",
        "not_admin": "⛔ This command is for group admins only.",
        "staff_only": "⛔ This command is for the CEO and Super Admins only.",
        "ceo_only": "⛔ This command is for the CEO only.",
        "ceo_disabled": "ℹ️ This bot has no CEO. Group admins manage it.",
        "group_only": "ℹ️ This command works in groups only.",
        "private_only": "ℹ️ This command works in the bot's private chat only.",
        "need_target": "⚠️ Choose a user: reply to a message or write an ID / @username.",
        "protected_user": "🛡 This user is protected: CEO, Super Admin or group admin.",
        "user_not_found": "⚠️ User not found or not in this group.",
        "reason_none": "not specified",
        "ban_ok": "🔨 <b>{name}</b> banned.\nReason: {reason}",
        "unban_ok": "✅ <b>{name}</b> unbanned.",
        "mute_ok": "🔇 <b>{name}</b> muted for {duration}.\nReason: {reason}",
        "unmute_ok": "🔊 <b>{name}</b> unmuted.",
        "kick_ok": "👢 <b>{name}</b> kicked.",
        "warn_ok": "⚠️ <b>{name}</b> warned ({count}/{limit}).\nReason: {reason}",
        "warn_banned": "🚫 <b>{name}</b> reached {limit} warnings and was banned.\nReason: {reason}",
        "warnings_title": "⚠️ <b>Warnings</b>\nUser: <b>{name}</b>\nTotal: {count}/{limit}\n\n{items}",
        "warnings_empty": "✅ <b>{name}</b> has no warnings.",
        "warnings_cleared": "🧽 Warnings of <b>{name}</b> cleared.",
        "bad_duration": "⚠️ Bad time format. Example: 10m, 2h, 1d.",
        "action_error": "❌ Action failed: {error}",
        "auto_deleted": "🧹 <b>{category}</b> detected. Message deleted.\n<b>{name}</b> warned ({count}/{limit}).\nAI: {reason}",
        "auto_muted": "🔇 <b>{name}</b> muted for {duration}.\nReason: {reason}",
        "auto_banned": "🚫 <b>{name}</b> banned.\nReason: {reason}",
        "flood_muted": "🌊 <b>{name}</b> sent too many messages — muted for {duration}.",
        "bot_kicked": "🤖 Suspicious bot removed: <b>{name}</b>\nAdded by: {adder} (not an admin).",
        "bot_added": "🤖 Bot added to the chat: <b>{name}</b>\nAdded by: {adder}.",
        "chat_connected": "➕ <b>New chat connected</b>\nTitle: {title}\nType: {ctype}\nID: <code>{chat_id}</code>\nTime: {when} UTC",
        "chat_disconnected": "➖ <b>Chat disconnected</b>\nTitle: {title}\nID: <code>{chat_id}</code>",
        "chat_promoted": "⬆️ <b>Bot is now admin</b>\nTitle: {title}\nID: <code>{chat_id}</code>",
        "ceo_ban_alert": "🚫 <b>Automatic ban</b>\nChat: {title}\nUser: {name} (<code>{user_id}</code>)\nReason: {reason}",
        "channel_deleted": "🧹 <b>Channel post deleted</b>\nChannel: {title}\nReason: {reason}",
        "panel_title": "🛠 <b>GAB-X control panel</b>\nRole: <b>{role}</b>\n\n{stats}",
        "panel_group_title": "🛠 <b>GAB-X chat panel</b>\nChat: <b>{title}</b>\n\n{stats}",
        "stats_block": (
            "🗂 Chats: <b>{chats}</b> (active: {active})\n"
            "👤 Users: <b>{users}</b>\n"
            "👑 Admins: <b>{staff}</b>\n"
            "⚠️ Warnings: <b>{warnings}</b>\n"
            "🤖 Auto actions: <b>{actions}</b>\n"
            "📝 Logs: <b>{logs}</b>"
        ),
        "group_stats_block": (
            "👥 Members: <b>{members}</b>\n"
            "⚠️ Warnings: <b>{warnings}</b>\n"
            "📝 Logs: <b>{logs}</b>\n"
            "🛡 Protection: <b>{antispam}</b>\n"
            "🤖 AI: <b>{ai}</b>"
        ),
        "chats_title": "🗂 <b>Chats</b> (total: {count})\n\n{items}",
        "chats_empty": "No chats yet.",
        "staff_title": "👑 <b>Admins</b>\n\n{items}",
        "staff_empty": "No Super Admins.",
        "logs_title": "📝 <b>Latest logs</b>\n\n{items}",
        "logs_empty": "No logs.",
        "settings_title": "⚙️ <b>Settings</b>\n\n{items}",
        "settings_block": (
            "Warning limit: <b>{warn_limit}</b>\n"
            "Auto mute: <b>{mute} min</b>\n"
            "Flood: <b>{flood} messages / {window} sec</b>\n"
            "AI model: <b>{model}</b>\n"
            "AI status: <b>{ai}</b>\n"
            "Database: <code>{db}</code>\n\n"
            "Chat settings change in the group panel."
        ),
        "no_access": "⛔ No access.",
        "stale_panel": "Panel is outdated. Send /panel again.",
        "super_added": "✅ <b>{name}</b> (<code>{user_id}</code>) is now a Super Admin.",
        "super_removed": "✅ <b>{name}</b> (<code>{user_id}</code>) is no longer a Super Admin.",
        "super_missing": "⚠️ This user is not a Super Admin.",
        "ceo_protected": "🛡 The CEO account cannot be changed.",
        "self_target": "⚠️ You cannot use this on yourself.",
        "btn_leave": "❌ Remove bot from chat",
        "leave_confirm": "⚠️ Remove the bot from <b>{title}</b>?\nProtection will stop.",
        "btn_yes": "✅ Yes, remove",
        "btn_no": "↩️ No",
        "leave_done": "✅ Bot removed from <b>{title}</b>.",
        "leave_failed": "❌ Could not remove: {error}",
        "chats_page": "🗂 <b>Chats</b> — page {page}/{pages} (total: {count})",
        "chat_detail": "🗂 <b>{title}</b>\n\nID: <code>{chat_id}</code>\nType: {ctype}\nLanguage: {chat_lang}\nState: {state}\nMembers: {members}\nWarnings: {warnings}\nLogs: {logs}\nConnected: {created} UTC",
        "cat_spam": "spam",
        "cat_advertisement": "advertising",
        "cat_abuse": "abuse or forbidden content",
        "cat_scam": "scam",
        "cat_none": "clean",
        "help_title": "📖 <b>GAB-X commands</b>",
        "help_text": (
            "<b>Moderation (admin):</b>\n"
            "/ban — ban a user (reply or ID)\n"
            "/unban — unban\n"
            "/mute [time] — mute, for example /mute 30m\n"
            "/unmute — remove mute\n"
            "/warn [reason] — give a warning\n"
            "/warnings — warning list\n"
            "/kick — remove from group\n\n"
            "<b>Management:</b>\n"
            "/panel — control panel\n"
            "/stats — statistics\n"
            "/logs — logs\n"
            "/help — help"
        ),
        "help_ceo": (
            "\n<b>CEO:</b>\n"
            "/addsuper — add a Super Admin\n"
            "/delsuper — remove a Super Admin"
        ),
        "role_ceo": "CEO",
        "role_superadmin": "Super Admin",
        "role_admin": "Group admin",
        "log_line": "• <code>{time}</code> | <b>{action}</b> | {details}",
        "chat_line": "• <b>{title}</b>\n  <code>{chat_id}</code> | {ctype} | {lang} | {state}",
        "staff_line": "• {role} — <b>{name}</b> <code>{user_id}</code>",
        "warn_item": "{date} — {reason}",
        "start_group_hint": "Panel: /panel • Help: /help",
    },
}

if BOT_BRAND != "GAB-X":
    for _table in TEXTS.values():
        for _key, _value in list(_table.items()):
            if isinstance(_value, str) and "GAB-X" in _value:
                _table[_key] = _value.replace("GAB-X", BOT_BRAND)

DURATION_UNITS = {
    "uz": {"m": "daqiqa", "h": "soat", "d": "kun"},
    "ru": {"m": "мин", "h": "ч", "d": "дн"},
    "en": {"m": "min", "h": "h", "d": "d"},
}


def t(lang: str, key: str, **kwargs: Any) -> str:
    """Translate one key. Unknown keys return the key itself."""
    table = TEXTS.get(lang) or TEXTS[DEFAULT_LANG]
    template = table.get(key) or TEXTS[DEFAULT_LANG].get(key) or key
    if not kwargs:
        return template
    try:
        return template.format(**kwargs)
    except (KeyError, IndexError):
        return template


def esc(value: Any) -> str:
    return html.escape(str(value if value is not None else ""), quote=False)


# ------------------------------------------------------------------ services

db = Database(DB_PATH)
moderator = GeminiModerator(GEMINI_API_KEY, model=GEMINI_MODEL)
bot = Bot(
    token=BOT_TOKEN or "0:placeholder",
    default=DefaultBotProperties(parse_mode=ParseMode.HTML),
)
dp = Dispatcher()
router = Router()
dp.include_router(router)

BOT_USERNAME: Optional[str] = None
_admin_cache: dict[tuple[int, int], tuple[bool, float]] = {}
_recent: dict[tuple[int, int], deque] = defaultdict(lambda: deque(maxlen=FLOOD_LIMIT))
_flood_cooldown: dict[tuple[int, int], float] = {}
ADMIN_CACHE_TTL = 300

# ------------------------------------------------------------------- helpers


async def message_lang(message: Message) -> str:
    chat = message.chat
    if chat.type == ChatType.PRIVATE:
        if message.from_user:
            return await db.get_user_language(message.from_user.id)
        return DEFAULT_LANG
    return await db.get_chat_language(chat.id)


async def user_lang(user_id: int) -> str:
    return await db.get_user_language(user_id)


async def bot_username(bot_instance: Bot) -> Optional[str]:
    """Username of the bot, fetched once from Telegram and cached."""
    global BOT_USERNAME
    if BOT_USERNAME is None:
        try:
            me = await bot_instance.get_me()
        except TelegramAPIError:
            return None
        BOT_USERNAME = me.username
    return BOT_USERNAME


async def staff_role(user_id: int) -> Optional[str]:
    if CEO_ENABLED and user_id == CEO_ID:
        return "ceo"
    return await db.get_staff_role(user_id)


async def is_staff(user_id: int) -> bool:
    return await staff_role(user_id) is not None


async def is_chat_admin(bot: Bot, chat_id: int, user_id: int) -> bool:
    key = (chat_id, user_id)
    now = time.monotonic()
    cached = _admin_cache.get(key)
    if cached is not None and now - cached[1] < ADMIN_CACHE_TTL:
        return cached[0]
    try:
        member = await bot.get_chat_member(chat_id, user_id)
        is_admin = member.status in (
            ChatMemberStatus.CREATOR,
            ChatMemberStatus.ADMINISTRATOR,
        )
    except TelegramAPIError:
        return False
    if len(_admin_cache) > 5000:
        _admin_cache.clear()
    _admin_cache[key] = (is_admin, now)
    return is_admin


async def can_moderate(bot: Bot, chat_id: int, user_id: int) -> bool:
    """CEO and Super Admins globally, group admins in their own chat."""
    role = await staff_role(user_id)
    if role is not None:
        return True
    return await is_chat_admin(bot, chat_id, user_id)


async def is_protected(bot: Bot, chat_id: int, user_id: int) -> bool:
    if user_id == bot.id or (CEO_ENABLED and user_id == CEO_ID):
        return True
    if await db.get_staff_role(user_id) is not None:
        return True
    return await is_chat_admin(bot, chat_id, user_id)


async def bot_rights(bot: Bot, chat_id: int) -> tuple[bool, bool]:
    """Return (can_delete_messages, can_restrict_members)."""
    try:
        me = await bot.get_chat_member(chat_id, bot.id)
    except TelegramAPIError:
        return False, False
    if me.status != ChatMemberStatus.ADMINISTRATOR:
        return False, False
    return (
        bool(getattr(me, "can_delete_messages", False)),
        bool(getattr(me, "can_restrict_members", False)),
    )


def get_args(message: Message) -> list[str]:
    text = message.text or message.caption or ""
    parts = text.split()
    return parts[1:] if len(parts) > 1 else []


async def resolve_target(message: Message, bot: Bot) -> Optional[tuple[int, str]]:
    """Find the target user from a reply or from the first command argument."""
    reply = message.reply_to_message
    if reply and reply.from_user:
        return reply.from_user.id, reply.from_user.full_name

    args = get_args(message)
    if not args:
        return None
    raw = args[0].strip()
    if raw.lstrip("-").isdigit():
        user_id = int(raw)
        name = str(user_id)
        try:
            chat = await bot.get_chat(user_id)
            name = chat.full_name or chat.title or name
        except TelegramAPIError:
            pass
        return user_id, name
    if raw.startswith("@") and len(raw) > 2:
        try:
            chat = await bot.get_chat(raw)
        except TelegramAPIError:
            return None
        return chat.id, chat.full_name or chat.username or raw
    return None


def target_is_from_args(message: Message) -> bool:
    return not (message.reply_to_message and message.reply_to_message.from_user)


def reason_text(lang: str, tokens: list[str]) -> str:
    raw = " ".join(tokens).strip()
    return esc(raw[:200]) if raw else t(lang, "reason_none")


DURATION_RE = re.compile(
    r"^(\d{1,3})\s*(m|min|mins|minute|minutes|h|hour|hours|d|day|days|"
    r"м|мин|ч|час|д|дн)$",
    re.IGNORECASE,
)


def parse_duration(token: str) -> Optional[timedelta]:
    match = DURATION_RE.match(token.strip().lower())
    if not match:
        return None
    amount = int(match.group(1))
    if amount <= 0:
        return None
    unit = match.group(2).lower()
    if unit in ("m", "min", "mins", "minute", "minutes", "м", "мин"):
        delta = timedelta(minutes=amount)
    elif unit in ("h", "hour", "hours", "ч", "час"):
        delta = timedelta(hours=amount)
    else:
        delta = timedelta(days=amount)
    max_delta = timedelta(days=MAX_MUTE_DAYS)
    return delta if delta <= max_delta else max_delta


def fmt_duration(delta: timedelta, lang: str) -> str:
    total = max(60, int(delta.total_seconds()))
    units = DURATION_UNITS.get(lang, DURATION_UNITS[DEFAULT_LANG])
    if total % 86400 == 0:
        return f"{total // 86400} {units['d']}"
    if total % 3600 == 0:
        return f"{total // 3600} {units['h']}"
    return f"{max(1, total // 60)} {units['m']}"


async def register_chat(bot: Bot, chat: Any, added_by: Optional[int]) -> str:
    """Store a chat the bot was added to and tell the CEO. Returns its language."""
    await db.upsert_chat(chat.id, chat.title or "", chat.type, added_by)
    row = await db.get_chat(chat.id)
    await db.log(chat.id, added_by, "chat_connected", None, chat.title or "")
    await notify_ceo(
        bot,
        t(DEFAULT_LANG, "chat_connected",
          title=esc(chat.title or "—"),
          ctype=chat_type_label(chat.type, DEFAULT_LANG),
          chat_id=chat.id,
          when=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M")),
    )
    return row["language"] if row else DEFAULT_LANG


async def moderation_guard(message: Message, bot: Bot) -> Optional[str]:
    """Chat commands: connected chat only, chat admins and staff only."""
    lang = await message_lang(message)
    if message.chat.type not in (ChatType.GROUP, ChatType.SUPERGROUP):
        await message.reply(t(lang, "group_only"))
        return None
    if message.from_user is None:
        return None
    chat = await db.get_chat(message.chat.id)
    if chat is None:
        lang = await register_chat(bot, message.chat, message.from_user.id)
    if not await can_moderate(bot, message.chat.id, message.from_user.id):
        await message.reply(t(lang, "not_admin"))
        return None
    return lang


async def notify_ceo(bot: Bot, text: str) -> None:
    if not CEO_ENABLED:
        return
    try:
        await bot.send_message(
            CEO_ID,
            text,
            link_preview_options=LinkPreviewOptions(is_disabled=True),
        )
    except TelegramAPIError as exc:
        log.warning("Cannot notify CEO: %s", exc)


def safe_error(exc: Exception) -> str:
    text = str(exc)
    return esc(text[:150])


def category_label(lang: str, category: str) -> str:
    key = f"cat_{category}"
    table = TEXTS.get(lang) or TEXTS[DEFAULT_LANG]
    return table.get(key) or TEXTS[DEFAULT_LANG].get(key) or category


def chat_type_label(chat_type: str, lang: str) -> str:
    mapping = {
        "group": {"uz": "guruh", "ru": "группа", "en": "group"},
        "supergroup": {"uz": "superguruh", "ru": "супергруппа", "en": "supergroup"},
        "channel": {"uz": "kanal", "ru": "канал", "en": "channel"},
    }
    return mapping.get(chat_type, {}).get(lang, chat_type)


# ----------------------------------------------------------------- keyboards


def start_keyboard(lang: str, username: Optional[str], staff: bool) -> InlineKeyboardMarkup:
    rows: list[list[InlineKeyboardButton]] = [
        [
            InlineKeyboardButton(text=LANG_NAMES["uz"], callback_data="lang:uz"),
            InlineKeyboardButton(text=LANG_NAMES["ru"], callback_data="lang:ru"),
            InlineKeyboardButton(text=LANG_NAMES["en"], callback_data="lang:en"),
        ]
    ]
    if staff:
        rows.append([InlineKeyboardButton(text=t(lang, "btn_panel"), callback_data="panel:main")])
    if username:
        rows.append([
            InlineKeyboardButton(
                text=t(lang, "btn_add"),
                url=f"https://t.me/{username}?startgroup=true",
            )
        ])
    return InlineKeyboardMarkup(inline_keyboard=rows)


def private_panel_keyboard(lang: str, role: str) -> InlineKeyboardMarkup:
    rows = [
        [
            InlineKeyboardButton(text=t(lang, "btn_stats"), callback_data="panel:stats"),
            InlineKeyboardButton(text=t(lang, "btn_chats"), callback_data="panel:chats"),
        ],
        [
            InlineKeyboardButton(text=t(lang, "btn_logs"), callback_data="panel:logs"),
            InlineKeyboardButton(text=t(lang, "btn_settings"), callback_data="panel:settings"),
        ],
    ]
    if role == "ceo":
        rows.append([
            InlineKeyboardButton(text=t(lang, "btn_staff"), callback_data="panel:staff")
        ])
    rows.append([
        InlineKeyboardButton(text=t(lang, "btn_refresh"), callback_data="panel:main"),
        InlineKeyboardButton(text=t(lang, "btn_close"), callback_data="panel:close"),
    ])
    return InlineKeyboardMarkup(inline_keyboard=rows)


def group_panel_keyboard(lang: str, antispam_on: bool) -> InlineKeyboardMarkup:
    state = t(lang, "state_on") if antispam_on else t(lang, "state_off")
    rows = [
        [
            InlineKeyboardButton(text=t(lang, "btn_stats"), callback_data="panel:stats"),
            InlineKeyboardButton(text=t(lang, "btn_logs"), callback_data="panel:logs"),
        ],
        [
            InlineKeyboardButton(
                text=t(lang, "btn_antispam", state=state),
                callback_data="panel:toggle:antispam",
            )
        ],
        [
            InlineKeyboardButton(text="UZ", callback_data="panel:setlang:uz"),
            InlineKeyboardButton(text="RU", callback_data="panel:setlang:ru"),
            InlineKeyboardButton(text="EN", callback_data="panel:setlang:en"),
        ],
        [
            InlineKeyboardButton(text=t(lang, "btn_refresh"), callback_data="panel:main"),
            InlineKeyboardButton(text=t(lang, "btn_close"), callback_data="panel:close"),
        ],
    ]
    return InlineKeyboardMarkup(inline_keyboard=rows)


def back_keyboard(lang: str, group: bool) -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup(inline_keyboard=[[
        InlineKeyboardButton(text=t(lang, "btn_back"), callback_data="panel:main")
    ]])


# --------------------------------------------------------------- statistics


async def global_stats_block(lang: str) -> str:
    stats = await db.global_stats()
    return t(
        lang,
        "stats_block",
        chats=stats["chats"],
        active=stats["active_chats"],
        users=stats["users"],
        staff=stats["staff"],
        warnings=stats["warnings"],
        actions=stats["auto_actions"],
        logs=stats["logs"],
    )


async def group_stats_block(bot: Bot, chat_id: int, lang: str) -> str:
    stats = await db.chat_stats(chat_id)
    try:
        members = await bot.get_chat_member_count(chat_id)
    except TelegramAPIError:
        members = 0
    antispam = await db.get_setting(chat_id, "antispam", "1") == "1"
    ai_state = t(lang, "state_on") if moderator.enabled else t(lang, "state_off")
    return t(
        lang,
        "group_stats_block",
        members=members,
        warnings=stats["warnings"],
        logs=stats["logs"],
        antispam=t(lang, "state_on") if antispam else t(lang, "state_off"),
        ai=ai_state,
    )


async def logs_block(lang: str, chat_id: Optional[int]) -> str:
    rows = await db.recent_logs(12, chat_id)
    if not rows:
        return t(lang, "logs_empty")
    lines = []
    for row in rows:
        details = esc((row["details"] or "").strip()[:80]) or "—"
        target = f" → <code>{row['target_id']}</code>" if row["target_id"] else ""
        lines.append(
            t(lang, "log_line",
              time=row["created_at"][5:16],
              action=esc(row["action"]),
              details=f"{target} {details}".strip())
        )
    return "\n".join(lines)


CHATS_PER_PAGE = 6


async def chats_view(lang: str, offset: int) -> tuple[str, InlineKeyboardMarkup]:
    """CEO/Admin chat list with one button per connected chat."""
    total = await db.count_chats()
    if total == 0:
        return t(lang, "chats_empty"), back_keyboard(lang, False)
    offset = max(0, offset)
    rows = await db.list_chats_page(CHATS_PER_PAGE, offset)
    if not rows:
        offset = 0
        rows = await db.list_chats_page(CHATS_PER_PAGE, 0)

    buttons: list[list[InlineKeyboardButton]] = []
    for row in rows:
        mark = "🟢" if row["is_active"] else "🔴"
        title = (row["title"] or str(row["chat_id"]))[:28]
        buttons.append([InlineKeyboardButton(
            text=f"{mark} {title}",
            callback_data=f"panel:chat:{row['chat_id']}",
        )])

    pages = max(1, (total + CHATS_PER_PAGE - 1) // CHATS_PER_PAGE)
    page = offset // CHATS_PER_PAGE + 1
    nav: list[InlineKeyboardButton] = []
    if offset > 0:
        nav.append(InlineKeyboardButton(
            text="⬅️", callback_data=f"panel:chats:{max(0, offset - CHATS_PER_PAGE)}"))
    if offset + CHATS_PER_PAGE < total:
        nav.append(InlineKeyboardButton(
            text="➡️", callback_data=f"panel:chats:{offset + CHATS_PER_PAGE}"))
    if nav:
        buttons.append(nav)
    buttons.append([InlineKeyboardButton(
        text=t(lang, "btn_back"), callback_data="panel:main")])
    return (
        t(lang, "chats_page", page=page, pages=pages, count=total),
        InlineKeyboardMarkup(inline_keyboard=buttons),
    )


async def chat_detail_view(
    bot: Bot, lang: str, chat_id: int, role: str
) -> tuple[str, InlineKeyboardMarkup]:
    row = await db.get_chat(chat_id)
    if row is None:
        return t(lang, "chats_empty"), back_keyboard(lang, False)
    try:
        members = await bot.get_chat_member_count(chat_id)
    except TelegramAPIError:
        members = 0
    stats = await db.chat_stats(chat_id)
    text = t(
        lang, "chat_detail",
        title=esc(row["title"] or row["chat_id"]),
        chat_id=row["chat_id"],
        ctype=chat_type_label(row["chat_type"], lang),
        chat_lang=row["language"],
        state=t(lang, "state_on") if row["is_active"] else t(lang, "state_off"),
        members=members,
        warnings=stats["warnings"],
        logs=stats["logs"],
        created=row["created_at"],
    )
    buttons: list[list[InlineKeyboardButton]] = []
    if role == "ceo" and row["is_active"]:
        buttons.append([InlineKeyboardButton(
            text=t(lang, "btn_leave"),
            callback_data=f"panel:leave:{chat_id}",
        )])
    buttons.append([InlineKeyboardButton(
        text=t(lang, "btn_back"), callback_data="panel:chats:0")])
    return text, InlineKeyboardMarkup(inline_keyboard=buttons)


async def staff_block(lang: str) -> str:
    rows = await db.list_staff()
    if not rows:
        return t(lang, "staff_empty")
    lines = []
    for row in rows:
        role = t(lang, "role_ceo") if row["role"] == "ceo" else t(lang, "role_superadmin")
        lines.append(
            t(lang, "staff_line", role=role, name=f"<code>{row['user_id']}</code>",
              user_id=row["user_id"])
        )
    return t(lang, "staff_title", items="\n".join(lines))


# ------------------------------------------------------------------ /start


@router.message(CommandStart())
async def cmd_start(message: Message, bot: Bot) -> None:
    lang = await message_lang(message)
    if message.from_user:
        await db.upsert_user(message.from_user.id, message.from_user.full_name, lang)

    if message.chat.type == ChatType.PRIVATE:
        role = await staff_role(message.from_user.id) if message.from_user else None
        await message.answer(
            f"{t(lang, 'welcome_title')}\n\n{t(lang, 'welcome_text')}",
            reply_markup=start_keyboard(lang, await bot_username(bot), role is not None),
        )
        return

    if message.chat.type in (ChatType.GROUP, ChatType.SUPERGROUP):
        await db.upsert_chat(
            message.chat.id,
            message.chat.title or "",
            message.chat.type,
            message.from_user.id if message.from_user else None,
        )
        await message.answer(
            f"{t(lang, 'group_welcome')}\n\n{t(lang, 'start_group_hint')}"
        )


@router.message(Command("help"))
async def cmd_help(message: Message) -> None:
    lang = await message_lang(message)
    text = f"{t(lang, 'help_title')}\n\n{t(lang, 'help_text')}"
    if CEO_ENABLED and message.from_user and message.from_user.id == CEO_ID:
        text = f"{text}\n{t(lang, 'help_ceo')}"
    await message.answer(text)


# --------------------------------------------------------------- moderation


@router.message(Command("ban"))
async def cmd_ban(message: Message, bot: Bot) -> None:
    lang = await moderation_guard(message, bot)
    if not lang:
        return
    target = await resolve_target(message, bot)
    if not target:
        await message.reply(t(lang, "need_target"))
        return
    user_id, name = target
    if await is_protected(bot, message.chat.id, user_id):
        await message.reply(t(lang, "protected_user"))
        return
    tokens = get_args(message)
    reason = reason_text(lang, tokens[1:] if target_is_from_args(message) else tokens)
    try:
        await bot.ban_chat_member(message.chat.id, user_id)
    except TelegramAPIError as exc:
        await message.reply(t(lang, "action_error", error=safe_error(exc)))
        return
    await db.log(message.chat.id, message.from_user.id, "ban", user_id, tokens)
    await message.reply(t(lang, "ban_ok", name=esc(name), reason=reason))


@router.message(Command("unban"))
async def cmd_unban(message: Message, bot: Bot) -> None:
    lang = await moderation_guard(message, bot)
    if not lang:
        return
    target = await resolve_target(message, bot)
    if not target:
        await message.reply(t(lang, "need_target"))
        return
    user_id, name = target
    try:
        await bot.unban_chat_member(message.chat.id, user_id, only_if_banned=True)
    except TelegramAPIError as exc:
        await message.reply(t(lang, "action_error", error=safe_error(exc)))
        return
    await db.log(message.chat.id, message.from_user.id, "unban", user_id)
    await message.reply(t(lang, "unban_ok", name=esc(name)))


@router.message(Command("mute"))
async def cmd_mute(message: Message, bot: Bot) -> None:
    lang = await moderation_guard(message, bot)
    if not lang:
        return
    target = await resolve_target(message, bot)
    if not target:
        await message.reply(t(lang, "need_target"))
        return
    user_id, name = target
    if await is_protected(bot, message.chat.id, user_id):
        await message.reply(t(lang, "protected_user"))
        return

    tokens = get_args(message)
    rest = tokens[1:] if target_is_from_args(message) else tokens
    duration = timedelta(hours=1)
    if rest:
        parsed = parse_duration(rest[0])
        if parsed is not None:
            duration = parsed
            rest = rest[1:]
    reason = reason_text(lang, rest)

    try:
        await bot.restrict_chat_member(
            message.chat.id,
            user_id,
            permissions=ChatPermissions(can_send_messages=False),
            until_date=duration,
        )
    except TelegramAPIError as exc:
        await message.reply(t(lang, "action_error", error=safe_error(exc)))
        return
    await db.log(message.chat.id, message.from_user.id, "mute", user_id,
                 f"{int(duration.total_seconds())}s")
    await message.reply(
        t(lang, "mute_ok", name=esc(name),
          duration=fmt_duration(duration, lang), reason=reason)
    )


UNMUTE_PERMISSIONS = ChatPermissions(
    can_send_messages=True,
    can_send_audios=True,
    can_send_documents=True,
    can_send_photos=True,
    can_send_videos=True,
    can_send_video_notes=True,
    can_send_voice_notes=True,
    can_send_polls=True,
    can_send_other_messages=True,
    can_add_web_page_previews=True,
    can_invite_users=True,
)


@router.message(Command("unmute"))
async def cmd_unmute(message: Message, bot: Bot) -> None:
    lang = await moderation_guard(message, bot)
    if not lang:
        return
    target = await resolve_target(message, bot)
    if not target:
        await message.reply(t(lang, "need_target"))
        return
    user_id, name = target
    try:
        await bot.restrict_chat_member(
            message.chat.id, user_id, permissions=UNMUTE_PERMISSIONS
        )
    except TelegramAPIError as exc:
        await message.reply(t(lang, "action_error", error=safe_error(exc)))
        return
    await db.log(message.chat.id, message.from_user.id, "unmute", user_id)
    await message.reply(t(lang, "unmute_ok", name=esc(name)))


@router.message(Command("kick"))
async def cmd_kick(message: Message, bot: Bot) -> None:
    lang = await moderation_guard(message, bot)
    if not lang:
        return
    target = await resolve_target(message, bot)
    if not target:
        await message.reply(t(lang, "need_target"))
        return
    user_id, name = target
    if await is_protected(bot, message.chat.id, user_id):
        await message.reply(t(lang, "protected_user"))
        return
    tokens = get_args(message)
    reason = reason_text(lang, tokens[1:] if target_is_from_args(message) else tokens)
    try:
        await bot.ban_chat_member(message.chat.id, user_id)
        await bot.unban_chat_member(message.chat.id, user_id, only_if_banned=True)
    except TelegramAPIError as exc:
        await message.reply(t(lang, "action_error", error=safe_error(exc)))
        return
    await db.log(message.chat.id, message.from_user.id, "kick", user_id, tokens)
    await message.reply(t(lang, "kick_ok", name=esc(name)))


@router.message(Command("warn"))
async def cmd_warn(message: Message, bot: Bot) -> None:
    lang = await moderation_guard(message, bot)
    if not lang:
        return
    target = await resolve_target(message, bot)
    if not target:
        await message.reply(t(lang, "need_target"))
        return
    user_id, name = target
    if user_id == message.from_user.id:
        await message.reply(t(lang, "self_target"))
        return
    if await is_staff(user_id) and message.from_user.id != CEO_ID:
        await message.reply(t(lang, "protected_user"))
        return
    tokens = get_args(message)
    reason_raw = " ".join(tokens[1:] if target_is_from_args(message) else tokens)[:200]
    limit = await db.get_setting_int(message.chat.id, "warn_limit", WARN_LIMIT)
    count = await db.add_warning(message.chat.id, user_id, reason_raw,
                                 message.from_user.id)
    await db.log(message.chat.id, message.from_user.id, "warn", user_id, reason_raw)
    reason = esc(reason_raw) if reason_raw else t(lang, "reason_none")
    await message.reply(
        t(lang, "warn_ok", name=esc(name), count=count, limit=limit, reason=reason)
    )
    if count >= limit:
        try:
            await bot.ban_chat_member(message.chat.id, user_id)
        except TelegramAPIError as exc:
            log.warning("Warn limit ban failed: %s", exc)
            return
        await db.clear_warnings(message.chat.id, user_id)
        await message.answer(
            t(lang, "warn_banned", name=esc(name), limit=limit, reason=reason)
        )


@router.message(Command("warnings"))
async def cmd_warnings(message: Message, bot: Bot) -> None:
    lang = await message_lang(message)
    if message.chat.type not in (ChatType.GROUP, ChatType.SUPERGROUP):
        await message.reply(t(lang, "group_only"))
        return
    target = await resolve_target(message, bot)
    if target is None:
        if message.from_user is None:
            await message.reply(t(lang, "need_target"))
            return
        target = (message.from_user.id, message.from_user.full_name)
    user_id, name = target
    sender_id = message.from_user.id if message.from_user else 0
    if user_id != sender_id and not await can_moderate(
        bot, message.chat.id, sender_id
    ):
        await message.reply(t(lang, "not_admin"))
        return
    limit = await db.get_setting_int(message.chat.id, "warn_limit", WARN_LIMIT)
    count = await db.count_warnings(message.chat.id, user_id)
    if not count:
        await message.reply(t(lang, "warnings_empty", name=esc(name)))
        return
    rows = await db.get_warnings(message.chat.id, user_id, 10)
    items = "\n".join(
        t(lang, "warn_item", date=row["created_at"][5:16],
          reason=esc(row["reason"] or t(lang, "reason_none")))
        for row in rows
    )
    await message.reply(
        t(lang, "warnings_title", name=esc(name), count=count, limit=limit, items=items)
    )


# ------------------------------------------------------- staff, stats, panel


@router.message(Command("stats"))
async def cmd_stats(message: Message, bot: Bot) -> None:
    sender_id = message.from_user.id if message.from_user else 0
    lang = await message_lang(message)
    if message.chat.type == ChatType.PRIVATE:
        if not await is_staff(sender_id):
            await message.reply(t(lang, "staff_only"))
            return
        await message.answer(
            f"{t(lang, 'panel_title', role=t(lang, 'role_superadmin'), stats=await global_stats_block(lang))}"
        )
        return
    lang = await moderation_guard(message, bot)
    if not lang:
        return
    stats = await group_stats_block(bot, message.chat.id, lang)
    await message.answer(
        t(lang, "panel_group_title", title=esc(message.chat.title or ""), stats=stats)
    )


@router.message(Command("logs"))
async def cmd_logs(message: Message, bot: Bot) -> None:
    sender_id = message.from_user.id if message.from_user else 0
    lang = await message_lang(message)
    if message.chat.type == ChatType.PRIVATE:
        if not await is_staff(sender_id):
            await message.reply(t(lang, "staff_only"))
            return
        await message.answer(t(lang, "logs_title", items=await logs_block(lang, None)))
        return
    lang = await moderation_guard(message, bot)
    if not lang:
        return
    await message.answer(
        t(lang, "logs_title", items=await logs_block(lang, message.chat.id))
    )


@router.message(Command("addsuper"))
async def cmd_addsuper(message: Message, bot: Bot) -> None:
    sender_id = message.from_user.id if message.from_user else 0
    lang = await message_lang(message)
    if message.chat.type != ChatType.PRIVATE:
        await message.reply(t(lang, "private_only"))
        return
    if not CEO_ENABLED:
        await message.reply(t(lang, "ceo_disabled"))
        return
    if sender_id != CEO_ID:
        await message.reply(t(lang, "ceo_only"))
        return
    target = await resolve_target(message, bot)
    if not target:
        await message.reply(t(lang, "need_target"))
        return
    user_id, name = target
    if user_id == CEO_ID:
        await message.reply(t(lang, "ceo_protected"))
        return
    await db.set_staff(user_id, "superadmin", sender_id)
    await db.log(message.chat.id, sender_id, "add_super", user_id)
    await message.reply(
        t(lang, "super_added", name=esc(name), user_id=user_id)
    )


@router.message(Command("delsuper"))
async def cmd_delsuper(message: Message, bot: Bot) -> None:
    sender_id = message.from_user.id if message.from_user else 0
    lang = await message_lang(message)
    if message.chat.type != ChatType.PRIVATE:
        await message.reply(t(lang, "private_only"))
        return
    if not CEO_ENABLED:
        await message.reply(t(lang, "ceo_disabled"))
        return
    if sender_id != CEO_ID:
        await message.reply(t(lang, "ceo_only"))
        return
    target = await resolve_target(message, bot)
    if not target:
        await message.reply(t(lang, "need_target"))
        return
    user_id, name = target
    if user_id == CEO_ID:
        await message.reply(t(lang, "ceo_protected"))
        return
    removed = await db.remove_staff(user_id)
    if not removed:
        await message.reply(t(lang, "super_missing"))
        return
    await db.log(message.chat.id, sender_id, "del_super", user_id)
    await message.reply(t(lang, "super_removed", name=esc(name), user_id=user_id))


@router.message(Command("panel"))
async def cmd_panel(message: Message, bot: Bot) -> None:
    if message.from_user is None:
        return
    if message.chat.type == ChatType.PRIVATE:
        lang = await user_lang(message.from_user.id)
        role = await staff_role(message.from_user.id)
        if role is None:
            await message.answer(t(lang, "staff_only"))
            return
        role_label = t(lang, "role_ceo") if role == "ceo" else t(lang, "role_superadmin")
        await message.answer(
            t(lang, "panel_title", role=role_label,
              stats=await global_stats_block(lang)),
            reply_markup=private_panel_keyboard(lang, role),
        )
        return

    lang = await message_lang(message)
    if not await can_moderate(bot, message.chat.id, message.from_user.id):
        await message.reply(t(lang, "not_admin"))
        return
    antispam = await db.get_setting(message.chat.id, "antispam", "1") == "1"
    await message.answer(
        t(lang, "panel_group_title", title=esc(message.chat.title or ""),
          stats=await group_stats_block(bot, message.chat.id, lang)),
        reply_markup=group_panel_keyboard(lang, antispam),
    )


# ----------------------------------------------------------------- callbacks


@router.callback_query(F.data.startswith("lang:"))
async def on_language(callback: CallbackQuery) -> None:
    if callback.data is None or callback.message is None:
        await callback.answer()
        return
    code = callback.data.split(":", 1)[1]
    if code not in LANGUAGES:
        await callback.answer()
        return
    await db.set_user_language(callback.from_user.id, code)
    role = await staff_role(callback.from_user.id)
    await callback.answer(t(code, "lang_saved"))
    try:
        await callback.message.edit_text(
            f"{t(code, 'welcome_title')}\n\n{t(code, 'welcome_text')}",
            reply_markup=start_keyboard(code, await bot_username(bot), role is not None),
        )
    except TelegramBadRequest:
        pass


@router.callback_query(F.data.startswith("panel:"))
async def on_panel(callback: CallbackQuery, bot: Bot) -> None:
    if callback.message is None or callback.data is None:
        await callback.answer()
        return
    chat = callback.message.chat
    parts = callback.data.split(":")
    action = parts[1] if len(parts) > 1 else "main"

    if chat.type == ChatType.PRIVATE:
        role = await staff_role(callback.from_user.id)
        lang = await user_lang(callback.from_user.id)
        if role is None:
            await callback.answer(t(lang, "no_access"), show_alert=True)
            return
        if action == "close":
            try:
                await callback.message.delete()
            except TelegramAPIError:
                pass
            await callback.answer()
            return
        markup: InlineKeyboardMarkup = back_keyboard(lang, False)
        if action == "chats":
            offset = 0
            if len(parts) > 2 and parts[2].isdigit():
                offset = int(parts[2])
            text, markup = await chats_view(lang, offset)
        elif action in ("chat", "leave", "leaveok") and len(parts) > 2:
            try:
                chat_id = int(parts[2])
            except ValueError:
                await callback.answer(t(lang, "stale_panel"), show_alert=True)
                return
            row = await db.get_chat(chat_id)
            title = esc(row["title"] if row else chat_id)
            if action == "chat":
                text, markup = await chat_detail_view(bot, lang, chat_id, role)
            elif action == "leave":
                if role != "ceo":
                    await callback.answer(t(lang, "no_access"), show_alert=True)
                    return
                text = t(lang, "leave_confirm", title=title)
                markup = InlineKeyboardMarkup(inline_keyboard=[
                    [InlineKeyboardButton(
                        text=t(lang, "btn_yes"),
                        callback_data=f"panel:leaveok:{chat_id}")],
                    [InlineKeyboardButton(
                        text=t(lang, "btn_no"),
                        callback_data=f"panel:chat:{chat_id}")],
                ])
            else:
                if role != "ceo":
                    await callback.answer(t(lang, "no_access"), show_alert=True)
                    return
                try:
                    await bot.leave_chat(chat_id)
                except TelegramAPIError as exc:
                    text = t(lang, "leave_failed", error=safe_error(exc))
                else:
                    await db.set_chat_active(chat_id, False)
                    await db.log(chat_id, callback.from_user.id, "bot_left", None,
                                 "CEO panel")
                    text = t(lang, "leave_done", title=title)
                markup = back_keyboard(lang, False)
        elif action == "staff":
            if role != "ceo":
                await callback.answer(t(lang, "no_access"), show_alert=True)
                return
            text = await staff_block(lang)
        elif action == "logs":
            text = t(lang, "logs_title", items=await logs_block(lang, None))
        elif action == "settings":
            ai_state = t(lang, "state_on") if moderator.enabled else t(lang, "state_off")
            text = t(
                lang, "settings_title",
                items=t(
                    lang, "settings_block",
                    warn_limit=WARN_LIMIT,
                    mute=AUTO_MUTE_MINUTES,
                    flood=FLOOD_LIMIT,
                    window=FLOOD_WINDOW,
                    model=esc(GEMINI_MODEL),
                    ai=ai_state,
                    db=esc(DB_PATH),
                ),
            )
        elif action == "stats":
            text = await global_stats_block(lang)
        else:
            role_label = t(lang, "role_ceo") if role == "ceo" else t(lang, "role_superadmin")
            text = t(lang, "panel_title", role=role_label,
                     stats=await global_stats_block(lang))
            markup = private_panel_keyboard(lang, role)
        try:
            await callback.message.edit_text(text, reply_markup=markup)
        except TelegramBadRequest:
            pass
        await callback.answer()
        return

    # group panel
    lang = await db.get_chat_language(chat.id)
    if not await can_moderate(bot, chat.id, callback.from_user.id):
        await callback.answer(t(lang, "no_access"), show_alert=True)
        return

    if action == "close":
        try:
            await callback.message.delete()
        except TelegramAPIError:
            pass
        await callback.answer()
        return

    if action == "toggle" and len(parts) > 2 and parts[2] == "antispam":
        current = await db.get_setting(chat.id, "antispam", "1") == "1"
        await db.set_setting(chat.id, "antispam", "0" if current else "1")
        await db.log(chat.id, callback.from_user.id, "setting", None,
                     f"antispam={'0' if current else '1'}")

    if action == "setlang" and len(parts) > 2 and parts[2] in LANGUAGES:
        await db.set_chat_language(chat.id, parts[2])
        lang = parts[2]
        await db.log(chat.id, callback.from_user.id, "setting", None,
                     f"language={lang}")

    antispam = await db.get_setting(chat.id, "antispam", "1") == "1"
    if action == "logs":
        text = t(lang, "logs_title", items=await logs_block(lang, chat.id))
        markup = back_keyboard(lang, True)
    else:
        text = t(lang, "panel_group_title", title=esc(chat.title or ""),
                 stats=await group_stats_block(bot, chat.id, lang))
        markup = group_panel_keyboard(lang, antispam)
    try:
        await callback.message.edit_text(text, reply_markup=markup)
    except TelegramBadRequest:
        pass
    await callback.answer()


# -------------------------------------------------------------- chat events


@router.my_chat_member()
async def on_my_chat_member(update: ChatMemberUpdated, bot: Bot) -> None:
    chat = update.chat
    if chat.type not in (ChatType.GROUP, ChatType.SUPERGROUP, ChatType.CHANNEL):
        return
    old_status = update.old_chat_member.status
    new_status = update.new_chat_member.status
    left_states = (ChatMemberStatus.LEFT, ChatMemberStatus.KICKED)

    if new_status in (ChatMemberStatus.MEMBER, ChatMemberStatus.ADMINISTRATOR) \
            and old_status in left_states:
        adder = update.from_user.id if update.from_user else None
        await db.upsert_chat(chat.id, chat.title or "", chat.type, adder)
        await db.log(chat.id, adder, "chat_connected", None, chat.title)
        await notify_ceo(
            bot,
            t(
                DEFAULT_LANG, "chat_connected",
                title=esc(chat.title or "—"),
                ctype=chat_type_label(chat.type, DEFAULT_LANG),
                chat_id=chat.id,
                when=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M"),
            ),
        )
        if new_status == ChatMemberStatus.ADMINISTRATOR:
            await notify_ceo(
                bot,
                t(DEFAULT_LANG, "chat_promoted", title=esc(chat.title or "—"),
                  chat_id=chat.id),
            )
        return

    if new_status in left_states:
        await db.set_chat_active(chat.id, False)
        await db.log(chat.id, update.from_user.id if update.from_user else None,
                     "chat_disconnected", None, chat.title)
        await notify_ceo(
            bot,
            t(DEFAULT_LANG, "chat_disconnected",
              title=esc(chat.title or "—"), chat_id=chat.id),
        )


BOT_SPAM_PATTERN = re.compile(
    r"(airdrop|giveaway|crypto|invest|earning|money|promo|casino|bet|"
    r"join|referral|bonus|free|follow)",
    re.IGNORECASE,
)


@router.message(F.new_chat_members)
async def on_new_members(message: Message, bot: Bot) -> None:
    if message.chat.type not in (ChatType.GROUP, ChatType.SUPERGROUP):
        return
    lang = await db.get_chat_language(message.chat.id)
    adder = message.from_user
    adder_is_trusted = False
    if adder is not None:
        adder_is_trusted = (
            await is_staff(adder.id)
            or await is_chat_admin(bot, message.chat.id, adder.id)
        )

    for member in message.new_chat_members or []:
        if member.id == bot.id or not member.is_bot:
            continue
        username = member.username or ""
        suspicious = bool(BOT_SPAM_PATTERN.search(username)) or bool(
            BOT_SPAM_PATTERN.search(member.full_name or "")
        )
        if not adder_is_trusted or suspicious:
            try:
                await bot.ban_chat_member(message.chat.id, member.id)
            except TelegramAPIError as exc:
                log.warning("Cannot remove bot %s: %s", member.id, exc)
                continue
            await db.log(message.chat.id, bot.id, "auto_bot_removed",
                         member.id, username)
            await message.reply(
                t(lang, "bot_kicked",
                  name=esc(member.full_name or username or member.id),
                  adder=esc(adder.full_name) if adder else "—")
            )
            await notify_ceo(
                bot,
                t(DEFAULT_LANG, "bot_kicked",
                  name=esc(member.full_name or username or member.id),
                  adder=esc(adder.full_name) if adder else "—"),
            )
            continue
        await db.log(message.chat.id, adder.id if adder else None,
                     "bot_added", member.id, username)
        await message.reply(
            t(lang, "bot_added",
              name=esc(member.full_name or username or member.id),
              adder=esc(adder.full_name) if adder else "—")
        )


# ------------------------------------------------------- automatic defence


def _flood_hit(chat_id: int, user_id: int) -> bool:
    now = time.monotonic()
    key = (chat_id, user_id)
    if len(_recent) > 2000:
        _recent.clear()
    stamps = _recent[key]
    stamps.append(now)
    if len(stamps) < FLOOD_LIMIT:
        return False
    if now - stamps[0] > FLOOD_WINDOW:
        return False
    last = _flood_cooldown.get(key, 0.0)
    if now - last < 120:
        return False
    _flood_cooldown[key] = now
    stamps.clear()
    return True


MAX_PHOTO_BYTES = 4 * 1024 * 1024


async def analyze_photo_message(
    bot: Bot, photo: Any, caption: str, lang: str
) -> ModerationResult:
    """Download a photo and let Gemini look at it. Falls back to the caption."""
    if photo.file_size and photo.file_size > MAX_PHOTO_BYTES:
        return await moderator.analyze_photo(b"", "image/jpeg", caption, lang)
    buffer = BytesIO()
    try:
        await bot.download(photo, destination=buffer)
    except TelegramAPIError as exc:
        log.info("Photo download failed: %s", exc)
        return await moderator.analyze_photo(b"", "image/jpeg", caption, lang)
    return await moderator.analyze_photo(buffer.getvalue(), "image/jpeg", caption, lang)


async def _punish_spam(
    bot: Bot,
    message: Message,
    user: User,
    category: str,
    reason: str,
    lang: str,
) -> None:
    chat_id = message.chat.id
    can_delete, can_restrict = await bot_rights(bot, chat_id)
    if not can_delete and not can_restrict:
        return

    if can_delete:
        try:
            await message.delete()
        except TelegramAPIError as exc:
            log.info("Delete failed in %s: %s", chat_id, exc)

    limit = await db.get_setting_int(chat_id, "warn_limit", WARN_LIMIT)
    count = await db.add_warning(chat_id, user.id, reason, bot.id)
    await db.log(chat_id, bot.id, f"auto_{category}", user.id, reason)

    name = esc(user.full_name)
    safe_reason = esc(reason or category)
    duration = timedelta(minutes=AUTO_MUTE_MINUTES)

    if count >= limit and can_restrict:
        try:
            await bot.ban_chat_member(chat_id, user.id)
            await db.clear_warnings(chat_id, user.id)
            await message.answer(
                t(lang, "auto_banned", name=name, reason=safe_reason)
            )
            await notify_ceo(
                bot,
                t(DEFAULT_LANG, "ceo_ban_alert",
                  title=esc(message.chat.title or message.chat.id),
                  name=name, user_id=user.id, reason=safe_reason),
            )
            return
        except TelegramAPIError as exc:
            log.warning("Auto ban failed: %s", exc)

    if can_restrict:
        try:
            await bot.restrict_chat_member(
                chat_id,
                user.id,
                permissions=ChatPermissions(can_send_messages=False),
                until_date=duration,
            )
            await message.answer(
                t(lang, "auto_muted", name=name,
                  duration=fmt_duration(duration, lang), reason=safe_reason)
            )
            return
        except TelegramAPIError as exc:
            log.warning("Auto mute failed: %s", exc)

    await message.answer(
        t(lang, "auto_deleted", category=esc(category_label(lang, category)),
          name=name, count=count, limit=limit, reason=safe_reason)
    )


@router.message(F.chat.type.in_({ChatType.GROUP, ChatType.SUPERGROUP}))
async def auto_protection(message: Message, bot: Bot) -> None:
    user = message.from_user
    if user is None or user.is_bot:
        return

    chat_id = message.chat.id
    chat = await db.get_chat(chat_id)
    if chat is None:
        await register_chat(bot, message.chat, user.id)
        chat = await db.get_chat(chat_id)
    if chat is None or not chat["is_active"]:
        return
    if await db.get_setting(chat_id, "antispam", "1") != "1":
        return

    lang = chat["language"] or DEFAULT_LANG

    if _flood_hit(chat_id, user.id):
        can_delete, can_restrict = await bot_rights(bot, chat_id)
        if can_restrict:
            duration = timedelta(minutes=AUTO_MUTE_MINUTES)
            try:
                await bot.restrict_chat_member(
                    chat_id,
                    user.id,
                    permissions=ChatPermissions(can_send_messages=False),
                    until_date=duration,
                )
                await db.log(chat_id, bot.id, "auto_flood", user.id,
                             f"{FLOOD_LIMIT}/{FLOOD_WINDOW}s")
                await message.answer(
                    t(lang, "flood_muted", name=esc(user.full_name),
                      duration=fmt_duration(duration, lang))
                )
            except TelegramAPIError as exc:
                log.warning("Flood mute failed: %s", exc)
        return

    text = (message.text or message.caption or "").strip()
    if await is_protected(bot, chat_id, user.id):
        return

    photo = message.photo[-1] if message.photo else None
    if photo is not None:
        result = await analyze_photo_message(bot, photo, text, lang)
    elif len(text) >= 3:
        result = await moderator.analyze(text, lang)
    else:
        return

    if not result.is_spam:
        return
    await _punish_spam(bot, message, user, result.category,
                       result.reason, lang)


@router.channel_post()
async def moderate_channel_post(message: Message, bot: Bot) -> None:
    chat_id = message.chat.id
    chat = await db.get_chat(chat_id)
    if chat is None:
        await register_chat(bot, message.chat, None)
        chat = await db.get_chat(chat_id)
    if chat is None or not chat["is_active"]:
        return
    lang = chat["language"] or DEFAULT_LANG
    text = (message.text or message.caption or "").strip()
    photo = message.photo[-1] if message.photo else None
    if photo is not None:
        result = await analyze_photo_message(bot, photo, text, lang)
    elif len(text) >= 3:
        result = await moderator.analyze(text, lang)
    else:
        return
    if not result.is_spam:
        return
    try:
        await message.delete()
    except TelegramAPIError as exc:
        log.info("Channel delete failed: %s", exc)
        return
    await db.log(chat_id, bot.id, f"auto_{result.category}", None, result.reason)
    await notify_ceo(
        bot,
        t(DEFAULT_LANG, "channel_deleted",
          title=esc(message.chat.title or chat_id),
          reason=esc(result.reason or result.category)),
    )


# ------------------------------------------------------------- error handler


@dp.errors()
async def on_error(event: ErrorEvent) -> bool:
    log.exception("Update failed: %s", event.exception, exc_info=event.exception)
    return True


# ------------------------------------------------------------------ runtime

COMMANDS = [
    BotCommand(command="start", description="Start the bot / panel"),
    BotCommand(command="help", description="Command list"),
    BotCommand(command="panel", description="Control panel"),
    BotCommand(command="ban", description="Ban a user"),
    BotCommand(command="unban", description="Unban a user"),
    BotCommand(command="mute", description="Mute a user, e.g. /mute 30m"),
    BotCommand(command="unmute", description="Remove a mute"),
    BotCommand(command="warn", description="Give a warning"),
    BotCommand(command="warnings", description="Show warnings"),
    BotCommand(command="kick", description="Kick a user"),
    BotCommand(command="stats", description="Statistics"),
    BotCommand(command="logs", description="Recent logs"),
]
if CEO_ENABLED:
    COMMANDS.extend([
        BotCommand(command="addsuper", description="Add a Super Admin"),
        BotCommand(command="delsuper", description="Remove a Super Admin"),
    ])


async def on_startup(bot: Bot) -> None:
    await db.connect()
    if CEO_ENABLED:
        await db.set_staff(CEO_ID, "ceo")
    await bot.set_my_commands(COMMANDS)
    me = await bot.get_me()
    global BOT_USERNAME
    BOT_USERNAME = me.username
    log.info("Started as @%s (id=%s), CEO=%s, AI=%s",
             me.username, me.id, CEO_ID if CEO_ENABLED else "off",
             "on" if moderator.enabled else "off")

    if WEBHOOK_BASE_URL:
        url = f"{WEBHOOK_BASE_URL}{WEBHOOK_PATH}"
        kwargs: dict[str, Any] = {
            "drop_pending_updates": True,
            "allowed_updates": dp.resolve_used_update_types(),
        }
        if WEBHOOK_SECRET:
            kwargs["secret_token"] = WEBHOOK_SECRET
        await bot.set_webhook(url, **kwargs)
        log.info("Webhook set: %s", url)


async def on_shutdown(bot: Bot) -> None:
    await moderator.close()
    await db.close()
    try:
        await bot.session.close()
    except Exception:  # noqa: BLE001 - shutdown must not raise
        pass
    log.info("Shutdown complete")


dp.startup.register(on_startup)
dp.shutdown.register(on_shutdown)


async def health(_: web.Request) -> web.Response:
    return web.json_response(
        {"status": "ok", "service": "gabx-security-bot", "ai": moderator.enabled}
    )


def build_web_app() -> web.Application:
    app = web.Application()
    app.router.add_get("/", health)
    app.router.add_get("/health", health)
    handler = SimpleRequestHandler(
        dispatcher=dp,
        bot=bot,
        secret_token=WEBHOOK_SECRET or None,
    )
    handler.register(app, path=WEBHOOK_PATH)
    setup_application(app, dp, bot=bot)
    return app


async def run_polling() -> None:
    await bot.delete_webhook(drop_pending_updates=False)
    await dp.start_polling(bot, allowed_updates=dp.resolve_used_update_types())


def main() -> None:
    if not BOT_TOKEN:
        sys.exit("BOT_TOKEN environment variable is not set")
    if not WEBHOOK_BASE_URL:
        log.warning("WEBHOOK_BASE_URL is empty: using long polling (local mode)")
        asyncio.run(run_polling())
        return
    app = build_web_app()
    log.info("Starting webhook server on 0.0.0.0:%s%s", PORT, WEBHOOK_PATH)
    web.run_app(app, host="0.0.0.0", port=PORT, print=lambda *a, **k: None)


if __name__ == "__main__":
    main()

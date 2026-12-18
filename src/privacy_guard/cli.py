#!/usr/bin/env python3
"""Stateless zero-dependency client CLI for a local privacy-guard gateway and Chrome CDP."""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import mimetypes
import os
import re
import socket
import struct
import sys
import urllib.error
import urllib.parse
import urllib.request
import uuid
from collections.abc import Iterable
from pathlib import Path
from typing import Any, Self

DEFAULT_URL = os.environ.get("PRIVACY_GUARD_URL", "http://127.0.0.1:18090")
DEFAULT_ALLOWED_MAILBOX = ""
DEFAULT_ALLOWED_YANDEX_MAILBOXES = tuple(
    m.strip() for m in os.environ.get("PRIVACY_GUARD_ALLOWED_YANDEX_MAILBOXES", "").split(",") if m.strip()
)
DEFAULT_ALLOWED_GMAIL_MAILBOXES = tuple(
    m.strip() for m in os.environ.get("PRIVACY_GUARD_ALLOWED_GMAIL_MAILBOXES", "").split(",") if m.strip()
)
DEFAULT_PATH_POLICY = Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config")) / "privacy-guard" / "privacy-paths.json"
FALLBACK_PATH_POLICY = Path(__file__).resolve().parent.parent.parent / "hooks" / "privacy-paths.example.json"
MAX_DOCUMENT_BYTES = 20 * 1024 * 1024
WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
SAFE_DOCUMENT_GATES = frozenset({"SAFE_TEXT_EXTRACTED", "SAFE_OCR_EXTRACTED"})
VALID_GUARD_MODES = frozenset({"fast", "auto", "deep"})
DECISION_PRIORITY = {"allow": 0, "guard": 1, "deny": 2}
PRIVACY_GUARD_CMD_PREFIX = os.environ.get("PRIVACY_GUARD_CMD_PREFIX", "privacy-guard")

_YANDEX_DOMAINS = ("@yandex.ru", "@yandex.com", "@ya.ru")
_GMAIL_DOMAINS = ("@gmail.com", "@googlemail.com")
TELEGRAM_WEB_HOST = "web.telegram.org"
TELEGRAM_WEB_URL_PREFIX = "https://web.telegram.org"
TELEGRAM_ALLOWED_ACTIONS = ("click", "type", "key")
TELEGRAM_ALLOWED_KEYS = ("Enter", "Escape", "Tab", "Backspace", "ArrowDown", "ArrowUp")

YANDEX_MAIL_EXTRACT_JS = r"""(() => {
  const emailRe = /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g;
  const domEmails = [];
  const accountSelectors = [
    ".ComposeYabble_uneditable",
    "[data-testid='user-email']",
    "[data-testid='user-widget']",
    "[class*='UserID-Account']",
    "[class*='user-account__subname']",
    ".mail-User-Name",
    ".orb-global-bar-user-button"
  ];
  for (const sel of accountSelectors) {
    for (const el of document.querySelectorAll(sel)) {
      const txt = ((el.innerText || el.textContent || "") + " " + (el.getAttribute("aria-label") || "")).trim();
      const matches = txt.match(emailRe) || [];
      for (const m of matches) domEmails.push(m.toLowerCase());
    }
  }
  const scriptEmails = [];
  for (const sc of document.querySelectorAll("script")) {
    const body = sc.textContent || "";
    if (!body || body.length > 500000) continue;
    const rx = /"(?:defaultEmail|fullname|email|login)"\s*:\s*"([^"@\s]+@[^"\s]+)"/gi;
    let match;
    while ((match = rx.exec(body)) !== null) {
      scriptEmails.push(match[1].toLowerCase());
    }
  }
  const pickText = (sels) => {
    for (const s of sels) {
      const el = document.querySelector(s);
      if (el) {
        const t = (el.innerText || el.textContent || "").trim();
        if (t) return t;
      }
    }
    return "";
  };
  const subject = pickText([
    "[data-testid='message-title']",
    ".qa-MessageTitle",
    "[class*='Title__subject']",
    "[data-testid='message-subject']",
    ".mail-Message-Toolbar-Subject",
    "[class*='MessageSubject']",
    "main h1"
  ]);
  const header = pickText([
    ".qa-MessageViewer-Header-wrapper",
    "[class*='MessageViewerLayout__header']",
    "[data-testid='message-header']",
    ".mail-Message-Head",
    "[class*='MessageHeader']"
  ]);
  const date = pickText([
    "[data-testid='message-viewer_header_date-link']",
    "[class*='Header__date']",
    "[data-testid='message-date']",
    ".mail-Message-Head-RecievedDate",
    "[class*='MessageDate']"
  ]);
  const body = pickText([
    "[data-testid='message-viewer_container'] article",
    "article.js-message-body",
    ".js-message-body",
    "[class*='MessageBody_body']",
    "[data-testid='message-body']",
    ".mail-Message-Body-Content",
    "[class*='MessageBody']",
    "article"
  ]);
  const mv = document.querySelector("[data-testid='message-viewer_container']") || document;
  const attachments = [];
  for (const a of mv.querySelectorAll("a[href*='/message_part/']")) {
    const href = a.href || "";
    const name = (a.innerText || a.textContent || a.getAttribute("title") || "").trim();
    if (href) attachments.push({ name, href });
  }
  const hasMessageViewer = Boolean(
    document.querySelector(
      "[data-testid='message-viewer_container'], article.js-message-body, .js-message-body, [class*='MessageBody_body']"
    )
  );
  const isThreadList = /#\/?thread\/t\d+/i.test(location.hash || "") && !hasMessageViewer;
  return {
    url: location.href,
    dom_emails: [...new Set(domEmails)],
    script_emails: [...new Set(scriptEmails)],
    subject,
    header,
    date,
    body,
    attachments,
    has_message_viewer: hasMessageViewer,
    is_thread_list: isThreadList
  };
})()"""

GMAIL_EXTRACT_JS = r"""(() => {
  const emailRe = /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g;
  const domEmails = [];
  const accountSelectors = [
    "header a[aria-label*='@']",
    "[role='banner'] a[aria-label*='@']",
    "a[href*='SignOutOptions'][aria-label*='@']",
    "[aria-label*='Google'][aria-label*='@']",
    "header [data-email]",
    "[data-ogsr-up]"
  ];
  for (const sel of accountSelectors) {
    for (const el of document.querySelectorAll(sel)) {
      const txt = [
        el.innerText || el.textContent || "",
        el.getAttribute("aria-label") || "",
        el.getAttribute("data-email") || ""
      ].join(" ");
      const matches = txt.match(emailRe) || [];
      for (const m of matches) domEmails.push(m.toLowerCase());
    }
  }
  const titleEmails = (document.title.match(emailRe) || []).map((m) => m.toLowerCase());
  const pickText = (sels) => {
    for (const s of sels) {
      const el = document.querySelector(s);
      if (el) {
        const t = (el.innerText || el.textContent || "").trim();
        if (t) return t;
      }
    }
    return "";
  };
  const subject = pickText(["h2.hP", "[data-thread-perm-id] h2", "[role='main'] h2"]);
  const header = pickText(["table.cf.gJ", "div.gE.iv.gt", "[role='listitem'] .gE"]);
  const date = pickText(["span.g3", "[role='listitem'] span.g3"]);
  const bodyNodes = [...document.querySelectorAll(".a3s.aiL, div[role='listitem'] .a3s")];
  const body = bodyNodes
    .map((n) => (n.innerText || n.textContent || "").trim())
    .filter(Boolean)
    .join("\n\n---\n\n");
  const attachments = [];
  for (const el of document.querySelectorAll("[download_url], span.aV3")) {
    const dl = el.getAttribute("download_url") || "";
    const name = (el.innerText || el.textContent || el.getAttribute("title") || "").trim();
    if (name || dl) attachments.push({ name, href: dl });
  }
  return {
    url: location.href,
    dom_emails: [...new Set(domEmails)],
    title_emails: [...new Set(titleEmails)],
    subject,
    header,
    date,
    body,
    attachments
  };
})()"""


def _build_page_extract_js(selector: str, max_chars: int) -> str:
    sel_json = json.dumps(selector.strip())
    cap = max(500, min(int(max_chars), 100_000))
    return f"""(() => {{
  const sel = {sel_json};
  let root = sel ? document.querySelector(sel) : null;
  if (!root && !sel) {{
    root = document.querySelector("main, [role='main'], article") || document.body;
  }}
  const rawText = root ? (root.innerText || root.textContent || "") : "";
  const text = rawText.trim().slice(0, {cap});
  return {{
    url: location.href,
    title: (document.title || "").trim(),
    text,
    truncated: rawText.trim().length > {cap}
  }};
}})()"""


TELEGRAM_PII_BLOCK_SELECTORS = (
    ".Settings .ProfileInfo",
    ".Settings .ChatExtra",
    ".Settings .multiline-item",
    ".Settings .settings-item-description",
    ".Settings .ProfilePhoto",
    ".SettingsMain .ProfileInfo",
    ".SettingsMain .ChatExtra",
    ".SettingsEditProfile",
    ".SettingsPrivacy",
    ".SettingsActiveSessions",
    "#settings-container .profile-content",
    ".profile-info",
    ".extra-info",
    ".ActiveSessions",
    ".PrivacySettings",
    ".AccountItem",
    ".account-item",
    ".Notification",
    ".Notification-container",
    ".Toast",
    ".notification-container",
    ".AudioPlayer",
    ".GroupCallTopBar",
    ".CallBar",
)

TELEGRAM_STRICT_BLOCK_SELECTORS = (
    ".chat-list",
    ".ChatList",
    ".chatlist",
    ".chatlist-container",
    ".chatlist-parts",
    ".chatlist-top",
    ".chatlist-chat",
    ".ListItem.Chat",
    "#folders-container",
    ".folders-tabs",
    ".chat-folders",
    ".StoryRibbon",
    "#StoryRibbon",
    ".stories-list",
    "#search-container .chatlist",
    ".LeftSearch .search-section",
    ".GlobalSearch .search-section",
)

TELEGRAM_PICKER_ITEM_SELECTORS = (
    ".Picker .ListItem",
    ".picker-list .ListItem",
    ".picker-list [role='button']",
    ".picker-list > div",
    ".Picker h3",
    "h3.fullName",
    ".NewChat .ListItem",
    ".Management .ListItem",
    ".ContactList .ListItem",
    ".contacts-list .ListItem",
    ".selector-list li",
    ".chatlist-new .chatlist-chat",
    ".Modal .ListItem",
    "[role='dialog'] .ListItem",
    "#RightColumn .ListItem.chat-item-clickable",
    ".ListItem.PickerListItem",
    ".ListItem.chat-item-clickable",
)


def _build_telegram_extract_js(allow_chats: tuple[str, ...], max_messages: int) -> str:
    allow_json = json.dumps([c.lower() for c in allow_chats], ensure_ascii=False)
    pii_block_json = json.dumps(", ".join(TELEGRAM_PII_BLOCK_SELECTORS))
    strict_block_json = json.dumps(", ".join(TELEGRAM_STRICT_BLOCK_SELECTORS))
    picker_item_json = json.dumps(", ".join(TELEGRAM_PICKER_ITEM_SELECTORS))
    msg_cap = max(0, min(int(max_messages), 25))
    return f"""(() => {{
  if (location.hostname !== {json.dumps(TELEGRAM_WEB_HOST)}) {{
    return {{ error: "wrong_host", url: location.href }};
  }}
  const path = location.pathname || "/";
  const client = path.startsWith("/a") ? "web-a" : (path.startsWith("/k") ? "web-k" : "unknown");
  const allowRaw = {allow_json};
  const allowNorm = allowRaw.map((x) => x.replace(/^@+/, "").trim()).filter(Boolean);
  const piiBlockSel = {pii_block_json};
  const strictBlockSel = {strict_block_json};
  const pickerItemSel = {picker_item_json};

  const isVisible = (el) => {{
    if (!el || !(el instanceof Element)) return false;
    const style = window.getComputedStyle(el);
    if (!style || style.display === "none" || style.visibility === "hidden" || parseFloat(style.opacity || "1") === 0) {{
      return false;
    }}
    const rect = el.getBoundingClientRect();
    if (rect.width <= 1 || rect.height <= 1) return false;
    if (rect.right <= 0 || rect.left >= window.innerWidth || rect.bottom <= 0 || rect.top >= window.innerHeight) {{
      return false;
    }}
    return true;
  }};

  const norm = (s) => String(s || "").replace(/\\s+/g, " ").trim();
  const matchesAllow = (txt) => {{
    if (!allowNorm.length) return false;
    const low = norm(txt).toLowerCase();
    const noAt = low.replace(/@/g, "");
    return allowNorm.some((needle) => low.includes(needle) || noAt.includes(needle));
  }};

  const phoneIntlRe = /\\+\\d[\\d\\s\\-()]{{6,16}}\\d/g;
  const phoneRuRe = /\\b(?:8|7)[\\s\\-()]?\\(?\\d{{3}}\\)?[\\s\\-]?\\d{{3}}[\\s\\-]?\\d{{2}}[\\s\\-]?\\d{{2}}\\b/g;
  const emailRe = /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{{2,}}/g;
  const botTokenRe = /\\b\\d{{8,11}}:[A-Za-z0-9_-]{{30,}}\\b/g;
  const handleRe = /@[A-Za-z][A-Za-z0-9_]{{3,}}/g;

  const hasRawPiiPattern = (s) => {{
    const txt = String(s || "");
    return (
      /\\+\\d[\\d\\s\\-()]{{6,16}}\\d/.test(txt) ||
      /\\b(?:8|7)[\\s\\-()]?\\(?\\d{{3}}\\)?[\\s\\-]?\\d{{3}}[\\s\\-]?\\d{{2}}[\\s\\-]?\\d{{2}}\\b/.test(txt) ||
      /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{{2,}}/.test(txt) ||
      /\\b\\d{{8,11}}:[A-Za-z0-9_-]{{30,}}\\b/.test(txt)
    );
  }};

  const scrubLocalPii = (s) => {{
    let out = String(s || "");
    out = out.replace(botTokenRe, "[TG_TOKEN_BLOCKED]");
    out = out.replace(emailRe, "[TG_EMAIL_BLOCKED]");
    out = out.replace(phoneIntlRe, "[TG_PHONE_BLOCKED]");
    out = out.replace(phoneRuRe, "[TG_PHONE_BLOCKED]");
    out = out.replace(handleRe, (m) => {{
      const bare = m.slice(1).toLowerCase();
      return allowNorm.some((a) => a === bare) ? m : "[TG_HANDLE_BLOCKED]";
    }});
    return out;
  }};

  const authNodes = document.querySelectorAll(
    "#auth-qr-form, #auth-phone-number-form, .auth-image, canvas.qr-canvas, .auth-form, #auth-pages, .page-signQR, .page-sign"
  );
  for (const node of authNodes) {{
    if (isVisible(node)) {{
      return {{
        url: location.href,
        client,
        auth_state: "login_required",
        active_chat_allowed: false,
        active_chat_title: "",
        blocked_counts: {{ chats_hidden: 0, messages_hidden: 0, picker_items_hidden: 0, pii_blocks_hidden: 0 }},
        panel_lines: [],
        controls: [],
        messages: []
      }};
    }}
  }}

  const appReady = document.querySelector("#LeftColumn, #column-left, #MiddleColumn, #column-center, .chat-list, .chatlist");
  if (!appReady) {{
    return {{
      url: location.href,
      client,
      auth_state: "loading",
      active_chat_allowed: false,
      active_chat_title: "",
      blocked_counts: {{ chats_hidden: 0, messages_hidden: 0, picker_items_hidden: 0, pii_blocks_hidden: 0 }},
      panel_lines: [],
      controls: [],
      messages: []
    }};
  }}

  // Clear stale refs before tagging safe elements
  for (const old of document.querySelectorAll("[data-pg-tg-ref]")) {{
    old.removeAttribute("data-pg-tg-ref");
  }}

  const chatsHidden = document.querySelectorAll(
    ".chat-list .ListItem, .ChatList .ListItem, .chatlist .chatlist-chat, .ListItem.Chat"
  ).length;
  let piiBlocksHidden = document.querySelectorAll(piiBlockSel).length;

  // Determine whether currently opened chat is explicitly allowlisted
  const chatHeaderCandidates = [];
  for (const sel of [
    "#MiddleColumn .MiddleHeader .fullName",
    "#MiddleColumn .MiddleHeader h3",
    "#MiddleColumn .MiddleHeader .ChatInfo",
    "#column-center .top .peer-title",
    "#column-center .top .user-title",
    "#RightColumn .ProfileInfo .fullName",
    "#RightColumn .ProfileInfo .title",
    "#RightColumn .ChatExtra .title"
  ]) {{
    for (const el of document.querySelectorAll(sel)) {{
      if (isVisible(el)) {{
        const t = norm(el.innerText || el.textContent || "");
        if (t) chatHeaderCandidates.push(t);
      }}
    }}
  }}
  const chatHandleCandidates = [];
  if (location.hash) {{
    try {{
      const decodedHash = decodeURIComponent(location.hash);
      const hm = decodedHash.match(/@[A-Za-z][A-Za-z0-9_]{{3,}}/g) || [];
      for (const h of hm) chatHandleCandidates.push(h);
      const dm = decodedHash.match(/domain=([A-Za-z][A-Za-z0-9_]{{3,}})/i);
      if (dm) chatHandleCandidates.push("@" + dm[1]);
    }} catch (_e) {{}}
  }}
  for (const el of document.querySelectorAll("#RightColumn .ChatExtra .multiline-item, #RightColumn .ChatExtra a[href*='t.me/'], #RightColumn .ProfileInfo a[href*='t.me/']")) {{
    if (!isVisible(el)) continue;
    const t = norm((el.innerText || el.textContent || "") + " " + (el.getAttribute("href") || ""));
    const hm = t.match(/@[A-Za-z][A-Za-z0-9_]{{3,}}/g) || [];
    for (const h of hm) chatHandleCandidates.push(h);
    const tm = t.match(/t\\.me\\/([A-Za-z][A-Za-z0-9_]{{3,}})/i);
    if (tm) chatHandleCandidates.push("@" + tm[1]);
  }}
  const activeChatAllowed =
    chatHeaderCandidates.some((t) => matchesAllow(t)) ||
    chatHandleCandidates.some((t) => matchesAllow(t));
  const activeChatTitle = activeChatAllowed ? scrubLocalPii(chatHeaderCandidates[0] || "") : "";

  const isInOverlay = (el) => Boolean(el.closest(".Modal, .modal-dialog, [role='dialog'], .popup, .Menu, .bubble.menu-container, .btn-menu"));
  const isInMiddleOrRight = (el) => Boolean(el.closest("#MiddleColumn, #column-center, #RightColumn, #column-right"));
  const isInMessageList = (el) => Boolean(el.closest(".MessageList, .messages-container, .bubbles, .bubbles-inner"));

  const isStrictlyBlocked = (el) => {{
    if (!el || !(el instanceof Element)) return true;
    // Always block personal profile/settings/phone/notification subtrees (never bypassable)
    if (el.closest(piiBlockSel)) return true;
    // Note: picker items inside NewChat/Modal/Management are checked separately by allowlist
    const strict = el.closest(strictBlockSel);
    if (strict) {{
      // Allow only if it is an explicit picker container inside NewChat/Modal/Management (not main chat list)
      const inPickerContext = Boolean(el.closest(".NewChat, .Management, .Modal, [role='dialog'], #RightColumn, #column-right"));
      const isMainChatList = Boolean(el.closest(".chat-list, .ChatList, .chatlist-top, #folders-container, .folders-tabs, .StoryRibbon, #StoryRibbon"));
      if (!inPickerContext || isMainChatList) return true;
    }}
    if (isInMessageList(el) && !activeChatAllowed) return true;
    if (isInMiddleOrRight(el) && !activeChatAllowed && !isInOverlay(el)) return true;
    return false;
  }};

  let pickerItemsHidden = 0;
  const isBlockedPickerItem = (el) => {{
    const item = el.closest(pickerItemSel);
    if (!item) return false;
    const inMainList = Boolean(item.closest(".chat-list, .ChatList, .chatlist-top"));
    if (inMainList) return true;
    const txt = norm(item.innerText || item.textContent || "");
    if (matchesAllow(txt)) return false;
    pickerItemsHidden += 1;
    return true;
  }};

  // Block any control representing a user/account/peer row (with Avatar / fullName / peer-title) unless allowlisted
  const isBlockedPeerRow = (el) => {{
    if (el.matches("h3.fullName, .fullName, .peer-title, .user-title")) {{
      const txt = norm(el.innerText || el.textContent || "");
      if (matchesAllow(txt)) return false;
      piiBlocksHidden += 1;
      return true;
    }}
    const row = el.closest(".ListItem, .MenuItem, .btn-menu-item, .chat-item, .AccountItem, .picker-list > div") || el;
    const hasPeerMarker = Boolean(row.querySelector(".Avatar, .peer-title, .fullName, .ChatInfo, .user-caption"));
    if (!hasPeerMarker) return false;
    if (row.closest(".Settings, .SettingsMain, #settings-container")) {{
      piiBlocksHidden += 1;
      return true;
    }}
    const txt = norm(row.innerText || row.textContent || "");
    if (matchesAllow(txt)) return false;
    piiBlocksHidden += 1;
    return true;
  }};

  const allMessages = document.querySelectorAll("#MiddleColumn .Message, .MessageList .Message, .bubbles .bubble");
  const messagesHidden = activeChatAllowed ? 0 : allMessages.length;
  const messages = [];
  if (activeChatAllowed && {msg_cap} > 0) {{
    const slice = [...allMessages].slice(-{msg_cap});
    for (const msg of slice) {{
      if (!isVisible(msg)) continue;
      const t = scrubLocalPii(norm(msg.innerText || msg.textContent || "").slice(0, 600));
      if (t) messages.push(t);
    }}
  }}

  const controls = [];
  const taggedEls = new Set();
  const seenKeys = new Set();
  let refIdx = 0;

  const controlSel = [
    "button",
    "a[href]",
    "input",
    "textarea",
    "[contenteditable='true']",
    "[role='button']",
    "[role='menuitem']",
    "[role='checkbox']",
    "[role='switch']",
    "[role='radio']",
    "[role='option']",
    ".MenuItem",
    ".btn-menu-item",
    ".ListItem-button",
    ".checkbox-field",
    ".radio-field"
  ].join(", ");

  const detectRegion = (el) => {{
    if (el.closest(".Modal, .modal-dialog, [role='dialog'], .popup")) return "modal";
    if (el.closest(".Menu, .btn-menu, .bubble.menu-container")) return "menu";
    if (el.closest(".Picker, .NewChat, .Management")) return "wizard";
    if (el.closest("#RightColumn, #column-right")) return "right-panel";
    if (el.closest("#MiddleColumn .Composer, .chat-input")) return "composer";
    if (el.closest("#MiddleColumn .MiddleHeader, #column-center .top")) return "chat-header";
    if (el.closest("#LeftColumn, #column-left")) return "left-chrome";
    return "page";
  }};

  for (const el of document.querySelectorAll(controlSel)) {{
    if (!isVisible(el)) continue;
    if (isStrictlyBlocked(el)) continue;
    if (isBlockedPickerItem(el)) continue;
    if (isBlockedPeerRow(el)) continue;

    // Avoid tagging inner child if clickable parent already tagged
    let parent = el.parentElement;
    let skipNested = false;
    while (parent) {{
      if (taggedEls.has(parent) && !["INPUT", "TEXTAREA"].includes(el.tagName)) {{
        skipNested = true;
        break;
      }}
      parent = parent.parentElement;
    }}
    if (skipNested) continue;

    // Never expose global chat search input in LeftMainHeader to prevent accidental personal contact lookup
    if (el.id === "telegram-search-input" || el.closest(".LeftMainHeader .SearchInput")) {{
      continue;
    }}

    const tag = el.tagName.toLowerCase();
    const inputType = (el.getAttribute("type") || "").toLowerCase();
    const autocomplete = (el.getAttribute("autocomplete") || "").toLowerCase();
    const sensitiveInput = (
      inputType === "password" ||
      inputType === "tel" ||
      autocomplete.includes("tel") ||
      autocomplete.includes("password") ||
      autocomplete.includes("one-time-code")
    );

    const aria = norm(el.getAttribute("aria-label") || "");
    const title = norm(el.getAttribute("title") || "");
    const placeholder = norm(el.getAttribute("placeholder") || "");
    let forLabel = "";
    if (el.id) {{
      const lbl = document.querySelector(`label[for="${{CSS.escape(el.id)}}"]`);
      if (lbl) forLabel = norm(lbl.innerText || lbl.textContent || "");
    }}
    if (!forLabel && el.closest("label")) {{
      forLabel = norm(el.closest("label").innerText || el.closest("label").textContent || "");
    }}
    const ownText = (tag === "input" || tag === "textarea")
      ? ""
      : norm(el.innerText || el.textContent || "").slice(0, 120);

    // If inside Settings and the control contains raw PII (phone/email/token), skip it completely
    if (el.closest(".Settings, .SettingsMain, #settings-container") && hasRawPiiPattern(`${{aria}} ${{title}} ${{ownText}}`)) {{
      piiBlocksHidden += 1;
      continue;
    }}

    const rawLabel = [aria, forLabel, title, placeholder, ownText].find((x) => x) || "";
    const label = scrubLocalPii(rawLabel);
    const safePlaceholder = scrubLocalPii(placeholder);
    const valuePreview = (!sensitiveInput && (tag === "input" || tag === "textarea"))
      ? scrubLocalPii(norm(el.value || "").slice(0, 80))
      : "";
    if (!label && !valuePreview && tag !== "input" && tag !== "textarea" && !el.isContentEditable) {{
      continue;
    }}

    const region = detectRegion(el);
    const dedupKey = `${{region}}|${{tag}}|${{inputType}}|${{label}}|${{safePlaceholder}}`;
    if (seenKeys.has(dedupKey) && tag !== "input" && tag !== "textarea") continue;
    seenKeys.add(dedupKey);

    refIdx += 1;
    const ref = `tg-${{refIdx}}`;
    el.setAttribute("data-pg-tg-ref", ref);
    taggedEls.add(el);

    controls.push({{
      ref,
      region,
      tag,
      type: inputType || (el.isContentEditable ? "contenteditable" : ""),
      role: el.getAttribute("role") || "",
      label: label.slice(0, 120),
      placeholder: safePlaceholder.slice(0, 80),
      value: valuePreview,
      checked: typeof el.checked === "boolean" ? el.checked : (el.getAttribute("aria-checked") === "true"),
      disabled: Boolean(el.disabled || el.getAttribute("aria-disabled") === "true")
    }});
    if (controls.length >= 60) break;
  }}

  // Extract concise safe panel text (headings, form instructions, status) outside blocked containers and Settings
  const panelLines = [];
  const panelSeen = new Set();
  const panelSelectors = [
    ".Modal h1, .Modal h2, .Modal h3, .Modal h4, .Modal p, .Modal .modal-title, .Modal .modal-content",
    "[role='dialog'] h1, [role='dialog'] h2, [role='dialog'] h3, [role='dialog'] p",
    ".popup .popup-title, .popup .popup-description",
    ".NewChat .left-header h3, .NewChat .header-title, .NewChat .note, .NewChat .info",
    ".LeftColumn .left-header h3, .LeftColumn .NewChannel h3, .LeftColumn .NewGroup h3",
    ".Management .left-header h3, .Management .section-help, .Management .note"
  ];
  if (activeChatAllowed) {{
    panelSelectors.push("#RightColumn .right-header h3, #RightColumn .section-help, #RightColumn .note");
  }}
  for (const sel of panelSelectors) {{
    for (const el of document.querySelectorAll(sel)) {{
      if (!isVisible(el)) continue;
      if (isStrictlyBlocked(el)) continue;
      if (el.closest(".Settings, .SettingsMain, #settings-container, .picker-list")) continue;
      if (el.matches(".fullName, .peer-title, .user-title")) continue;
      if (el.closest(pickerItemSel)) continue;
      const t = scrubLocalPii(norm(el.innerText || el.textContent || "").slice(0, 240));
      if (t && !panelSeen.has(t)) {{
        panelSeen.add(t);
        panelLines.push(t);
      }}
      if (panelLines.length >= 25) break;
    }}
  }}

  return {{
    url: location.href,
    client,
    auth_state: "authenticated",
    active_chat_allowed: activeChatAllowed,
    active_chat_title: activeChatTitle,
    blocked_counts: {{
      chats_hidden: chatsHidden,
      messages_hidden: messagesHidden,
      picker_items_hidden: pickerItemsHidden,
      pii_blocks_hidden: piiBlocksHidden
    }},
    panel_lines: panelLines,
    controls,
    messages
  }};
}})()"""


def _build_telegram_action_js(
    action: str,
    ref: str,
    text: str,
    key: str,
    clear: bool,
) -> str:
    pii_block_json = json.dumps(", ".join(TELEGRAM_PII_BLOCK_SELECTORS))
    strict_block_json = json.dumps(", ".join(TELEGRAM_STRICT_BLOCK_SELECTORS))
    return f"""(() => {{
  if (location.hostname !== {json.dumps(TELEGRAM_WEB_HOST)}) {{
    return {{ ok: false, error: "wrong_host" }};
  }}
  const action = {json.dumps(action)};
  const ref = {json.dumps(ref)};
  const text = {json.dumps(text, ensure_ascii=False)};
  const key = {json.dumps(key)};
  const shouldClear = {json.dumps(bool(clear))};
  const piiBlockSel = {pii_block_json};
  const strictBlockSel = {strict_block_json};

  const isMainChatListBlocked = (el) => {{
    if (!el || !(el instanceof Element)) return true;
    if (el.closest(piiBlockSel)) return true;
    const strict = el.closest(strictBlockSel);
    if (!strict) return false;
    const inPickerContext = Boolean(el.closest(".NewChat, .Management, .Modal, [role='dialog'], #RightColumn, #column-right"));
    const isMainChatList = Boolean(el.closest(".chat-list, .ChatList, .chatlist-top, #folders-container, .folders-tabs, .StoryRibbon, #StoryRibbon"));
    return !inPickerContext || isMainChatList;
  }};

  let el = null;
  if (ref) {{
    el = document.querySelector(`[data-pg-tg-ref="${{CSS.escape(ref)}}"]`);
    if (!el) return {{ ok: false, error: "ref_not_found", ref }};
    if (isMainChatListBlocked(el)) return {{ ok: false, error: "blocked_element", ref }};
  }}

  if (action === "click") {{
    if (!el) return {{ ok: false, error: "missing_ref" }};
    el.scrollIntoView({{ block: "center", inline: "center" }});
    const opts = {{ bubbles: true, cancelable: true, view: window }};
    el.dispatchEvent(new PointerEvent("pointerdown", opts));
    el.dispatchEvent(new MouseEvent("mousedown", opts));
    el.dispatchEvent(new PointerEvent("pointerup", opts));
    el.dispatchEvent(new MouseEvent("mouseup", opts));
    el.click();
    return {{ ok: true, action, ref, tag: el.tagName.toLowerCase() }};
  }}

  if (action === "prepare-type") {{
    if (!el) return {{ ok: false, error: "missing_ref" }};
    el.scrollIntoView({{ block: "center", inline: "center" }});
    el.focus();
    const tag = el.tagName.toLowerCase();
    if (tag === "input" || tag === "textarea") {{
      if (shouldClear && typeof el.select === "function") {{
        el.select();
      }} else if (!shouldClear && typeof el.setSelectionRange === "function") {{
        const len = String(el.value || "").length;
        el.setSelectionRange(len, len);
      }}
      return {{ ok: true, action: "type", ref, tag }};
    }}
    if (el.isContentEditable) {{
      const sel = window.getSelection();
      const range = document.createRange();
      range.selectNodeContents(el);
      if (!shouldClear) range.collapse(false);
      if (sel) {{
        sel.removeAllRanges();
        sel.addRange(range);
      }}
      return {{ ok: true, action: "type", ref, tag: "contenteditable" }};
    }}
    return {{ ok: false, error: "element_not_editable", ref, tag }};
  }}

  if (action === "prepare-key") {{
    if (el) {{
      el.scrollIntoView({{ block: "center", inline: "center" }});
      el.focus();
    }}
    return {{ ok: true, action: "key", ref: ref || "", key }};
  }}

  if (action === "type") {{
    if (!el) return {{ ok: false, error: "missing_ref" }};
    el.scrollIntoView({{ block: "center", inline: "center" }});
    el.focus();
    const tag = el.tagName.toLowerCase();
    if (tag === "input" || tag === "textarea") {{
      const proto = tag === "textarea" ? window.HTMLTextAreaElement.prototype : window.HTMLInputElement.prototype;
      const setter = Object.getOwnPropertyDescriptor(proto, "value")?.set;
      const nextVal = shouldClear ? text : String(el.value || "") + text;
      if (setter) {{
        setter.call(el, nextVal);
      }} else {{
        el.value = nextVal;
      }}
      el.dispatchEvent(new Event("input", {{ bubbles: true }}));
      el.dispatchEvent(new Event("change", {{ bubbles: true }}));
      return {{ ok: true, action, ref, tag, chars: nextVal.length }};
    }}
    if (el.isContentEditable) {{
      if (shouldClear) {{
        document.execCommand("selectAll", false);
      }}
      const inserted = document.execCommand("insertText", false, text);
      if (!inserted) {{
        el.textContent = shouldClear ? text : (el.textContent || "") + text;
      }}
      el.dispatchEvent(new InputEvent("input", {{ bubbles: true, data: text, inputType: "insertText" }}));
      return {{ ok: true, action, ref, tag: "contenteditable", chars: text.length }};
    }}
    return {{ ok: false, error: "element_not_editable", ref, tag }};
  }}

  if (action === "key") {{
    const target = el || document.activeElement || document.body;
    const keyCodes = {{ Enter: 13, Escape: 27, Tab: 9, Backspace: 8, ArrowDown: 40, ArrowUp: 38 }};
    const code = keyCodes[key] || 0;
    const init = {{ key, code: key, keyCode: code, which: code, bubbles: true, cancelable: true }};
    target.dispatchEvent(new KeyboardEvent("keydown", init));
    if (key === "Enter") {{
      target.dispatchEvent(new KeyboardEvent("keypress", init));
    }}
    target.dispatchEvent(new KeyboardEvent("keyup", init));
    return {{ ok: true, action, ref: ref || "", key }};
  }}

  return {{ ok: false, error: "unsupported_action" }};
}})()"""


class GuardError(Exception):
    """Transport, HTTP, or fail-closed error."""

    exit_code = 1


class PolicyDeniedError(GuardError):
    """Raised when CDP or mailbox policy verification fails."""

    exit_code = 2


class DocumentBlockedError(GuardError):
    """Raised when document inspection blocks extraction (scan or embedded images)."""

    exit_code = 3


def _default_url() -> str:
    return (os.environ.get("PRIVACY_GUARD_URL") or DEFAULT_URL).strip().rstrip("/")


def _write_secure(path: Path, data: bytes, mode: int = 0o600) -> Path:
    resolved = path.expanduser()
    resolved.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    tmp = resolved.with_name(f".{resolved.name}.tmp.{os.getpid()}")
    try:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(fd)
        os.chmod(tmp, mode)
        os.replace(tmp, resolved)
    finally:
        tmp.unlink(missing_ok=True)
    return resolved.resolve()


def _save_vault(vault: Any, vault_out: Path | None) -> str | None:
    if vault_out is None:
        return None
    if not isinstance(vault, dict):
        raise GuardError("unexpected vault format from server")
    payload = (json.dumps(vault, ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode("utf-8")
    return str(_write_secure(vault_out, payload, 0o600))


def _extract_http_error(exc: urllib.error.HTTPError, url: str) -> GuardError:
    detail = f"HTTP {exc.code}"
    try:
        raw = exc.read().decode("utf-8", errors="replace")
        parsed = json.loads(raw)
        if isinstance(parsed, dict) and parsed.get("detail"):
            detail = f"HTTP {exc.code}: {parsed['detail']}"
        elif raw.strip():
            detail = f"HTTP {exc.code}: {raw.strip()[:200]}"
    except (OSError, ValueError):
        detail = f"HTTP {exc.code}"
    return GuardError(f"privacy-guard request failed ({url}): {detail}")


def _http_json(
    url: str,
    *,
    method: str = "GET",
    payload: dict[str, Any] | None = None,
    timeout: float = 300.0,
) -> dict[str, Any]:
    headers = {"Accept": "application/json"}
    data: bytes | None = None
    if payload is not None:
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        headers["Content-Type"] = "application/json; charset=utf-8"

    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8")
            parsed = json.loads(raw)
            if not isinstance(parsed, dict):
                raise GuardError(f"unexpected non-object JSON response from {url}")
            return parsed
    except urllib.error.HTTPError as exc:
        raise _extract_http_error(exc, url) from exc
    except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
        raise GuardError(f"privacy-guard request error ({url}): {exc}") from exc


def _http_multipart_file(
    url: str,
    file_path: Path,
    fields: dict[str, str],
    *,
    timeout: float = 300.0,
) -> dict[str, Any]:
    resolved = file_path.expanduser()
    if not resolved.is_file():
        raise GuardError(f"file not found: {file_path}")
    file_bytes = resolved.read_bytes()
    if len(file_bytes) > MAX_DOCUMENT_BYTES:
        raise GuardError(f"file exceeds 20 MiB limit: {len(file_bytes)} bytes")

    boundary = f"pg-{uuid.uuid4().hex}"
    body = bytearray()
    for name, value in fields.items():
        body.extend(f"--{boundary}\r\n".encode("ascii"))
        body.extend(f'Content-Disposition: form-data; name="{name}"\r\n\r\n'.encode())
        body.extend(f"{value}\r\n".encode())

    mime_type = mimetypes.guess_type(resolved.name)[0] or "application/octet-stream"
    safe_filename = resolved.name.replace('"', "_").replace("\r", "_").replace("\n", "_")
    body.extend(f"--{boundary}\r\n".encode("ascii"))
    body.extend(
        (
            f'Content-Disposition: form-data; name="file"; filename="{safe_filename}"\r\n'
            f"Content-Type: {mime_type}\r\n\r\n"
        ).encode()
    )
    body.extend(file_bytes)
    body.extend(f"\r\n--{boundary}--\r\n".encode("ascii"))

    req = urllib.request.Request(
        url,
        data=bytes(body),
        headers={
            "Accept": "application/json",
            "Content-Type": f"multipart/form-data; boundary={boundary}",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8")
            parsed = json.loads(raw)
            if not isinstance(parsed, dict):
                raise GuardError(f"unexpected non-object JSON response from {url}")
            return parsed
    except urllib.error.HTTPError as exc:
        raise _extract_http_error(exc, url) from exc
    except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
        raise GuardError(f"privacy-guard upload error ({url}): {exc}") from exc


class _LocalWebSocket:
    """Minimal RFC 6455 client over stdlib socket strictly for loopback CDP."""

    def __init__(self, ws_url: str, timeout: float = 10.0) -> None:
        parsed = urllib.parse.urlsplit(ws_url)
        if parsed.scheme != "ws" or parsed.hostname not in ("127.0.0.1", "localhost"):
            raise PolicyDeniedError(f"refusing non-loopback CDP WebSocket URL: {ws_url!r}")
        host = parsed.hostname
        port = parsed.port or 80
        resource = parsed.path or "/"
        if parsed.query:
            resource = f"{resource}?{parsed.query}"

        self._sock = socket.create_connection((host, port), timeout=timeout)
        self._buf = bytearray()
        key = base64.b64encode(os.urandom(16)).decode("ascii")
        req = (
            f"GET {resource} HTTP/1.1\r\n"
            f"Host: {host}:{port}\r\n"
            f"Upgrade: websocket\r\n"
            f"Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\n"
            f"Sec-WebSocket-Version: 13\r\n\r\n"
        ).encode("ascii")
        self._sock.sendall(req)

        while b"\r\n\r\n" not in self._buf:
            chunk = self._sock.recv(4096)
            if not chunk:
                raise GuardError("CDP WebSocket handshake closed unexpectedly")
            self._buf.extend(chunk)
        header_end = self._buf.index(b"\r\n\r\n")
        header_text = bytes(self._buf[:header_end]).decode("latin-1")
        del self._buf[: header_end + 4]

        status_line = header_text.splitlines()[0]
        if "101" not in status_line:
            raise GuardError(f"CDP WebSocket handshake failed: {status_line}")
        expected_accept = base64.b64encode(
            hashlib.sha1((key + WS_GUID).encode("ascii")).digest()
        ).decode("ascii")
        if expected_accept not in header_text:
            raise GuardError("CDP WebSocket invalid Sec-WebSocket-Accept")

    def _read_exact(self, n: int) -> bytes:
        while len(self._buf) < n:
            chunk = self._sock.recv(max(4096, n - len(self._buf)))
            if not chunk:
                raise GuardError("CDP WebSocket EOF")
            self._buf.extend(chunk)
        data = bytes(self._buf[:n])
        del self._buf[:n]
        return data

    def _send_frame(self, opcode: int, payload: bytes) -> None:
        header = bytearray([0x80 | opcode])
        length = len(payload)
        if length < 126:
            header.append(0x80 | length)
        elif length < 65536:
            header.append(0x80 | 126)
            header.extend(struct.pack("!H", length))
        else:
            header.append(0x80 | 127)
            header.extend(struct.pack("!Q", length))
        mask = os.urandom(4)
        header.extend(mask)
        masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        self._sock.sendall(bytes(header) + masked)

    def send_text(self, text: str) -> None:
        self._send_frame(0x1, text.encode("utf-8"))

    def recv_text(self) -> str:
        fragments: list[bytes] = []
        while True:
            b1, b2 = self._read_exact(2)
            fin = bool(b1 & 0x80)
            opcode = b1 & 0x0F
            masked = bool(b2 & 0x80)
            length = b2 & 0x7F
            if length == 126:
                (length,) = struct.unpack("!H", self._read_exact(2))
            elif length == 127:
                (length,) = struct.unpack("!Q", self._read_exact(8))
            mask_key = self._read_exact(4) if masked else b""
            payload = self._read_exact(length)
            if masked:
                payload = bytes(b ^ mask_key[i % 4] for i, b in enumerate(payload))

            if opcode == 0x8:
                raise GuardError("CDP WebSocket closed by target")
            if opcode == 0x9:
                self._send_frame(0xA, payload)
                continue
            if opcode == 0xA:
                continue
            if opcode in (0x1, 0x2, 0x0):
                fragments.append(payload)
                if fin:
                    return b"".join(fragments).decode("utf-8")

    def close(self) -> None:
        try:
            self._send_frame(0x8, b"")
        except OSError:
            pass
        self._sock.close()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *_args: object) -> None:
        self.close()


class _CdpSession:
    def __init__(self, ws_url: str, timeout: float = 10.0) -> None:
        self._ws = _LocalWebSocket(ws_url, timeout=timeout)
        self._next_id = 1

    def call(self, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        msg_id = self._next_id
        self._next_id += 1
        self._ws.send_text(
            json.dumps(
                {
                    "id": msg_id,
                    "method": method,
                    "params": params or {},
                }
            )
        )
        while True:
            msg = json.loads(self._ws.recv_text())
            if msg.get("id") != msg_id:
                continue
            if "error" in msg:
                raise GuardError(f"CDP error: {msg['error']}")
            res = msg.get("result", {})
            return res if isinstance(res, dict) else {}

    def evaluate(self, expression: str) -> Any:
        result = self.call(
            "Runtime.evaluate",
            {"expression": expression, "returnByValue": True},
        )
        if "exceptionDetails" in result:
            raise GuardError("CDP Runtime.evaluate exception")
        return result.get("result", {}).get("value")

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *_args: object) -> None:
        self._ws.close()


def _normalize_cdp_base(cdp: str) -> str:
    raw = cdp.strip()
    if raw.isdigit():
        return f"http://127.0.0.1:{raw}"
    parsed = urllib.parse.urlsplit(raw)
    if parsed.scheme not in ("http", "https") or parsed.hostname not in ("127.0.0.1", "localhost"):
        raise PolicyDeniedError(f"refusing non-loopback CDP endpoint: {cdp!r}")
    return f"{parsed.scheme}://{parsed.netloc}"


def _pick_cdp_page_ws(cdp_base: str, tab_url_prefix: str | None = None) -> str:
    try:
        with urllib.request.urlopen(f"{cdp_base}/json/list", timeout=5) as resp:
            tabs = json.loads(resp.read().decode("utf-8"))
    except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
        raise GuardError(f"failed to query CDP target list at {cdp_base}: {exc}") from exc
    pages = [t for t in tabs if t.get("type") == "page" and t.get("webSocketDebuggerUrl")]
    if tab_url_prefix:
        pages = [t for t in pages if str(t.get("url", "")).startswith(tab_url_prefix)]
    if not pages:
        raise GuardError(f"no matching CDP page tab found for prefix {tab_url_prefix!r}")
    return str(pages[0]["webSocketDebuggerUrl"])


def _parse_allowed_mailboxes(allowed_mailbox: str | Iterable[str]) -> tuple[str, ...]:
    if isinstance(allowed_mailbox, str):
        parts = re.split(r"[,\s;]+", allowed_mailbox.strip())
    else:
        parts = [str(p).strip() for p in allowed_mailbox]
    cleaned = tuple(dict.fromkeys(p.lower() for p in parts if p))
    if not cleaned:
        raise PolicyDeniedError("allowed mailbox allowlist is empty")
    return cleaned


def _verify_mailbox_candidates(
    dom_emails_raw: Any,
    fallback_emails_raw: Any,
    allowed_mailbox: str | Iterable[str],
    provider_domains: tuple[str, ...],
    provider_label: str,
) -> str:
    allowed = _parse_allowed_mailboxes(allowed_mailbox)
    allowed_set = set(allowed)
    allowed_display = ", ".join(allowed)

    dom_emails = [str(e).strip().lower() for e in (dom_emails_raw or []) if str(e).strip()]
    fallback_emails = [str(e).strip().lower() for e in (fallback_emails_raw or []) if str(e).strip()]

    if dom_emails:
        other_provider = [e for e in dom_emails if e not in allowed_set and e.endswith(provider_domains)]
        matched = next((e for e in dom_emails if e in allowed_set), None)
        if other_provider or matched is None:
            raise PolicyDeniedError(
                f"active {provider_label} account ({', '.join(dom_emails)}) does not match {allowed_display}"
            )
        return matched

    other_fallback = [e for e in fallback_emails if e not in allowed_set and e.endswith(provider_domains)]
    matched_fb = next((e for e in fallback_emails if e in allowed_set), None)
    if other_fallback or matched_fb is None:
        found = ", ".join(fallback_emails) if fallback_emails else "none"
        raise PolicyDeniedError(
            f"unable to verify active {provider_label} mailbox {allowed_display} (detected: {found})"
        )
    return matched_fb


def verify_yandex_mailbox(
    payload: dict[str, Any], allowed_mailbox: str | Iterable[str] = DEFAULT_ALLOWED_YANDEX_MAILBOXES
) -> str:
    """Confirm active Yandex Mail account matches allowed_mailbox before any output/redaction."""
    return _verify_mailbox_candidates(
        payload.get("dom_emails"),
        payload.get("script_emails"),
        allowed_mailbox,
        _YANDEX_DOMAINS,
        "Yandex Mail",
    )


def verify_gmail_mailbox(
    payload: dict[str, Any], allowed_mailbox: str | Iterable[str] = DEFAULT_ALLOWED_GMAIL_MAILBOXES
) -> str:
    """Confirm active Gmail account matches allowed_mailbox before any output/redaction."""
    return _verify_mailbox_candidates(
        payload.get("dom_emails"),
        payload.get("title_emails"),
        allowed_mailbox,
        _GMAIL_DOMAINS,
        "Gmail",
    )


def _strip_url_query(raw_url: str) -> str:
    parsed = urllib.parse.urlsplit(raw_url.strip())
    if not parsed.scheme or not parsed.netloc:
        return ""
    return urllib.parse.urlunsplit((parsed.scheme, parsed.netloc, parsed.path, "", ""))


def _read_input_text(file_path: Path | None) -> str:
    if file_path is not None:
        resolved = file_path.expanduser()
        if not resolved.is_file():
            raise GuardError(f"input file not found: {file_path}")
        return resolved.read_text(encoding="utf-8")
    if sys.stdin.isatty():
        raise GuardError("provide --file or pipe text via stdin")
    return sys.stdin.read()


def _sanitize_stats(raw_stats: Any) -> dict[str, Any]:
    if not isinstance(raw_stats, dict):
        return {}
    cleaned: dict[str, Any] = {}
    for key, val in raw_stats.items():
        if key in ("raw_chunks", "entities", "raw_text"):
            continue
        if isinstance(val, dict):
            cleaned[key] = _sanitize_stats(val)
        elif not isinstance(val, list):
            cleaned[key] = val
    return cleaned


def _safe_redact_summary(
    resp: dict[str, Any],
    *,
    vault_path: str | None,
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    vault = resp.get("vault") if isinstance(resp.get("vault"), dict) else {}
    summary: dict[str, Any] = {
        "mode_requested": resp.get("mode_requested", ""),
        "mode_used": resp.get("mode_used", ""),
        "strict_profile": bool(resp.get("strict_profile", False)),
        "strict_triggers": [str(t) for t in (resp.get("strict_triggers") or []) if isinstance(t, str)],
        "escalation_reasons": resp.get("escalation_reasons") or [],
        "vault_entries": len(vault),
        "vault_path": vault_path,
        "stats": _sanitize_stats(resp.get("stats")),
        "redacted_text": resp.get("redacted_text", ""),
    }
    if extra:
        summary.update(extra)
    return summary


def _format_email_payload(raw_page: dict[str, Any]) -> tuple[str, list[str]]:
    body = str(raw_page.get("body") or "").strip()
    subject = str(raw_page.get("subject") or "").strip()
    header = str(raw_page.get("header") or "").strip()
    date = str(raw_page.get("date") or "").strip()
    attachments = raw_page.get("attachments") or []
    attachment_names = [
        str(item.get("name") or "").strip()
        for item in attachments
        if isinstance(item, dict) and str(item.get("name") or "").strip()
    ]
    attachment_urls = [
        str(item.get("href") or "").strip()
        for item in attachments
        if isinstance(item, dict) and str(item.get("href") or "").strip()
    ]
    if not body:
        has_viewer = bool(raw_page.get("has_message_viewer"))
        if not (has_viewer and (subject or header or attachment_names or attachment_urls)):
            return "", []
    lines: list[str] = []
    if subject:
        lines.append(f"Subject: {subject}")
    if header:
        lines.append(f"Header: {header}")
    if date:
        lines.append(f"Date: {date}")
    if attachment_names:
        lines.append(f"Attachments: {', '.join(attachment_names)}")
    lines.extend(["", body or "(empty message body)"])
    return "\n".join(lines).strip(), attachment_urls


def _redact_and_print(
    args: argparse.Namespace,
    text: str,
    *,
    mode: str | None = None,
    meta_prefix: str = "",
    extra: dict[str, Any] | None = None,
    attachment_urls: list[str] | None = None,
) -> int:
    effective_mode = mode or getattr(args, "mode", None) or getattr(args, "default_mode", "auto")
    resp = _http_json(
        f"{args.url.rstrip('/')}/v1/redact",
        method="POST",
        payload={
            "text": text,
            "mode": effective_mode,
            "cache_prompt": not args.no_cache_prompt,
        },
        timeout=args.timeout,
    )
    vault_path = _save_vault(resp.get("vault", {}), args.vault_out)
    summary = _safe_redact_summary(resp, vault_path=vault_path, extra=extra)
    if args.json:
        print(json.dumps(summary, ensure_ascii=False, indent=2))
    else:
        reasons = ",".join(summary["escalation_reasons"]) or "-"
        parts = ["[privacy-guard]"]
        if meta_prefix:
            parts.append(meta_prefix)
        parts.append(f"mode={summary['mode_used']}")
        parts.append(f"reasons={reasons}")
        parts.append(f"vault_entries={summary['vault_entries']}")
        if vault_path:
            parts.append(f"vault_path={vault_path}")
        print(" ".join(parts), file=sys.stderr)
        out_txt = summary["redacted_text"]
        print(out_txt, end="" if out_txt.endswith("\n") else "\n")
        if attachment_urls:
            print("\nAttachment URLs:")
            for href in attachment_urls:
                print(f"- {href}")
    return 0


def _expand_and_normpath(raw_path: Path | str, cwd: Path | str | None = None) -> str:
    text = str(raw_path).strip()
    home = str(Path.home())
    if text == "~":
        text = home
    elif text.startswith("~/"):
        text = f"{home}/{text[2:]}"
    elif text == "$HOME":
        text = home
    elif text.startswith("$HOME/"):
        text = f"{home}/{text[6:]}"
    if os.path.isabs(text):
        return os.path.normpath(text)
    base = str(cwd) if cwd is not None else os.getcwd()
    return os.path.normpath(os.path.join(base, text))


def _is_inside_prefix(child: str, parent: str) -> bool:
    clean_parent = "/" if parent == "/" else os.path.normpath(parent)
    if clean_parent == "/":
        return child.startswith("/")
    return child == clean_parent or child.startswith(f"{clean_parent}/")


def _glob_matches_basename(glob_pattern: str, name: str) -> bool:
    parts: list[str] = ["^"]
    for ch in glob_pattern:
        if ch == "*":
            parts.append(".*")
        elif ch == "?":
            parts.append(".")
        else:
            parts.append(re.escape(ch))
    parts.append("$")
    return bool(re.match("".join(parts), name, flags=re.IGNORECASE))


def _load_path_policy(policy_path: Path | None = None) -> dict[str, Any]:
    env_override = os.environ.get("PRIVACY_PATHS_POLICY", "").strip()
    if policy_path is not None:
        chosen = policy_path.expanduser()
    elif env_override:
        chosen = Path(env_override).expanduser()
    elif DEFAULT_PATH_POLICY.is_file():
        chosen = DEFAULT_PATH_POLICY
    else:
        chosen = FALLBACK_PATH_POLICY

    try:
        raw = chosen.read_text(encoding="utf-8")
        parsed = json.loads(raw)
    except (OSError, ValueError) as exc:
        raise PolicyDeniedError(f"failed to load privacy path policy ({chosen}): {exc}") from exc
    if not isinstance(parsed, dict):
        raise PolicyDeniedError(f"invalid privacy path policy format: {chosen}")

    def _exp(p: Any) -> str:
        return _expand_and_normpath(str(p))

    deny = parsed.get("deny")
    if isinstance(deny, dict):
        if isinstance(deny.get("exact_paths"), list):
            deny["exact_paths"] = [_exp(x) for x in deny["exact_paths"]]
        if isinstance(deny.get("prefixes"), list):
            deny["prefixes"] = [_exp(x) for x in deny["prefixes"]]
    for key in ("guard_roots", "mixed_roots"):
        if isinstance(parsed.get(key), list):
            for entry in parsed[key]:
                if isinstance(entry, dict) and entry.get("path"):
                    entry["path"] = _exp(entry["path"])
    for key in ("allow_roots", "system_allow_prefixes", "default_external_media_prefixes", "marker_stop_dirs"):
        if isinstance(parsed.get(key), list):
            parsed[key] = [_exp(x) for x in parsed[key]]
    return parsed


def _normalize_worktree_agent_path(resolved_path: str, policy: dict[str, Any]) -> str:
    cfg = policy.get("worktree_agent_rewrite")
    if not isinstance(cfg, dict):
        return resolved_path

    marker = str(cfg.get("worktree_marker") or "/worktrees/")
    segment = str(cfg.get("repo_segment") or "/agent")
    canonical_prefix = _expand_and_normpath(str(cfg.get("canonical_prefix") or str(Path.home())))
    idx = resolved_path.find(marker)
    if idx != -1:
        after_marker = resolved_path[idx + len(marker) :]
        slash_idx = after_marker.find("/")
        if slash_idx > 0:
            rest = after_marker[slash_idx:]
            if rest == segment:
                return canonical_prefix
            if rest.startswith(f"{segment}/"):
                return f"{canonical_prefix}{rest[len(segment) :]}"

    gw_prefix = str(cfg.get("git_workspaces_prefix") or "")
    if gw_prefix and _is_inside_prefix(resolved_path, gw_prefix) and resolved_path != gw_prefix:
        tail = resolved_path[len(gw_prefix) + 1 :]
        branch_slash = tail.find("/")
        if branch_slash == -1:
            return canonical_prefix
        return f"{canonical_prefix}{tail[branch_slash:]}"

    return resolved_path


def _read_marker_mode(marker_path: str, default_mode: str) -> str:
    try:
        text = Path(marker_path).read_text(encoding="utf-8")
    except OSError:
        return default_mode
    for line in text.splitlines():
        trimmed = line.strip()
        if not trimmed or trimmed.startswith("#"):
            continue
        candidate = trimmed.lower()
        return candidate if candidate in VALID_GUARD_MODES else default_mode
    return default_mode


def _find_guarded_marker(
    resolved_path: str, *, is_dir: bool, policy: dict[str, Any]
) -> tuple[str, str] | None:
    marker_name = str(policy.get("marker_file") or ".guarded")
    stop_dirs = {
        _expand_and_normpath(str(d))
        for d in (policy.get("marker_stop_dirs") or [str(Path.home()), "/"])
    }
    default_mode = str(policy.get("marker_default_mode") or "auto")

    cur_dir = resolved_path if is_dir else os.path.dirname(resolved_path)
    while cur_dir and cur_dir not in stop_dirs:
        candidate = os.path.join(cur_dir, marker_name)
        if os.path.isfile(candidate):
            return candidate, _read_marker_mode(candidate, default_mode)
        parent = os.path.dirname(cur_dir)
        if parent == cur_dir:
            break
        cur_dir = parent
    return None


def _shell_quote_arg(value: str) -> str:
    if re.match(r"^[A-Za-z0-9_./:-]+$", value):
        return value
    return "'" + value.replace("'", "'\\''") + "'"


def _build_recommended_command(
    target_path: str, *, mode: str, ext: str, is_dir: bool, policy: dict[str, Any]
) -> str | None:
    if is_dir:
        return None
    doc_exts = {str(e).lower() for e in (policy.get("redact_doc_extensions") or [])}
    text_exts = {str(e).lower() for e in (policy.get("redact_text_extensions") or [])}
    quoted = _shell_quote_arg(target_path)
    if ext in doc_exts:
        return (
            f"{PRIVACY_GUARD_CMD_PREFIX} redact-doc {quoted} "
            f"--mode {mode} --vault-out /tmp/pg-vault.json --json"
        )
    if not ext or ext in text_exts:
        return (
            f"{PRIVACY_GUARD_CMD_PREFIX} redact --file {quoted} "
            f"--mode {mode} --vault-out /tmp/pg-vault.json --json"
        )
    return None


def _evaluate_single_resolved_path(resolved_path: str, policy: dict[str, Any]) -> dict[str, Any]:
    base = os.path.basename(resolved_path)
    lower_base = base.lower()
    ext = os.path.splitext(lower_base)[1]
    is_dir = os.path.isdir(resolved_path)

    deny_cfg = policy.get("deny") or {}
    exact_paths = {os.path.normpath(str(p)) for p in (deny_cfg.get("exact_paths") or [])}
    if resolved_path in exact_paths:
        return {
            "decision": "deny",
            "mode": None,
            "reason": "secret_file",
            "rule": resolved_path,
            "path": resolved_path,
            "recommended_command": None,
        }

    for prefix in deny_cfg.get("prefixes") or []:
        norm_prefix = os.path.normpath(str(prefix))
        if _is_inside_prefix(resolved_path, norm_prefix):
            return {
                "decision": "deny",
                "mode": None,
                "reason": "secret_prefix",
                "rule": norm_prefix,
                "path": resolved_path,
                "recommended_command": None,
            }

    exemptions = {str(n).lower() for n in (deny_cfg.get("basename_exemptions") or [])}
    if lower_base not in exemptions:
        for glob in deny_cfg.get("basename_globs") or []:
            if _glob_matches_basename(str(glob), base):
                return {
                    "decision": "deny",
                    "mode": None,
                    "reason": "secret_glob",
                    "rule": str(glob),
                    "path": resolved_path,
                    "recommended_command": None,
                }

    always_allow = {str(n).lower() for n in (policy.get("always_allow_basenames") or [".guarded"])}
    if lower_base in always_allow:
        return {
            "decision": "allow",
            "mode": None,
            "reason": "marker_file",
            "rule": base,
            "path": resolved_path,
            "recommended_command": None,
        }

    marker_hit = _find_guarded_marker(resolved_path, is_dir=is_dir, policy=policy)
    if marker_hit is not None:
        marker_path, mode = marker_hit
        return {
            "decision": "guard",
            "mode": mode,
            "reason": "guarded_marker",
            "rule": marker_path,
            "path": resolved_path,
            "recommended_command": _build_recommended_command(
                resolved_path, mode=mode, ext=ext, is_dir=is_dir, policy=policy
            ),
        }

    canonical_path = _normalize_worktree_agent_path(resolved_path, policy)

    guard_roots = sorted(
        (policy.get("guard_roots") or []),
        key=lambda item: len(str(item.get("path") or "")),
        reverse=True,
    )
    for entry in guard_roots:
        root_path = str(entry.get("path") or "")
        if root_path and _is_inside_prefix(canonical_path, root_path):
            exempt = {str(n).lower() for n in (entry.get("exempt_basenames") or [])}
            if lower_base in exempt:
                break
            mode = str(entry.get("mode") or "auto")
            return {
                "decision": "guard",
                "mode": mode,
                "reason": "guard_root",
                "rule": root_path,
                "path": resolved_path,
                "recommended_command": _build_recommended_command(
                    resolved_path, mode=mode, ext=ext, is_dir=is_dir, policy=policy
                ),
            }

    mixed_roots = sorted(
        (policy.get("mixed_roots") or []),
        key=lambda item: len(str(item.get("path") or "")),
        reverse=True,
    )
    for entry in mixed_roots:
        root_path = str(entry.get("path") or "")
        if root_path and _is_inside_prefix(canonical_path, root_path):
            if not is_dir:
                guard_exts = {str(e).lower() for e in (entry.get("guard_extensions") or [])}
                if ext in guard_exts:
                    mode = str(entry.get("mode") or "auto")
                    return {
                        "decision": "guard",
                        "mode": mode,
                        "reason": "mixed_root_ext",
                        "rule": root_path,
                        "path": resolved_path,
                        "recommended_command": _build_recommended_command(
                            resolved_path, mode=mode, ext=ext, is_dir=is_dir, policy=policy
                        ),
                    }
            break

    allow_roots = sorted(
        (str(p) for p in (policy.get("allow_roots") or [])),
        key=len,
        reverse=True,
    )
    for root_path in allow_roots:
        if _is_inside_prefix(resolved_path, root_path):
            return {
                "decision": "allow",
                "mode": None,
                "reason": "allow_root",
                "rule": root_path,
                "path": resolved_path,
                "recommended_command": None,
            }

    for ext_prefix in policy.get("default_external_media_prefixes") or []:
        prefix_str = str(ext_prefix)
        if _is_inside_prefix(resolved_path, prefix_str):
            mode = str(policy.get("default_home_mode") or "auto")
            return {
                "decision": "guard",
                "mode": mode,
                "reason": "external_media",
                "rule": prefix_str,
                "path": resolved_path,
                "recommended_command": _build_recommended_command(
                    resolved_path, mode=mode, ext=ext, is_dir=is_dir, policy=policy
                ),
            }

    for sys_prefix in policy.get("system_allow_prefixes") or []:
        prefix_str = str(sys_prefix)
        if _is_inside_prefix(resolved_path, prefix_str):
            return {
                "decision": "allow",
                "mode": None,
                "reason": "system_allow",
                "rule": prefix_str,
                "path": resolved_path,
                "recommended_command": None,
            }

    home_dir = str(Path.home())
    if _is_inside_prefix(resolved_path, home_dir):
        mode = str(policy.get("default_home_mode") or "auto")
        return {
            "decision": str(policy.get("default_home_decision") or "guard"),
            "mode": mode,
            "reason": "outside_allowlist",
            "rule": home_dir,
            "path": resolved_path,
            "recommended_command": _build_recommended_command(
                resolved_path, mode=mode, ext=ext, is_dir=is_dir, policy=policy
            ),
        }

    return {
        "decision": "allow",
        "mode": None,
        "reason": "outside_home",
        "rule": None,
        "path": resolved_path,
        "recommended_command": None,
    }


def evaluate_path_policy(
    target_path: Path | str,
    *,
    policy: dict[str, Any] | None = None,
    policy_path: Path | None = None,
    cwd: Path | str | None = None,
) -> dict[str, Any]:
    """Evaluate a local path against privacy-paths.json, markers, and symlink targets."""
    loaded_policy = policy if policy is not None else _load_path_policy(policy_path)
    logical = _expand_and_normpath(target_path, cwd=cwd)
    real = os.path.realpath(logical)

    logical_res = _evaluate_single_resolved_path(logical, loaded_policy)
    if real == logical:
        return logical_res

    real_res = _evaluate_single_resolved_path(real, loaded_policy)
    if DECISION_PRIORITY[real_res["decision"]] > DECISION_PRIORITY[logical_res["decision"]]:
        return {
            **real_res,
            "path": logical,
            "resolved_path": real,
            "via_symlink": True,
        }
    return {
        **logical_res,
        "resolved_path": real,
    }


def _decision_exit_code(decision: str) -> int:
    if decision == "deny":
        return 20
    if decision == "guard":
        return 10
    return 0


def cmd_check_path(args: argparse.Namespace) -> int:
    paths: list[Path] = list(args.paths)
    results = [evaluate_path_policy(p, policy_path=args.policy) for p in paths]
    if len(results) == 1:
        res = results[0]
        if args.json:
            print(json.dumps(res, ensure_ascii=False, indent=2))
        else:
            print(
                f"decision={res['decision']} mode={res.get('mode') or '-'} "
                f"reason={res.get('reason')} path={res.get('path')}"
            )
            if res.get("recommended_command"):
                print(f"recommended_command={res['recommended_command']}")
        return _decision_exit_code(res["decision"])

    if args.json:
        print(json.dumps(results, ensure_ascii=False, indent=2))
    else:
        for res in results:
            print(
                f"decision={res['decision']} mode={res.get('mode') or '-'} "
                f"reason={res.get('reason')} path={res.get('path')}"
            )
            if res.get("recommended_command"):
                print(f"recommended_command={res['recommended_command']}")
    return max(_decision_exit_code(res["decision"]) for res in results)


def cmd_health(args: argparse.Namespace) -> int:
    data = _http_json(f"{args.url.rstrip('/')}/health", timeout=min(args.timeout, 15.0))
    if args.json:
        print(json.dumps(data, ensure_ascii=False, indent=2))
    else:
        print(
            f"status={data.get('status')} ner_ready={data.get('ner_ready')} "
            f"llm_ready={data.get('llm_ready')} ocr_ready={data.get('ocr_ready')} "
            f"cbx_mode={data.get('cbx_mode')} cbx_ready={data.get('cbx_ready')} "
            f"model={data.get('llm_model')}"
        )
    return 0 if data.get("status") == "ok" else 1


def _enforce_policy_for_redact(
    target: Path, requested_mode: str | None, default_mode: str
) -> str:
    policy_res = evaluate_path_policy(target)
    if policy_res["decision"] == "deny":
        raise PolicyDeniedError(
            f"refusing to read or upload secret/vault file ({policy_res.get('reason')}): {target}"
        )
    if requested_mode is not None:
        return requested_mode
    if policy_res.get("reason") == "guarded_marker" and policy_res.get("mode"):
        return str(policy_res["mode"])
    return default_mode


def cmd_redact(args: argparse.Namespace) -> int:
    effective_mode = args.mode or getattr(args, "default_mode", "auto")
    if args.file is not None:
        effective_mode = _enforce_policy_for_redact(
            args.file, args.mode, getattr(args, "default_mode", "auto")
        )
    text = _read_input_text(args.file)
    return _redact_and_print(args, text, mode=effective_mode)


def cmd_redact_doc(args: argparse.Namespace) -> int:
    effective_mode = _enforce_policy_for_redact(
        args.path, args.mode, getattr(args, "default_mode", "auto")
    )
    resp = _http_multipart_file(
        f"{args.url.rstrip('/')}/v1/redact-document",
        args.path,
        {
            "mode": effective_mode,
            "cache_prompt": "false" if args.no_cache_prompt else "true",
        },
        timeout=args.timeout,
    )
    gate = str(resp.get("gate_decision", ""))
    hazards = resp.get("hazards") or {}
    if gate not in SAFE_DOCUMENT_GATES:
        blocked_out = {
            "gate_decision": gate,
            "mode_requested": resp.get("mode_requested", effective_mode),
            "mode_used": resp.get("mode_used", "blocked"),
            "hazards": hazards,
            "redacted_text": "",
        }
        if args.json:
            print(json.dumps(blocked_out, ensure_ascii=False, indent=2))
        else:
            print(f"BLOCKED: {gate}")
            print(f"hazards: {json.dumps(hazards, ensure_ascii=False, sort_keys=True)}")
        return DocumentBlockedError.exit_code

    vault_path = _save_vault(resp.get("vault", {}), args.vault_out)
    summary = _safe_redact_summary(
        resp,
        vault_path=vault_path,
        extra={"gate_decision": gate, "hazards": hazards},
    )
    if args.json:
        print(json.dumps(summary, ensure_ascii=False, indent=2))
    else:
        reasons = ",".join(summary["escalation_reasons"]) or "-"
        meta = (
            f"[privacy-guard] gate={gate} mode={summary['mode_used']} reasons={reasons} "
            f"vault_entries={summary['vault_entries']}"
        )
        if vault_path:
            meta += f" vault_path={vault_path}"
        print(meta, file=sys.stderr)
        print(summary["redacted_text"], end="" if summary["redacted_text"].endswith("\n") else "\n")
    return 0


def cmd_demask(args: argparse.Namespace) -> int:
    vault_path = args.vault.expanduser()
    if not vault_path.is_file():
        raise GuardError(f"vault file not found: {args.vault}")
    try:
        vault = json.loads(vault_path.read_text(encoding="utf-8"))
    except ValueError as exc:
        raise GuardError(f"invalid JSON in vault file {args.vault}: {exc}") from exc
    if not isinstance(vault, dict):
        raise GuardError(f"vault file {args.vault} must contain a JSON object")

    text = _read_input_text(args.file)
    resp = _http_json(
        f"{args.url.rstrip('/')}/v1/demask",
        method="POST",
        payload={"text": text, "vault": vault},
        timeout=args.timeout,
    )
    restored = str(resp.get("text", ""))
    if args.out is not None:
        written = _write_secure(args.out, restored.encode("utf-8"), 0o600)
        out_summary = {"written_to": str(written), "chars": len(restored)}
        if args.json:
            print(json.dumps(out_summary, ensure_ascii=False, indent=2))
        else:
            print(f"written_to={written} chars={len(restored)}")
        return 0

    if args.json:
        print(json.dumps({"text": restored}, ensure_ascii=False, indent=2))
    else:
        print(restored, end="" if restored.endswith("\n") else "\n")
    return 0


def _eval_cdp(cdp: str, tab_url_prefix: str | None, js_expr: str, timeout: float) -> Any:
    cdp_base = _normalize_cdp_base(cdp)
    ws_url = _pick_cdp_page_ws(cdp_base, tab_url_prefix=tab_url_prefix or None)
    with _CdpSession(ws_url, timeout=min(timeout, 15.0)) as session:
        return session.evaluate(js_expr)


def cmd_read_yandex_mail(args: argparse.Namespace) -> int:
    raw_page = _eval_cdp(args.cdp, args.tab_url_prefix, YANDEX_MAIL_EXTRACT_JS, args.timeout)
    if not isinstance(raw_page, dict):
        raise GuardError("failed to extract Yandex Mail DOM payload via CDP")

    mailbox = verify_yandex_mailbox(raw_page, args.allowed_mailbox)
    combined_text, attachment_urls = _format_email_payload(raw_page)
    if not combined_text:
        if raw_page.get("is_thread_list"):
            raise GuardError(
                "thread list view (#/thread/...) is open in mail.yandex.ru; open an individual #/message/... item first"
            )
        raise GuardError("no opened message body found in mail.yandex.ru tab")

    return _redact_and_print(
        args,
        combined_text,
        meta_prefix=f"mailbox={mailbox}",
        extra={"mailbox": mailbox, "attachment_urls": attachment_urls},
        attachment_urls=attachment_urls,
    )


def cmd_read_gmail(args: argparse.Namespace) -> int:
    raw_page = _eval_cdp(args.cdp, args.tab_url_prefix, GMAIL_EXTRACT_JS, args.timeout)
    if not isinstance(raw_page, dict):
        raise GuardError("failed to extract Gmail DOM payload via CDP")

    mailbox = verify_gmail_mailbox(raw_page, args.allowed_mailbox)
    combined_text, attachment_urls = _format_email_payload(raw_page)
    if not combined_text:
        raise GuardError("no opened message body found in mail.google.com tab")

    return _redact_and_print(
        args,
        combined_text,
        meta_prefix=f"mailbox={mailbox}",
        extra={"mailbox": mailbox, "attachment_urls": attachment_urls},
        attachment_urls=attachment_urls,
    )


def _parse_allow_chats(raw_items: Iterable[str] | None) -> tuple[str, ...]:
    if not raw_items:
        return ()
    parts: list[str] = []
    for item in raw_items:
        for chunk in re.split(r"[,;\n]+", str(item)):
            cleaned = chunk.strip()
            if cleaned:
                parts.append(cleaned)
    return tuple(dict.fromkeys(parts))


def _verify_telegram_url(raw_url: str) -> str:
    parsed = urllib.parse.urlsplit(raw_url.strip())
    if parsed.scheme != "https" or parsed.hostname != TELEGRAM_WEB_HOST:
        raise PolicyDeniedError(
            f"active tab is not {TELEGRAM_WEB_URL_PREFIX} (got host: {parsed.hostname or 'unknown'})"
        )
    # Strip both query string and hash fragment (#peer_id / #@handle)
    return urllib.parse.urlunsplit((parsed.scheme, parsed.netloc, parsed.path, "", ""))


def _is_telegram_url(raw_url: str) -> bool:
    parsed = urllib.parse.urlsplit(raw_url.strip())
    return (parsed.hostname or "").lower() == TELEGRAM_WEB_HOST


def _format_telegram_payload(raw_page: dict[str, Any]) -> tuple[str, list[dict[str, Any]]]:
    lines: list[str] = []
    if raw_page.get("active_chat_allowed") and raw_page.get("active_chat_title"):
        lines.append(f"Active chat (allowed): {raw_page['active_chat_title']}")
    else:
        lines.append("Active chat: [BLOCKED_CHAT]")

    panel_lines = [str(x).strip() for x in (raw_page.get("panel_lines") or []) if str(x).strip()]
    if panel_lines:
        lines.append("Panel:")
        for item in panel_lines:
            lines.append(f"- {item}")

    controls_meta: list[dict[str, Any]] = []
    raw_controls = raw_page.get("controls") or []
    if raw_controls:
        lines.append("Controls:")
        for ctrl in raw_controls:
            if not isinstance(ctrl, dict):
                continue
            ref = str(ctrl.get("ref") or "").strip()
            if not ref:
                continue
            region = str(ctrl.get("region") or "").strip()
            tag = str(ctrl.get("tag") or "").strip()
            ctype = str(ctrl.get("type") or "").strip()
            role = str(ctrl.get("role") or "").strip()
            disabled = bool(ctrl.get("disabled", False))
            checked = bool(ctrl.get("checked", False))
            controls_meta.append(
                {
                    "ref": ref,
                    "region": region,
                    "tag": tag,
                    "type": ctype,
                    "role": role,
                    "disabled": disabled,
                    "checked": checked,
                }
            )
            desc_parts = [f"[{ref}]", f"{region}/{tag}"]
            if ctype:
                desc_parts.append(f"type={ctype}")
            if role:
                desc_parts.append(f"role={role}")
            if checked:
                desc_parts.append("checked=true")
            if disabled:
                desc_parts.append("disabled=true")
            label = str(ctrl.get("label") or "").strip()
            placeholder = str(ctrl.get("placeholder") or "").strip()
            value = str(ctrl.get("value") or "").strip()
            if label:
                desc_parts.append(f"label={label}")
            if placeholder and placeholder != label:
                desc_parts.append(f"placeholder={placeholder}")
            if value:
                desc_parts.append(f"value={value}")
            lines.append(" ".join(desc_parts))

    messages = [str(x).strip() for x in (raw_page.get("messages") or []) if str(x).strip()]
    if messages and raw_page.get("active_chat_allowed"):
        lines.append("Allowed chat messages:")
        for idx, msg in enumerate(messages, start=1):
            lines.append(f"{idx}. {msg}")

    return "\n".join(lines).strip(), controls_meta


def cmd_read_cdp_page(args: argparse.Namespace) -> int:
    if args.tab_url_prefix and _is_telegram_url(args.tab_url_prefix):
        raise PolicyDeniedError(
            "web.telegram.org is blocked in read-cdp-page; use 'privacy-guard read-telegram' instead"
        )
    js_expr = _build_page_extract_js(args.selector, args.max_chars)
    raw_page = _eval_cdp(args.cdp, args.tab_url_prefix, js_expr, args.timeout)
    if not isinstance(raw_page, dict):
        raise GuardError("failed to extract page text via CDP")

    raw_url = str(raw_page.get("url") or "")
    if _is_telegram_url(raw_url):
        raise PolicyDeniedError(
            "web.telegram.org is blocked in read-cdp-page; use 'privacy-guard read-telegram' instead"
        )

    body_text = str(raw_page.get("text") or "").strip()
    if not body_text:
        raise GuardError("selected CDP page yielded empty text")

    title = str(raw_page.get("title") or "").strip()
    clean_url = _strip_url_query(raw_url)
    combined = f"Title: {title}\n\n{body_text}" if title else body_text
    return _redact_and_print(
        args,
        combined,
        meta_prefix=f"url={clean_url or '-'}",
        extra={"url": clean_url, "truncated": bool(raw_page.get("truncated", False))},
    )


def cmd_read_telegram(args: argparse.Namespace) -> int:
    allow_chats = _parse_allow_chats(args.allow_chat)
    js_expr = _build_telegram_extract_js(allow_chats, args.max_messages)
    raw_page = _eval_cdp(args.cdp, args.tab_url_prefix, js_expr, args.timeout)
    if not isinstance(raw_page, dict):
        raise GuardError("failed to extract Telegram Web DOM payload via CDP")
    if raw_page.get("error") == "wrong_host":
        raise PolicyDeniedError(
            f"active tab is not {TELEGRAM_WEB_URL_PREFIX}"
        )

    clean_url = _verify_telegram_url(str(raw_page.get("url") or ""))
    client = str(raw_page.get("client") or "unknown")
    auth_state = str(raw_page.get("auth_state") or "unknown")
    blocked_counts = raw_page.get("blocked_counts") or {
        "chats_hidden": 0,
        "messages_hidden": 0,
        "picker_items_hidden": 0,
    }
    active_chat_allowed = bool(raw_page.get("active_chat_allowed", False))

    if auth_state in ("login_required", "loading"):
        summary = {
            "url": clean_url,
            "client": client,
            "auth_state": auth_state,
            "active_chat_allowed": False,
            "blocked_counts": blocked_counts,
            "controls": [],
            "mode_requested": args.mode or getattr(args, "default_mode", "auto"),
            "mode_used": "none",
            "escalation_reasons": [],
            "vault_entries": 0,
            "vault_path": None,
            "stats": {},
            "redacted_text": "",
        }
        if args.json:
            print(json.dumps(summary, ensure_ascii=False, indent=2))
        else:
            print(f"[privacy-guard] telegram url={clean_url} client={client} auth_state={auth_state}")
        return 0

    combined_text, controls_meta = _format_telegram_payload(raw_page)
    return _redact_and_print(
        args,
        combined_text,
        meta_prefix=f"telegram={client} auth={auth_state} allowed_chat={active_chat_allowed}",
        extra={
            "url": clean_url,
            "client": client,
            "auth_state": auth_state,
            "active_chat_allowed": active_chat_allowed,
            "blocked_counts": blocked_counts,
            "controls": controls_meta,
        },
    )


def _cdp_dispatch_key(session: _CdpSession, key: str) -> None:
    key_codes = {
        "Enter": 13,
        "Escape": 27,
        "Tab": 9,
        "Backspace": 8,
        "ArrowDown": 40,
        "ArrowUp": 38,
    }
    vk = key_codes.get(key, 0)
    down_params: dict[str, Any] = {
        "type": "rawKeyDown",
        "key": key,
        "code": key,
        "windowsVirtualKeyCode": vk,
        "nativeVirtualKeyCode": vk,
    }
    if key == "Enter":
        down_params["text"] = "\r"
        down_params["unmodifiedText"] = "\r"
    session.call("Input.dispatchKeyEvent", down_params)
    session.call(
        "Input.dispatchKeyEvent",
        {
            "type": "keyUp",
            "key": key,
            "code": key,
            "windowsVirtualKeyCode": vk,
            "nativeVirtualKeyCode": vk,
        },
    )


def cmd_telegram_action(args: argparse.Namespace) -> int:
    if args.action in ("click", "type") and not args.ref:
        raise GuardError(f"--ref is required for action={args.action}")
    if args.action == "type" and args.text is None:
        raise GuardError("--text is required for action=type")
    if args.action == "key" and not args.key:
        raise GuardError("--key is required for action=key")

    js_action = (
        "prepare-type"
        if args.action == "type"
        else ("prepare-key" if args.action == "key" else args.action)
    )
    js_expr = _build_telegram_action_js(
        js_action,
        args.ref or "",
        args.text or "",
        args.key or "",
        clear=not args.no_clear,
    )
    cdp_base = _normalize_cdp_base(args.cdp)
    ws_url = _pick_cdp_page_ws(cdp_base, tab_url_prefix=args.tab_url_prefix or None)
    with _CdpSession(ws_url, timeout=min(args.timeout, 15.0)) as session:
        result = session.evaluate(js_expr)
        if not isinstance(result, dict):
            raise GuardError("failed to execute Telegram Web action via CDP")
        if not result.get("ok"):
            err = str(result.get("error") or "action_failed")
            if err in ("wrong_host", "blocked_element"):
                raise PolicyDeniedError(f"telegram-action denied: {err}")
            raise GuardError(f"telegram-action failed: {err}")
        if args.action == "type":
            if not args.no_clear:
                _cdp_dispatch_key(session, "Backspace")
            if args.text:
                session.call("Input.insertText", {"text": args.text})
            result["chars"] = len(args.text or "")
        elif args.action == "key":
            _cdp_dispatch_key(session, args.key)

    safe_result = {
        "ok": True,
        "action": str(result.get("action") or args.action),
        "ref": str(result.get("ref") or args.ref or ""),
    }
    if "tag" in result:
        safe_result["tag"] = str(result["tag"])
    if "chars" in result:
        safe_result["chars"] = int(result["chars"])
    if "key" in result:
        safe_result["key"] = str(result["key"])

    if args.json:
        print(json.dumps(safe_result, ensure_ascii=False, indent=2))
    else:
        print(f"ok=true action={safe_result['action']} ref={safe_result['ref'] or '-'}")
    return 0


def _add_redact_flags(parser: argparse.ArgumentParser, *, default_mode: str = "auto") -> None:
    parser.add_argument("--mode", choices=("fast", "auto", "deep"), default=None)
    parser.set_defaults(default_mode=default_mode)
    parser.add_argument("--vault-out", type=Path, default=None, help="Save placeholder vault JSON (mode 0600)")
    parser.add_argument("--no-cache-prompt", action="store_true")
    parser.add_argument("--json", action="store_true")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--url",
        default=_default_url(),
        help=f"privacy-guard API base URL (default: {DEFAULT_URL} or PRIVACY_GUARD_URL)",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=300.0,
        help="HTTP timeout in seconds (default: 300)",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_health = sub.add_parser("health", help="Check privacy-guard health on mini")
    p_health.add_argument("--json", action="store_true")

    p_check = sub.add_parser(
        "check-path",
        help="Check one or more local file paths against privacy-paths.json and .guarded markers",
    )
    p_check.add_argument("paths", nargs="+", type=Path)
    p_check.add_argument("--policy", type=Path, default=None, help="Optional path to privacy-paths.json")
    p_check.add_argument("--json", action="store_true")

    p_redact = sub.add_parser("redact", help="Redact plain text or email body before external LLM")
    p_redact.add_argument("--file", type=Path, default=None, help="Read input text from file instead of stdin")
    _add_redact_flags(p_redact, default_mode="auto")

    p_doc = sub.add_parser(
        "redact-doc",
        help="Inspect and redact .docx/.xlsx/.pdf/.txt/.md/.eml/.jpg/.jpeg/.png/.webp/.tif/.tiff/.bmp document",
    )
    p_doc.add_argument("path", type=Path)
    _add_redact_flags(p_doc, default_mode="auto")

    p_demask = sub.add_parser("demask", help="Restore placeholders locally via vault JSON")
    p_demask.add_argument("--vault", type=Path, required=True, help="Vault JSON saved by --vault-out")
    p_demask.add_argument("--file", type=Path, default=None, help="Read redacted text from file instead of stdin")
    p_demask.add_argument("--out", type=Path, default=None, help="Write restored text (0600) instead of stdout")
    p_demask.add_argument("--json", action="store_true")

    p_mail = sub.add_parser(
        "read-yandex-mail",
        help="Read opened Yandex Mail message from Chrome CDP and redact via gateway before stdout",
    )
    p_mail.add_argument("--cdp", default="9222", help="Loopback CDP port or URL (default: 9222)")
    p_mail.add_argument("--tab-url-prefix", default="https://mail.yandex.ru")
    p_mail.add_argument(
        "--allowed-mailbox",
        default=",".join(DEFAULT_ALLOWED_YANDEX_MAILBOXES),
        help="Comma-separated Yandex mailboxes allowed (or set PRIVACY_GUARD_ALLOWED_YANDEX_MAILBOXES)",
    )
    _add_redact_flags(p_mail, default_mode="auto")

    p_gmail = sub.add_parser(
        "read-gmail",
        help="Read opened Gmail message from Chrome CDP and redact via gateway before stdout",
    )
    p_gmail.add_argument("--cdp", default="9222", help="Loopback CDP port or URL (default: 9222)")
    p_gmail.add_argument("--tab-url-prefix", default="https://mail.google.com")
    p_gmail.add_argument(
        "--allowed-mailbox",
        default=",".join(DEFAULT_ALLOWED_GMAIL_MAILBOXES),
        help="Comma-separated Gmail mailboxes allowed (or set PRIVACY_GUARD_ALLOWED_GMAIL_MAILBOXES)",
    )
    _add_redact_flags(p_gmail, default_mode="auto")

    p_page = sub.add_parser(
        "read-cdp-page",
        help="Read personal web/account page text via Chrome CDP and redact via gateway (default: fast)",
    )
    p_page.add_argument("--cdp", default="9222", help="Loopback CDP port or URL (default: 9222)")
    p_page.add_argument("--tab-url-prefix", default="", help="Optional URL prefix to pick matching browser tab")
    p_page.add_argument("--selector", default="", help="Optional CSS selector inside target page")
    p_page.add_argument("--max-chars", type=int, default=40000)
    _add_redact_flags(p_page, default_mode="fast")

    p_tg = sub.add_parser(
        "read-telegram",
        help="Inspect web.telegram.org via CDP with chat list and unallowlisted chats blocked + gateway redaction",
    )
    p_tg.add_argument("--cdp", default="9222", help="Loopback CDP port or URL (default: 9222)")
    p_tg.add_argument("--tab-url-prefix", default=TELEGRAM_WEB_URL_PREFIX)
    p_tg.add_argument(
        "--allow-chat",
        action="append",
        default=[],
        help="Allowed chat/channel title or @username (repeatable or comma-separated)",
    )
    p_tg.add_argument("--max-messages", type=int, default=8, help="Max messages from allowlisted chat (default: 8)")
    _add_redact_flags(p_tg, default_mode="auto")

    p_tg_act = sub.add_parser(
        "telegram-action",
        help="Perform a guarded click/type/key action on a safe tg-ref control in web.telegram.org",
    )
    p_tg_act.add_argument("--cdp", default="9222", help="Loopback CDP port or URL (default: 9222)")
    p_tg_act.add_argument("--tab-url-prefix", default=TELEGRAM_WEB_URL_PREFIX)
    p_tg_act.add_argument("--action", choices=TELEGRAM_ALLOWED_ACTIONS, required=True)
    p_tg_act.add_argument("--ref", default="", help="Safe control ref assigned by read-telegram (e.g. tg-1)")
    p_tg_act.add_argument("--text", default=None, help="Text to input for action=type")
    p_tg_act.add_argument("--key", choices=TELEGRAM_ALLOWED_KEYS, default="", help="Key name for action=key")
    p_tg_act.add_argument("--no-clear", action="store_true", help="Append instead of replacing value on action=type")
    p_tg_act.add_argument("--json", action="store_true")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "health":
            return cmd_health(args)
        if args.command == "check-path":
            return cmd_check_path(args)
        if args.command == "redact":
            return cmd_redact(args)
        if args.command == "redact-doc":
            return cmd_redact_doc(args)
        if args.command == "demask":
            return cmd_demask(args)
        if args.command == "read-yandex-mail":
            return cmd_read_yandex_mail(args)
        if args.command == "read-gmail":
            return cmd_read_gmail(args)
        if args.command == "read-cdp-page":
            return cmd_read_cdp_page(args)
        if args.command == "read-telegram":
            return cmd_read_telegram(args)
        if args.command == "telegram-action":
            return cmd_telegram_action(args)
        parser.error(f"unknown command: {args.command}")
        return 1
    except GuardError as exc:
        print(f"privacy-guard: error: {exc}", file=sys.stderr)
        return exc.exit_code


if __name__ == "__main__":
    raise SystemExit(main())

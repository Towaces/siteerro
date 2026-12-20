import hashlib
import hmac
import json
import os
import secrets
import shutil
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

from dotenv import load_dotenv
from fastapi import Cookie, Depends, FastAPI, File, HTTPException, Request, Response, UploadFile
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

BASE_DIR = Path(__file__).resolve().parent
load_dotenv(BASE_DIR / ".env")

STATIC_DIR = BASE_DIR / "static"
DATA_DIR = BASE_DIR / "data"
UPLOADS_DIR = BASE_DIR / "uploads"
CONFIG_FILE = DATA_DIR / "site_config.json"

DATA_DIR.mkdir(parents=True, exist_ok=True)
UPLOADS_DIR.mkdir(parents=True, exist_ok=True)

# Security configuration
ADMIN_PATH = os.environ.get("ADMIN_PATH", "adm-7x9k2p").strip().strip("/")
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "TroqueEssaSenha#2026")
SESSION_SECRET = os.environ.get("SESSION_SECRET", secrets.token_hex(32))
SESSION_COOKIE_NAME = "sc_adm_session"
SESSION_TTL_SECONDS = 60 * 60 * 12  # 12 hours

# Simple in-memory login rate limiter (per IP)
LOGIN_ATTEMPTS: Dict[str, List[float]] = {}
MAX_ATTEMPTS = 5
ATTEMPT_WINDOW = 300  # 5 minutes

ALLOWED_VIDEO_EXTS = {".mp4", ".webm", ".mov", ".m4v"}
ALLOWED_IMAGE_EXTS = {".jpg", ".jpeg", ".png", ".webp", ".gif"}

DEFAULT_CONFIG: Dict[str, Any] = {
    "page_title": "Acesso Exclusivo",
    "badge_text": "VIP • TELEGRAM",
    "show_badge": True,
    "title": "Bem-vindo ao Nosso Canal",
    "subtitle": "Clique no botão abaixo para acessar diretamente no Telegram.",
    "show_avatar": False,
    "avatar_url": "",
    "theme": {
        "title_color": "#ffffff",
        "subtitle_color": "#cbd5e1",
        "badge_bg": "#6366f1",
        "badge_text_color": "#ffffff",
        "title_size": 34,
        "subtitle_size": 16,
        "card_bg_opacity": 0.35,
        "card_blur": 12,
        "content_align": "center",  # left | center | right
        "content_valign": "center",  # top | center | bottom
        "content_offset_y": 0,  # -40 to +40 vh
    },
    "background": {
        "mode": "gradient",  # video | image | gradient
        "video_url": "",
        "image_url": "",
        "color_start": "#0f172a",
        "color_end": "#1e1b4b",
        "overlay_color": "#000000",
        "overlay_opacity": 0.45,
        "video_blur": 0,
    },
    "buttons": [
        {
            "id": "btn-1",
            "text": "Entrar no Telegram",
            "url": "https://t.me/seu_bot",
            "bg_color": "#6366f1",
            "bg_color_2": "#ec4899",
            "use_gradient": True,
            "text_color": "#ffffff",
            "border_color": "#ffffff",
            "border_width": 0,
            "width_percent": 100,
            "padding_y": 16,
            "padding_x": 28,
            "font_size": 17,
            "border_radius": 14,
            "align": "center",  # left | center | right
            "offset_x": 0,  # -100 to 100 px
            "offset_y": 0,  # -100 to 100 px
            "shadow_glow": True,
            "pulse_animation": True,
        }
    ],
}


def load_config() -> Dict[str, Any]:
    if not CONFIG_FILE.exists():
        save_config(DEFAULT_CONFIG)
        return json.loads(json.dumps(DEFAULT_CONFIG))
    try:
        data = json.loads(CONFIG_FILE.read_text(encoding="utf-8"))
        # Merge missing top-level keys gracefully
        merged = json.loads(json.dumps(DEFAULT_CONFIG))
        for k, v in data.items():
            if isinstance(v, dict) and isinstance(merged.get(k), dict):
                merged[k].update(v)
            else:
                merged[k] = v
        return merged
    except Exception:
        return json.loads(json.dumps(DEFAULT_CONFIG))


def save_config(cfg: Dict[str, Any]) -> None:
    tmp = CONFIG_FILE.with_suffix(".tmp")
    tmp.write_text(json.dumps(cfg, ensure_ascii=False, indent=2), encoding="utf-8")
    tmp.replace(CONFIG_FILE)


def _sign_token(payload: str) -> str:
    sig = hmac.new(SESSION_SECRET.encode("utf-8"), payload.encode("utf-8"), hashlib.sha256).hexdigest()
    return f"{payload}.{sig}"


def _verify_token(token: Optional[str]) -> bool:
    if not token or "." not in token:
        return False
    payload, sig = token.rsplit(".", 1)
    expected = hmac.new(SESSION_SECRET.encode("utf-8"), payload.encode("utf-8"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig, expected):
        return False
    try:
        exp_ts = int(payload.split(":")[1])
        return time.time() < exp_ts
    except Exception:
        return False


def _create_session_token() -> str:
    exp_ts = int(time.time()) + SESSION_TTL_SECONDS
    nonce = secrets.token_hex(8)
    return _sign_token(f"{nonce}:{exp_ts}")


def _check_rate_limit(ip: str) -> None:
    now = time.time()
    attempts = [t for t in LOGIN_ATTEMPTS.get(ip, []) if now - t < ATTEMPT_WINDOW]
    LOGIN_ATTEMPTS[ip] = attempts
    if len(attempts) >= MAX_ATTEMPTS:
        raise HTTPException(
            status_code=429,
            detail="Muitas tentativas inválidas. Aguarde alguns minutos e tente novamente.",
        )


def _record_failed_attempt(ip: str) -> None:
    LOGIN_ATTEMPTS.setdefault(ip, []).append(time.time())


def require_admin(sc_adm_session: Optional[str] = Cookie(default=None)) -> None:
    if not _verify_token(sc_adm_session):
        raise HTTPException(status_code=401, detail="Não autorizado.")



EMBEDDED_INDEX_HTML = '<!DOCTYPE html>\n<html lang="pt-BR">\n<head>\n  <meta charset="UTF-8" />\n  <meta name="viewport" content="width=device-width, initial-scale=1.0, viewport-fit=cover" />\n  <title>Carregando...</title>\n  <style>\n    * { box-sizing: border-box; margin: 0; padding: 0; }\n\n    html, body {\n      width: 100%;\n      min-height: 100%;\n      font-family: \'Segoe UI\', system-ui, -apple-system, BlinkMacSystemFont, sans-serif;\n      background: #090d16;\n      color: #ffffff;\n      overflow-x: hidden;\n    }\n\n    /* Background Layer */\n    .bg-layer {\n      position: fixed;\n      inset: 0;\n      z-index: 0;\n      overflow: hidden;\n      background: linear-gradient(135deg, #0f172a, #1e1b4b);\n    }\n\n    .bg-video, .bg-image {\n      position: absolute;\n      inset: 0;\n      width: 100%;\n      height: 100%;\n      object-fit: cover;\n      display: none;\n    }\n\n    .bg-overlay {\n      position: absolute;\n      inset: 0;\n      z-index: 1;\n      background: rgba(0, 0, 0, 0.45);\n      pointer-events: none;\n    }\n\n    /* Main Stage */\n    .stage {\n      position: relative;\n      z-index: 2;\n      min-height: 100dvh;\n      width: 100%;\n      display: flex;\n      justify-content: center;\n      align-items: center;\n      padding: 28px 18px;\n    }\n\n    .card {\n      width: 100%;\n      max-width: 460px;\n      border-radius: 24px;\n      padding: 32px 24px;\n      border: 1px solid rgba(255, 255, 255, 0.12);\n      transition: transform 0.2s ease;\n    }\n\n    .avatar {\n      width: 88px;\n      height: 88px;\n      border-radius: 50%;\n      object-fit: cover;\n      border: 3px solid rgba(255, 255, 255, 0.35);\n      margin-bottom: 16px;\n      display: none;\n      box-shadow: 0 10px 28px rgba(0, 0, 0, 0.4);\n    }\n\n    .badge {\n      display: inline-block;\n      padding: 6px 14px;\n      border-radius: 999px;\n      font-size: 0.76rem;\n      font-weight: 700;\n      letter-spacing: 0.08em;\n      text-transform: uppercase;\n      margin-bottom: 14px;\n    }\n\n    .title {\n      font-weight: 800;\n      line-height: 1.18;\n      letter-spacing: -0.02em;\n      margin-bottom: 10px;\n      text-shadow: 0 3px 16px rgba(0, 0, 0, 0.45);\n    }\n\n    .subtitle {\n      line-height: 1.5;\n      margin-bottom: 26px;\n      text-shadow: 0 2px 10px rgba(0, 0, 0, 0.4);\n    }\n\n    .buttons-wrap {\n      display: flex;\n      flex-direction: column;\n      gap: 14px;\n      width: 100%;\n    }\n\n    .btn-row {\n      display: flex;\n      width: 100%;\n    }\n\n    .cta-btn {\n      display: inline-flex;\n      align-items: center;\n      justify-content: center;\n      gap: 10px;\n      text-decoration: none;\n      font-weight: 700;\n      letter-spacing: 0.01em;\n      cursor: pointer;\n      transition: transform 0.18s ease, filter 0.18s ease, box-shadow 0.18s ease;\n      -webkit-tap-highlight-color: transparent;\n      user-select: none;\n      text-align: center;\n    }\n\n    .cta-btn:hover {\n      transform: translateY(-2px) scale(1.015);\n      filter: brightness(1.07);\n    }\n\n    .cta-btn:active {\n      transform: scale(0.98);\n    }\n\n    @keyframes pulseGlow {\n      0%, 100% { transform: scale(1); }\n      50% { transform: scale(1.028); }\n    }\n\n    .cta-pulse {\n      animation: pulseGlow 2.2s ease-in-out infinite;\n    }\n  </style>\n</head>\n<body>\n  <div class="bg-layer" id="bgLayer">\n    <video class="bg-video" id="bgVideo" autoplay muted loop playsinline></video>\n    <img class="bg-image" id="bgImage" alt="" />\n    <div class="bg-overlay" id="bgOverlay"></div>\n  </div>\n\n  <main class="stage" id="stage">\n    <section class="card" id="card">\n      <img class="avatar" id="avatar" alt="Avatar" />\n      <div>\n        <span class="badge" id="badge"></span>\n      </div>\n      <h1 class="title" id="title"></h1>\n      <p class="subtitle" id="subtitle"></p>\n      <div class="buttons-wrap" id="buttonsWrap"></div>\n    </section>\n  </main>\n\n  <script>\n    function hexToRgba(hex, alpha) {\n      const clean = (hex || "#000000").replace("#", "");\n      const full = clean.length === 3\n        ? clean.split("").map(c => c + c).join("")\n        : clean.padEnd(6, "0");\n      const n = parseInt(full, 16);\n      const r = (n >> 16) & 255;\n      const g = (n >> 8) & 255;\n      const b = n & 255;\n      return `rgba(${r}, ${g}, ${b}, ${alpha})`;\n    }\n\n    function applyConfig(cfg) {\n      document.title = cfg.page_title || cfg.title || "Bem-vindo";\n\n      // Background\n      const bg = cfg.background || {};\n      const bgLayer = document.getElementById("bgLayer");\n      const bgVideo = document.getElementById("bgVideo");\n      const bgImage = document.getElementById("bgImage");\n      const bgOverlay = document.getElementById("bgOverlay");\n\n      bgLayer.style.background = `linear-gradient(135deg, ${bg.color_start || "#0f172a"}, ${bg.color_end || "#1e1b4b"})`;\n      bgOverlay.style.background = hexToRgba(bg.overlay_color || "#000000", bg.overlay_opacity ?? 0.45);\n\n      const blurPx = Number(bg.video_blur || 0);\n      const blurStyle = blurPx > 0 ? `blur(${blurPx}px) scale(1.04)` : "none";\n\n      bgVideo.style.display = "none";\n      bgImage.style.display = "none";\n\n      if (bg.mode === "video" && bg.video_url) {\n        if (bgVideo.getAttribute("src") !== bg.video_url) {\n          bgVideo.src = bg.video_url;\n        }\n        bgVideo.style.filter = blurStyle;\n        bgVideo.style.display = "block";\n        bgVideo.play().catch(() => {});\n      } else if (bg.mode === "image" && bg.image_url) {\n        bgImage.src = bg.image_url;\n        bgImage.style.filter = blurStyle;\n        bgImage.style.display = "block";\n      }\n\n      // Theme & layout\n      const th = cfg.theme || {};\n      const stage = document.getElementById("stage");\n      const card = document.getElementById("card");\n\n      const valignMap = { top: "flex-start", center: "center", bottom: "flex-end" };\n      stage.style.alignItems = valignMap[th.content_valign] || "center";\n\n      const align = th.content_align || "center";\n      card.style.textAlign = align;\n      const cardOp = Number(th.card_bg_opacity ?? 0.35);\n      const cardBlur = Number(th.card_blur ?? 12);\n      card.style.background = `rgba(12, 16, 28, ${cardOp})`;\n      card.style.backdropFilter = cardBlur > 0 ? `blur(${cardBlur}px)` : "none";\n      card.style.webkitBackdropFilter = card.style.backdropFilter;\n      card.style.borderColor = cardOp > 0.02 ? "rgba(255,255,255,0.12)" : "transparent";\n\n      const offsetY = Number(th.content_offset_y || 0);\n      card.style.transform = `translateY(${offsetY}vh)`;\n\n      // Avatar\n      const avatar = document.getElementById("avatar");\n      if (cfg.show_avatar && cfg.avatar_url) {\n        avatar.src = cfg.avatar_url;\n        avatar.style.display = "inline-block";\n      } else {\n        avatar.style.display = "none";\n      }\n\n      // Badge\n      const badge = document.getElementById("badge");\n      if (cfg.show_badge && cfg.badge_text) {\n        badge.textContent = cfg.badge_text;\n        badge.style.background = th.badge_bg || "#6366f1";\n        badge.style.color = th.badge_text_color || "#ffffff";\n        badge.style.display = "inline-block";\n      } else {\n        badge.style.display = "none";\n      }\n\n      // Title & Subtitle\n      const title = document.getElementById("title");\n      title.textContent = cfg.title || "";\n      title.style.color = th.title_color || "#ffffff";\n      title.style.fontSize = `${th.title_size || 34}px`;\n      title.style.display = cfg.title ? "block" : "none";\n\n      const subtitle = document.getElementById("subtitle");\n      subtitle.textContent = cfg.subtitle || "";\n      subtitle.style.color = th.subtitle_color || "#cbd5e1";\n      subtitle.style.fontSize = `${th.subtitle_size || 16}px`;\n      subtitle.style.display = cfg.subtitle ? "block" : "none";\n\n      // Buttons\n      const wrap = document.getElementById("buttonsWrap");\n      wrap.innerHTML = "";\n      const alignJustify = { left: "flex-start", center: "center", right: "flex-end" };\n\n      (cfg.buttons || []).forEach((b) => {\n        const row = document.createElement("div");\n        row.className = "btn-row";\n        row.style.justifyContent = alignJustify[b.align] || "center";\n\n        const a = document.createElement("a");\n        a.className = "cta-btn" + (b.pulse_animation ? " cta-pulse" : "");\n        a.textContent = b.text || "Acessar";\n        a.href = b.url || "#";\n        a.target = "_blank";\n        a.rel = "noopener noreferrer";\n\n        a.style.width = `${b.width_percent ?? 100}%`;\n        a.style.padding = `${b.padding_y ?? 16}px ${b.padding_x ?? 28}px`;\n        a.style.fontSize = `${b.font_size ?? 17}px`;\n        a.style.borderRadius = `${b.border_radius ?? 14}px`;\n        a.style.color = b.text_color || "#ffffff";\n\n        if (b.use_gradient) {\n          a.style.background = `linear-gradient(135deg, ${b.bg_color || "#6366f1"}, ${b.bg_color_2 || "#ec4899"})`;\n        } else {\n          a.style.background = b.bg_color || "#6366f1";\n        }\n\n        const bw = Number(b.border_width || 0);\n        a.style.border = bw > 0 ? `${bw}px solid ${b.border_color || "#ffffff"}` : "none";\n\n        if (b.shadow_glow) {\n          a.style.boxShadow = `0 10px 28px ${hexToRgba(b.bg_color || "#6366f1", 0.45)}`;\n        } else {\n          a.style.boxShadow = "none";\n        }\n\n        const ox = Number(b.offset_x || 0);\n        const oy = Number(b.offset_y || 0);\n        if (ox !== 0 || oy !== 0) {\n          a.style.marginLeft = `${ox}px`;\n          a.style.marginTop = `${oy}px`;\n        }\n\n        row.appendChild(a);\n        wrap.appendChild(row);\n      });\n    }\n\n    // Ensure background video resumes on first interaction on strict mobile browsers\n    document.addEventListener("touchstart", () => {\n      const v = document.getElementById("bgVideo");\n      if (v && v.style.display === "block" && v.paused) v.play().catch(() => {});\n    }, { once: true });\n\n    // Support live preview postMessage from admin panel iframe\n    window.addEventListener("message", (event) => {\n      if (event.origin !== window.location.origin) return;\n      if (event.data && event.data.type === "PREVIEW_CONFIG") {\n        applyConfig(event.data.config);\n      }\n    });\n\n    // Load initial config\n    fetch("/api/public-config")\n      .then((r) => r.json())\n      .then(applyConfig)\n      .catch(() => {});\n  </script>\n</body>\n</html>\n'

EMBEDDED_ADMIN_HTML = '<!DOCTYPE html>\n<html lang="pt-BR">\n<head>\n  <meta charset="UTF-8" />\n  <meta name="viewport" content="width=device-width, initial-scale=1.0" />\n  <title>Painel Administrativo</title>\n  <style>\n    :root {\n      --bg: #080c14;\n      --surface: #111827;\n      --surface-2: #1a2335;\n      --border: #263248;\n      --text: #f1f5f9;\n      --muted: #94a3b8;\n      --accent: #6366f1;\n      --accent-hover: #4f46e5;\n      --success: #10b981;\n      --danger: #ef4444;\n    }\n\n    * { box-sizing: border-box; margin: 0; padding: 0; }\n\n    body {\n      font-family: \'Segoe UI\', system-ui, -apple-system, sans-serif;\n      background: var(--bg);\n      color: var(--text);\n      min-height: 100vh;\n    }\n\n    /* Login Screen */\n    .login-wrap {\n      min-height: 100vh;\n      display: flex;\n      align-items: center;\n      justify-content: center;\n      padding: 20px;\n    }\n\n    .login-card {\n      width: 100%;\n      max-width: 380px;\n      background: var(--surface);\n      border: 1px solid var(--border);\n      border-radius: 16px;\n      padding: 28px 24px;\n      box-shadow: 0 20px 50px rgba(0, 0, 0, 0.5);\n    }\n\n    .login-card h1 {\n      font-size: 1.3rem;\n      margin-bottom: 6px;\n    }\n\n    .login-card p {\n      font-size: 0.85rem;\n      color: var(--muted);\n      margin-bottom: 20px;\n    }\n\n    .error-msg {\n      color: #fca5a5;\n      font-size: 0.82rem;\n      margin-top: 10px;\n      min-height: 18px;\n    }\n\n    /* Admin App Layout */\n    .admin-app {\n      display: none;\n      min-height: 100vh;\n      flex-direction: column;\n    }\n\n    .topbar {\n      background: var(--surface);\n      border-bottom: 1px solid var(--border);\n      padding: 12px 20px;\n      display: flex;\n      align-items: center;\n      justify-content: space-between;\n      flex-wrap: wrap;\n      gap: 10px;\n      position: sticky;\n      top: 0;\n      z-index: 20;\n    }\n\n    .topbar-left {\n      display: flex;\n      align-items: center;\n      gap: 10px;\n    }\n\n    .topbar-left h2 {\n      font-size: 1.05rem;\n    }\n\n    .topbar-actions {\n      display: flex;\n      gap: 8px;\n      flex-wrap: wrap;\n    }\n\n    .workspace {\n      display: grid;\n      grid-template-columns: 1fr 410px;\n      gap: 20px;\n      padding: 20px;\n      max-width: 1380px;\n      width: 100%;\n      margin: 0 auto;\n      align-items: start;\n    }\n\n    @media (max-width: 980px) {\n      .workspace { grid-template-columns: 1fr; }\n    }\n\n    .tabs {\n      display: flex;\n      gap: 8px;\n      margin-bottom: 16px;\n      flex-wrap: wrap;\n    }\n\n    .tab-btn {\n      background: var(--surface);\n      border: 1px solid var(--border);\n      color: var(--muted);\n      padding: 10px 16px;\n      border-radius: 10px;\n      font-weight: 600;\n      font-size: 0.88rem;\n      cursor: pointer;\n    }\n\n    .tab-btn.active {\n      background: rgba(99, 102, 241, 0.2);\n      border-color: var(--accent);\n      color: #fff;\n    }\n\n    .panel {\n      display: none;\n      background: var(--surface);\n      border: 1px solid var(--border);\n      border-radius: 14px;\n      padding: 20px;\n    }\n\n    .panel.active { display: block; }\n\n    .section-title {\n      font-size: 0.96rem;\n      font-weight: 700;\n      margin: 16px 0 12px;\n      padding-bottom: 6px;\n      border-bottom: 1px solid var(--border);\n      color: #c7d2fe;\n    }\n\n    .section-title:first-child { margin-top: 0; }\n\n    .field { margin-bottom: 13px; }\n\n    .field label {\n      display: flex;\n      justify-content: space-between;\n      font-size: 0.82rem;\n      color: var(--muted);\n      margin-bottom: 5px;\n      font-weight: 500;\n    }\n\n    input[type="text"],\n    input[type="url"],\n    input[type="password"],\n    input[type="number"],\n    select,\n    textarea {\n      width: 100%;\n      background: var(--surface-2);\n      border: 1px solid var(--border);\n      color: var(--text);\n      padding: 9px 11px;\n      border-radius: 8px;\n      font-size: 0.9rem;\n      outline: none;\n    }\n\n    input:focus, select:focus, textarea:focus {\n      border-color: var(--accent);\n    }\n\n    input[type="color"] {\n      width: 100%;\n      height: 38px;\n      border: 1px solid var(--border);\n      border-radius: 8px;\n      background: var(--surface-2);\n      cursor: pointer;\n      padding: 2px;\n    }\n\n    input[type="range"] {\n      width: 100%;\n      accent-color: var(--accent);\n    }\n\n    .row-2 { display: grid; grid-template-columns: 1fr 1fr; gap: 12px; }\n    .row-3 { display: grid; grid-template-columns: 1fr 1fr 1fr; gap: 12px; }\n\n    .check-row {\n      display: flex;\n      align-items: center;\n      gap: 8px;\n      font-size: 0.86rem;\n      margin: 8px 0 12px;\n      cursor: pointer;\n    }\n\n    .check-row input { width: 16px; height: 16px; accent-color: var(--accent); }\n\n    button {\n      border: none;\n      border-radius: 9px;\n      padding: 10px 16px;\n      font-size: 0.88rem;\n      font-weight: 600;\n      cursor: pointer;\n    }\n\n    .btn-primary { background: var(--accent); color: #fff; }\n    .btn-primary:hover { background: var(--accent-hover); }\n    .btn-success { background: var(--success); color: #052e16; }\n    .btn-secondary { background: var(--surface-2); color: var(--text); border: 1px solid var(--border); }\n    .btn-danger { background: rgba(239, 68, 68, 0.18); color: #fca5a5; border: 1px solid rgba(239, 68, 68, 0.35); }\n\n    /* Button item card */\n    .btn-editor-card {\n      background: rgba(255, 255, 255, 0.025);\n      border: 1px solid var(--border);\n      border-radius: 12px;\n      padding: 14px;\n      margin-bottom: 14px;\n    }\n\n    .btn-editor-head {\n      display: flex;\n      justify-content: space-between;\n      align-items: center;\n      margin-bottom: 12px;\n    }\n\n    .upload-box {\n      display: flex;\n      gap: 8px;\n      align-items: center;\n      flex-wrap: wrap;\n      margin-top: 6px;\n    }\n\n    .upload-status {\n      font-size: 0.78rem;\n      color: var(--muted);\n    }\n\n    /* Live Phone Preview */\n    .preview-col {\n      position: sticky;\n      top: 76px;\n      display: flex;\n      flex-direction: column;\n      align-items: center;\n    }\n\n    .phone-frame {\n      width: 375px;\n      max-width: 100%;\n      height: 700px;\n      background: #000;\n      border: 8px solid #1e293b;\n      border-radius: 34px;\n      overflow: hidden;\n      box-shadow: 0 24px 60px rgba(0, 0, 0, 0.65);\n    }\n\n    .phone-frame iframe {\n      width: 100%;\n      height: 100%;\n      border: none;\n    }\n\n    .preview-label {\n      font-size: 0.8rem;\n      color: var(--muted);\n      margin-bottom: 8px;\n    }\n\n    .toast {\n      position: fixed;\n      bottom: 24px;\n      right: 24px;\n      background: var(--success);\n      color: #052e16;\n      padding: 12px 18px;\n      border-radius: 10px;\n      font-weight: 700;\n      font-size: 0.88rem;\n      box-shadow: 0 10px 30px rgba(0, 0, 0, 0.45);\n      opacity: 0;\n      transform: translateY(10px);\n      transition: all 0.2s ease;\n      pointer-events: none;\n      z-index: 99;\n    }\n\n    .toast.show { opacity: 1; transform: translateY(0); }\n  </style>\n</head>\n<body>\n  <!-- LOGIN GATE -->\n  <div class="login-wrap" id="loginWrap">\n    <div class="login-card">\n      <h1>🔒 Acesso Restrito</h1>\n      <p>Digite a senha administrativa para editar o site.</p>\n      <form id="loginForm">\n        <div class="field">\n          <label for="admPassword">Senha</label>\n          <input type="password" id="admPassword" placeholder="••••••••••••" required autofocus />\n        </div>\n        <button type="submit" class="btn-primary" style="width:100%;">Entrar no Painel</button>\n        <div class="error-msg" id="loginErr"></div>\n      </form>\n    </div>\n  </div>\n\n  <!-- ADMIN EDITOR -->\n  <div class="admin-app" id="adminApp">\n    <header class="topbar">\n      <div class="topbar-left">\n        <h2>⚙️ Painel Admin — Editor Visual</h2>\n      </div>\n      <div class="topbar-actions">\n        <button class="btn-success" id="btnSave">💾 Salvar Alterações</button>\n        <a href="/" target="_blank"><button type="button" class="btn-secondary">🔗 Ver Site</button></a>\n        <button class="btn-danger" id="btnLogout">Sair</button>\n      </div>\n    </header>\n\n    <div class="workspace">\n      <div>\n        <div class="tabs">\n          <button class="tab-btn active" data-tab="tabBg">🎬 Fundo &amp; Vídeo</button>\n          <button class="tab-btn" data-tab="tabText">✨ Textos &amp; Layout</button>\n          <button class="tab-btn" data-tab="tabButtons">🔘 Botões (Tamanho, Cor &amp; Posição)</button>\n        </div>\n\n        <!-- TAB 1: BACKGROUND -->\n        <div class="panel active" id="tabBg">\n          <div class="section-title">Tipo de Fundo</div>\n          <div class="field">\n            <label for="bg_mode">Modo do fundo</label>\n            <select id="bg_mode">\n              <option value="video">Vídeo de fundo (Loop automático)</option>\n              <option value="image">Imagem de fundo</option>\n              <option value="gradient">Gradiente de cores</option>\n            </select>\n          </div>\n\n          <div class="section-title">Vídeo de Fundo</div>\n          <div class="field">\n            <label for="bg_video_url">URL do vídeo (ou faça upload abaixo)</label>\n            <input type="text" id="bg_video_url" placeholder="/uploads/... ou https://..." />\n            <div class="upload-box">\n              <input type="file" id="uploadVideoFile" accept="video/*" />\n              <button type="button" class="btn-secondary" id="btnUploadVideo">⬆️ Enviar Vídeo</button>\n              <span class="upload-status" id="videoUploadStatus"></span>\n            </div>\n          </div>\n\n          <div class="section-title">Imagem de Fundo</div>\n          <div class="field">\n            <label for="bg_image_url">URL da imagem (ou faça upload abaixo)</label>\n            <input type="text" id="bg_image_url" placeholder="/uploads/... ou https://..." />\n            <div class="upload-box">\n              <input type="file" id="uploadImgFile" accept="image/*" />\n              <button type="button" class="btn-secondary" id="btnUploadImg">⬆️ Enviar Imagem</button>\n              <span class="upload-status" id="imgUploadStatus"></span>\n            </div>\n          </div>\n\n          <div class="section-title">Cores, Escurecimento e Blur</div>\n          <div class="row-3">\n            <div class="field">\n              <label for="bg_color_start">Gradiente Cor 1</label>\n              <input type="color" id="bg_color_start" />\n            </div>\n            <div class="field">\n              <label for="bg_color_end">Gradiente Cor 2</label>\n              <input type="color" id="bg_color_end" />\n            </div>\n            <div class="field">\n              <label for="bg_overlay_color">Cor da Camada (Overlay)</label>\n              <input type="color" id="bg_overlay_color" />\n            </div>\n          </div>\n\n          <div class="row-2">\n            <div class="field">\n              <label>Opacidade do Overlay <span id="lbl_overlay_op">45%</span></label>\n              <input type="range" id="bg_overlay_opacity" min="0" max="0.9" step="0.05" />\n            </div>\n            <div class="field">\n              <label>Desfoque do Fundo (Blur) <span id="lbl_video_blur">0px</span></label>\n              <input type="range" id="bg_video_blur" min="0" max="20" step="1" />\n            </div>\n          </div>\n        </div>\n\n        <!-- TAB 2: TEXTS & LAYOUT -->\n        <div class="panel" id="tabText">\n          <div class="section-title">Textos da Página</div>\n          <div class="row-2">\n            <div class="field">\n              <label for="page_title">Título da aba do navegador</label>\n              <input type="text" id="page_title" />\n            </div>\n            <div class="field">\n              <label for="badge_text">Texto do selo (Badge)</label>\n              <input type="text" id="badge_text" />\n            </div>\n          </div>\n          <label class="check-row"><input type="checkbox" id="show_badge" /> Mostrar selo (Badge)</label>\n\n          <div class="field">\n            <label for="title">Título Principal</label>\n            <input type="text" id="title" />\n          </div>\n          <div class="field">\n            <label for="subtitle">Subtítulo / Descrição</label>\n            <textarea id="subtitle" rows="2"></textarea>\n          </div>\n\n          <div class="section-title">Avatar / Logo</div>\n          <label class="check-row"><input type="checkbox" id="show_avatar" /> Mostrar Avatar/Logo no topo</label>\n          <div class="field">\n            <label for="avatar_url">URL do Avatar (ou envie abaixo)</label>\n            <input type="text" id="avatar_url" />\n            <div class="upload-box">\n              <input type="file" id="uploadAvatarFile" accept="image/*" />\n              <button type="button" class="btn-secondary" id="btnUploadAvatar">⬆️ Enviar Avatar</button>\n              <span class="upload-status" id="avatarUploadStatus"></span>\n            </div>\n          </div>\n\n          <div class="section-title">Cores, Fontes e Posição do Bloco</div>\n          <div class="row-2">\n            <div class="field">\n              <label for="th_title_color">Cor do Título</label>\n              <input type="color" id="th_title_color" />\n            </div>\n            <div class="field">\n              <label for="th_subtitle_color">Cor do Subtítulo</label>\n              <input type="color" id="th_subtitle_color" />\n            </div>\n          </div>\n          <div class="row-2">\n            <div class="field">\n              <label for="th_badge_bg">Cor Fundo do Selo</label>\n              <input type="color" id="th_badge_bg" />\n            </div>\n            <div class="field">\n              <label for="th_badge_text_color">Cor Texto do Selo</label>\n              <input type="color" id="th_badge_text_color" />\n            </div>\n          </div>\n          <div class="row-2">\n            <div class="field">\n              <label>Tamanho Título <span id="lbl_title_size">34px</span></label>\n              <input type="range" id="th_title_size" min="18" max="60" step="1" />\n            </div>\n            <div class="field">\n              <label>Tamanho Subtítulo <span id="lbl_sub_size">16px</span></label>\n              <input type="range" id="th_subtitle_size" min="12" max="28" step="1" />\n            </div>\n          </div>\n          <div class="row-2">\n            <div class="field">\n              <label>Transparência do Card <span id="lbl_card_op">35%</span></label>\n              <input type="range" id="th_card_bg_opacity" min="0" max="0.9" step="0.05" />\n            </div>\n            <div class="field">\n              <label>Vidro/Blur do Card <span id="lbl_card_blur">12px</span></label>\n              <input type="range" id="th_card_blur" min="0" max="24" step="1" />\n            </div>\n          </div>\n          <div class="row-3">\n            <div class="field">\n              <label for="th_content_valign">Posição Vertical</label>\n              <select id="th_content_valign">\n                <option value="top">Topo</option>\n                <option value="center">Centro</option>\n                <option value="bottom">Embaixo</option>\n              </select>\n            </div>\n            <div class="field">\n              <label for="th_content_align">Alinhamento</label>\n              <select id="th_content_align">\n                <option value="left">Esquerda</option>\n                <option value="center">Centro</option>\n                <option value="right">Direita</option>\n              </select>\n            </div>\n            <div class="field">\n              <label>Ajuste Vertical <span id="lbl_offset_y">0vh</span></label>\n              <input type="range" id="th_content_offset_y" min="-35" max="35" step="1" />\n            </div>\n          </div>\n        </div>\n\n        <!-- TAB 3: BUTTONS -->\n        <div class="panel" id="tabButtons">\n          <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:14px;">\n            <div class="section-title" style="margin:0; border:none; padding:0;">Botões da Página</div>\n            <button type="button" class="btn-primary" id="btnAddButton">+ Adicionar Botão</button>\n          </div>\n          <div id="buttonsList"></div>\n        </div>\n      </div>\n\n      <!-- RIGHT: LIVE MOBILE PREVIEW -->\n      <div class="preview-col">\n        <div class="preview-label">📱 Prévia ao vivo (como abre no Telegram)</div>\n        <div class="phone-frame">\n          <iframe id="previewFrame" src="/"></iframe>\n        </div>\n      </div>\n    </div>\n  </div>\n\n  <div class="toast" id="toast">✅ Alterações salvas!</div>\n\n  <script>\n    const API_BASE = "__ADMIN_API_BASE__";\n    const $ = (id) => document.getElementById(id);\n    let cfg = null;\n\n    function showToast(msg) {\n      const t = $("toast");\n      t.textContent = msg;\n      t.classList.add("show");\n      setTimeout(() => t.classList.remove("show"), 2600);\n    }\n\n    function pushPreview() {\n      const frame = $("previewFrame");\n      if (frame && frame.contentWindow && cfg) {\n        frame.contentWindow.postMessage({ type: "PREVIEW_CONFIG", config: cfg }, window.location.origin);\n      }\n    }\n\n    // Tabs\n    document.querySelectorAll(".tab-btn").forEach((btn) => {\n      btn.onclick = () => {\n        document.querySelectorAll(".tab-btn").forEach((b) => b.classList.remove("active"));\n        document.querySelectorAll(".panel").forEach((p) => p.classList.remove("active"));\n        btn.classList.add("active");\n        $(btn.dataset.tab).classList.add("active");\n      };\n    });\n\n    function renderFormFromConfig() {\n      if (!cfg) return;\n      const bg = cfg.background;\n      const th = cfg.theme;\n\n      $("bg_mode").value = bg.mode || "gradient";\n      $("bg_video_url").value = bg.video_url || "";\n      $("bg_image_url").value = bg.image_url || "";\n      $("bg_color_start").value = bg.color_start || "#0f172a";\n      $("bg_color_end").value = bg.color_end || "#1e1b4b";\n      $("bg_overlay_color").value = bg.overlay_color || "#000000";\n      $("bg_overlay_opacity").value = bg.overlay_opacity ?? 0.45;\n      $("lbl_overlay_op").textContent = Math.round((bg.overlay_opacity ?? 0.45) * 100) + "%";\n      $("bg_video_blur").value = bg.video_blur ?? 0;\n      $("lbl_video_blur").textContent = (bg.video_blur ?? 0) + "px";\n\n      $("page_title").value = cfg.page_title || "";\n      $("badge_text").value = cfg.badge_text || "";\n      $("show_badge").checked = !!cfg.show_badge;\n      $("title").value = cfg.title || "";\n      $("subtitle").value = cfg.subtitle || "";\n      $("show_avatar").checked = !!cfg.show_avatar;\n      $("avatar_url").value = cfg.avatar_url || "";\n\n      $("th_title_color").value = th.title_color || "#ffffff";\n      $("th_subtitle_color").value = th.subtitle_color || "#cbd5e1";\n      $("th_badge_bg").value = th.badge_bg || "#6366f1";\n      $("th_badge_text_color").value = th.badge_text_color || "#ffffff";\n      $("th_title_size").value = th.title_size ?? 34;\n      $("lbl_title_size").textContent = (th.title_size ?? 34) + "px";\n      $("th_subtitle_size").value = th.subtitle_size ?? 16;\n      $("lbl_sub_size").textContent = (th.subtitle_size ?? 16) + "px";\n      $("th_card_bg_opacity").value = th.card_bg_opacity ?? 0.35;\n      $("lbl_card_op").textContent = Math.round((th.card_bg_opacity ?? 0.35) * 100) + "%";\n      $("th_card_blur").value = th.card_blur ?? 12;\n      $("lbl_card_blur").textContent = (th.card_blur ?? 12) + "px";\n      $("th_content_valign").value = th.content_valign || "center";\n      $("th_content_align").value = th.content_align || "center";\n      $("th_content_offset_y").value = th.content_offset_y ?? 0;\n      $("lbl_offset_y").textContent = (th.content_offset_y ?? 0) + "vh";\n\n      renderButtonsEditor();\n      pushPreview();\n    }\n\n    function syncSimpleFields() {\n      if (!cfg) return;\n      cfg.background.mode = $("bg_mode").value;\n      cfg.background.video_url = $("bg_video_url").value.trim();\n      cfg.background.image_url = $("bg_image_url").value.trim();\n      cfg.background.color_start = $("bg_color_start").value;\n      cfg.background.color_end = $("bg_color_end").value;\n      cfg.background.overlay_color = $("bg_overlay_color").value;\n      cfg.background.overlay_opacity = parseFloat($("bg_overlay_opacity").value);\n      cfg.background.video_blur = parseInt($("bg_video_blur").value, 10);\n\n      $("lbl_overlay_op").textContent = Math.round(cfg.background.overlay_opacity * 100) + "%";\n      $("lbl_video_blur").textContent = cfg.background.video_blur + "px";\n\n      cfg.page_title = $("page_title").value;\n      cfg.badge_text = $("badge_text").value;\n      cfg.show_badge = $("show_badge").checked;\n      cfg.title = $("title").value;\n      cfg.subtitle = $("subtitle").value;\n      cfg.show_avatar = $("show_avatar").checked;\n      cfg.avatar_url = $("avatar_url").value.trim();\n\n      cfg.theme.title_color = $("th_title_color").value;\n      cfg.theme.subtitle_color = $("th_subtitle_color").value;\n      cfg.theme.badge_bg = $("th_badge_bg").value;\n      cfg.theme.badge_text_color = $("th_badge_text_color").value;\n      cfg.theme.title_size = parseInt($("th_title_size").value, 10);\n      cfg.theme.subtitle_size = parseInt($("th_subtitle_size").value, 10);\n      cfg.theme.card_bg_opacity = parseFloat($("th_card_bg_opacity").value);\n      cfg.theme.card_blur = parseInt($("th_card_blur").value, 10);\n      cfg.theme.content_valign = $("th_content_valign").value;\n      cfg.theme.content_align = $("th_content_align").value;\n      cfg.theme.content_offset_y = parseInt($("th_content_offset_y").value, 10);\n\n      $("lbl_title_size").textContent = cfg.theme.title_size + "px";\n      $("lbl_sub_size").textContent = cfg.theme.subtitle_size + "px";\n      $("lbl_card_op").textContent = Math.round(cfg.theme.card_bg_opacity * 100) + "%";\n      $("lbl_card_blur").textContent = cfg.theme.card_blur + "px";\n      $("lbl_offset_y").textContent = cfg.theme.content_offset_y + "vh";\n\n      pushPreview();\n    }\n\n    [\n      "bg_mode", "bg_video_url", "bg_image_url", "bg_color_start", "bg_color_end",\n      "bg_overlay_color", "bg_overlay_opacity", "bg_video_blur",\n      "page_title", "badge_text", "show_badge", "title", "subtitle", "show_avatar", "avatar_url",\n      "th_title_color", "th_subtitle_color", "th_badge_bg", "th_badge_text_color",\n      "th_title_size", "th_subtitle_size", "th_card_bg_opacity", "th_card_blur",\n      "th_content_valign", "th_content_align", "th_content_offset_y"\n    ].forEach((id) => {\n      $(id).addEventListener("input", syncSimpleFields);\n      $(id).addEventListener("change", syncSimpleFields);\n    });\n\n    function renderButtonsEditor() {\n      const container = $("buttonsList");\n      container.innerHTML = "";\n      (cfg.buttons || []).forEach((b, idx) => {\n        const card = document.createElement("div");\n        card.className = "btn-editor-card";\n        card.innerHTML = `\n          <div class="btn-editor-head">\n            <strong>Botão #${idx + 1}</strong>\n            <button type="button" class="btn-danger" data-del="${idx}" style="padding:5px 10px; font-size:0.78rem;">Remover</button>\n          </div>\n          <div class="row-2">\n            <div class="field">\n              <label>Texto do Botão</label>\n              <input type="text" data-k="text" value="${escapeAttr(b.text)}" />\n            </div>\n            <div class="field">\n              <label>Link / URL (Telegram, site...)</label>\n              <input type="url" data-k="url" value="${escapeAttr(b.url)}" />\n            </div>\n          </div>\n          <div class="row-3">\n            <div class="field">\n              <label>Cor Fundo 1</label>\n              <input type="color" data-k="bg_color" value="${b.bg_color || "#6366f1"}" />\n            </div>\n            <div class="field">\n              <label>Cor Fundo 2 (Gradiente)</label>\n              <input type="color" data-k="bg_color_2" value="${b.bg_color_2 || "#ec4899"}" />\n            </div>\n            <div class="field">\n              <label>Cor do Texto</label>\n              <input type="color" data-k="text_color" value="${b.text_color || "#ffffff"}" />\n            </div>\n          </div>\n          <div class="row-3">\n            <div class="field">\n              <label>Cor da Borda</label>\n              <input type="color" data-k="border_color" value="${b.border_color || "#ffffff"}" />\n            </div>\n            <div class="field">\n              <label>Borda: <span class="v-bw">${b.border_width ?? 0}px</span></label>\n              <input type="range" data-k="border_width" data-num="1" min="0" max="6" step="1" value="${b.border_width ?? 0}" />\n            </div>\n            <div class="field">\n              <label>Arredondado: <span class="v-br">${b.border_radius ?? 14}px</span></label>\n              <input type="range" data-k="border_radius" data-num="1" min="0" max="50" step="1" value="${b.border_radius ?? 14}" />\n            </div>\n          </div>\n          <div class="row-3">\n            <div class="field">\n              <label>Largura: <span class="v-w">${b.width_percent ?? 100}%</span></label>\n              <input type="range" data-k="width_percent" data-num="1" min="30" max="100" step="2" value="${b.width_percent ?? 100}" />\n            </div>\n            <div class="field">\n              <label>Altura (Padding): <span class="v-py">${b.padding_y ?? 16}px</span></label>\n              <input type="range" data-k="padding_y" data-num="1" min="8" max="34" step="1" value="${b.padding_y ?? 16}" />\n            </div>\n            <div class="field">\n              <label>Fonte: <span class="v-fs">${b.font_size ?? 17}px</span></label>\n              <input type="range" data-k="font_size" data-num="1" min="12" max="32" step="1" value="${b.font_size ?? 17}" />\n            </div>\n          </div>\n          <div class="row-3">\n            <div class="field">\n              <label>Alinhamento</label>\n              <select data-k="align">\n                <option value="left" ${b.align === "left" ? "selected" : ""}>Esquerda</option>\n                <option value="center" ${(!b.align || b.align === "center") ? "selected" : ""}>Centro</option>\n                <option value="right" ${b.align === "right" ? "selected" : ""}>Direita</option>\n              </select>\n            </div>\n            <div class="field">\n              <label>Posição X: <span class="v-ox">${b.offset_x ?? 0}px</span></label>\n              <input type="range" data-k="offset_x" data-num="1" min="-100" max="100" step="2" value="${b.offset_x ?? 0}" />\n            </div>\n            <div class="field">\n              <label>Posição Y: <span class="v-oy">${b.offset_y ?? 0}px</span></label>\n              <input type="range" data-k="offset_y" data-num="1" min="-100" max="100" step="2" value="${b.offset_y ?? 0}" />\n            </div>\n          </div>\n          <div style="display:flex; gap:16px; flex-wrap:wrap;">\n            <label class="check-row"><input type="checkbox" data-k="use_gradient" ${b.use_gradient ? "checked" : ""} /> Usar Gradiente</label>\n            <label class="check-row"><input type="checkbox" data-k="shadow_glow" ${b.shadow_glow ? "checked" : ""} /> Brilho (Glow)</label>\n            <label class="check-row"><input type="checkbox" data-k="pulse_animation" ${b.pulse_animation ? "checked" : ""} /> Animar (Pulsar)</label>\n          </div>\n        `;\n\n        card.querySelector("[data-del]").onclick = () => {\n          cfg.buttons.splice(idx, 1);\n          renderButtonsEditor();\n          pushPreview();\n        };\n\n        card.querySelectorAll("[data-k]").forEach((el) => {\n          const handler = () => {\n            const key = el.dataset.k;\n            if (el.type === "checkbox") {\n              b[key] = el.checked;\n            } else if (el.dataset.num) {\n              b[key] = parseInt(el.value, 10);\n            } else {\n              b[key] = el.value;\n            }\n            card.querySelector(".v-bw").textContent = (b.border_width ?? 0) + "px";\n            card.querySelector(".v-br").textContent = (b.border_radius ?? 14) + "px";\n            card.querySelector(".v-w").textContent = (b.width_percent ?? 100) + "%";\n            card.querySelector(".v-py").textContent = (b.padding_y ?? 16) + "px";\n            card.querySelector(".v-fs").textContent = (b.font_size ?? 17) + "px";\n            card.querySelector(".v-ox").textContent = (b.offset_x ?? 0) + "px";\n            card.querySelector(".v-oy").textContent = (b.offset_y ?? 0) + "px";\n            pushPreview();\n          };\n          el.addEventListener("input", handler);\n          el.addEventListener("change", handler);\n        });\n\n        container.appendChild(card);\n      });\n    }\n\n    function escapeAttr(str) {\n      return String(str || "").replace(/&/g, "&amp;").replace(/"/g, "&quot;").replace(/</g, "&lt;");\n    }\n\n    $("btnAddButton").onclick = () => {\n      cfg.buttons.push({\n        id: "btn-" + Date.now(),\n        text: "Novo Botão",\n        url: "https://t.me/seu_bot",\n        bg_color: "#10b981",\n        bg_color_2: "#059669",\n        use_gradient: true,\n        text_color: "#ffffff",\n        border_color: "#ffffff",\n        border_width: 0,\n        width_percent: 100,\n        padding_y: 15,\n        padding_x: 26,\n        font_size: 16,\n        border_radius: 14,\n        align: "center",\n        offset_x: 0,\n        offset_y: 0,\n        shadow_glow: true,\n        pulse_animation: false,\n      });\n      renderButtonsEditor();\n      pushPreview();\n    };\n\n    // Upload helpers\n    async function uploadMedia(kind, fileInputId, targetUrlId, statusId, autoMode) {\n      const inp = $(fileInputId);\n      const st = $(statusId);\n      if (!inp.files.length) {\n        st.textContent = "Selecione um arquivo primeiro.";\n        return;\n      }\n      st.textContent = "Enviando...";\n      const fd = new FormData();\n      fd.append("file", inp.files[0]);\n      try {\n        const res = await fetch(`${API_BASE}/upload?kind=${kind}`, { method: "POST", body: fd });\n        const data = await res.json();\n        if (!res.ok) {\n          st.textContent = data.detail || "Erro no upload.";\n          return;\n        }\n        $(targetUrlId).value = data.url;\n        if (autoMode) $("bg_mode").value = autoMode;\n        if (kind === "avatar") $("show_avatar").checked = true;\n        syncSimpleFields();\n        st.textContent = "✅ Enviado! Clique em Salvar.";\n      } catch (e) {\n        st.textContent = "Erro de conexão.";\n      }\n    }\n\n    $("btnUploadVideo").onclick = () => uploadMedia("video", "uploadVideoFile", "bg_video_url", "videoUploadStatus", "video");\n    $("btnUploadImg").onclick = () => uploadMedia("image", "uploadImgFile", "bg_image_url", "imgUploadStatus", "image");\n    $("btnUploadAvatar").onclick = () => uploadMedia("avatar", "uploadAvatarFile", "avatar_url", "avatarUploadStatus", null);\n\n    // Save config\n    $("btnSave").onclick = async () => {\n      try {\n        const res = await fetch(`${API_BASE}/config`, {\n          method: "PUT",\n          headers: { "Content-Type": "application/json" },\n          body: JSON.stringify(cfg),\n        });\n        if (!res.ok) {\n          alert("Erro ao salvar. Verifique se sua sessão ainda está ativa.");\n          return;\n        }\n        showToast("✅ Alterações salvas com sucesso!");\n      } catch (e) {\n        alert("Erro de conexão ao salvar.");\n      }\n    };\n\n    // Auth flow\n    async function loadAdmin() {\n      const res = await fetch(`${API_BASE}/config`);\n      if (!res.ok) return false;\n      cfg = await res.json();\n      $("loginWrap").style.display = "none";\n      $("adminApp").style.display = "flex";\n      renderFormFromConfig();\n      $("previewFrame").onload = pushPreview;\n      return true;\n    }\n\n    $("loginForm").onsubmit = async (e) => {\n      e.preventDefault();\n      $("loginErr").textContent = "";\n      const password = $("admPassword").value;\n      const res = await fetch(`${API_BASE}/login`, {\n        method: "POST",\n        headers: { "Content-Type": "application/json" },\n        body: JSON.stringify({ password }),\n      });\n      if (!res.ok) {\n        const err = await res.json().catch(() => ({}));\n        $("loginErr").textContent = err.detail || "Senha inválida.";\n        return;\n      }\n      $("admPassword").value = "";\n      await loadAdmin();\n    };\n\n    $("btnLogout").onclick = async () => {\n      await fetch(`${API_BASE}/logout`, { method: "POST" });\n      location.reload();\n    };\n\n    // Check session on load\n    fetch(`${API_BASE}/me`)\n      .then((r) => r.json())\n      .then((d) => {\n        if (d.authenticated) loadAdmin();\n      })\n      .catch(() => {});\n  </script>\n</body>\n</html>\n'

app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
app.mount("/uploads", StaticFiles(directory=str(UPLOADS_DIR)), name="uploads")


class LoginRequest(BaseModel):
    password: str


@app.get("/", response_class=HTMLResponse)
def public_page():
    return HTMLResponse(EMBEDDED_INDEX_HTML)


@app.get("/api/public-config")
def get_public_config():
    return load_config()


# Hidden Admin Panel route — only responds on the exact secret ADMIN_PATH
@app.get(f"/{ADMIN_PATH}", response_class=HTMLResponse)
def admin_panel_page():
    return HTMLResponse(EMBEDDED_ADMIN_HTML.replace("__ADMIN_API_BASE__", f"/api/{ADMIN_PATH}"))


@app.post(f"/api/{ADMIN_PATH}/login")
def admin_login(req: LoginRequest, request: Request, response: Response):
    ip = request.client.host if request.client else "unknown"
    _check_rate_limit(ip)

    if not hmac.compare_digest(req.password, ADMIN_PASSWORD):
        _record_failed_attempt(ip)
        raise HTTPException(status_code=401, detail="Senha incorreta.")

    LOGIN_ATTEMPTS.pop(ip, None)
    token = _create_session_token()
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=token,
        max_age=SESSION_TTL_SECONDS,
        httponly=True,
        samesite="lax",
    )
    return {"ok": True}


@app.post(f"/api/{ADMIN_PATH}/logout")
def admin_logout(response: Response):
    response.delete_cookie(SESSION_COOKIE_NAME)
    return {"ok": True}


@app.get(f"/api/{ADMIN_PATH}/me")
def admin_me(sc_adm_session: Optional[str] = Cookie(default=None)):
    return {"authenticated": _verify_token(sc_adm_session)}


@app.get(f"/api/{ADMIN_PATH}/config", dependencies=[Depends(require_admin)])
def admin_get_config():
    return load_config()


@app.put(f"/api/{ADMIN_PATH}/config", dependencies=[Depends(require_admin)])
def admin_save_config(new_cfg: Dict[str, Any]):
    # Basic structural safeguard
    if not isinstance(new_cfg, dict) or "buttons" not in new_cfg or "background" not in new_cfg:
        raise HTTPException(status_code=400, detail="Configuração inválida.")
    save_config(new_cfg)
    return {"ok": True, "config": new_cfg}


@app.post(f"/api/{ADMIN_PATH}/upload", dependencies=[Depends(require_admin)])
async def admin_upload_media(
    kind: str,  # "video" | "image" | "avatar"
    file: UploadFile = File(...),
):
    ext = Path(file.filename or "").suffix.lower()
    if kind == "video":
        if ext not in ALLOWED_VIDEO_EXTS:
            raise HTTPException(status_code=400, detail="Formato de vídeo inválido. Use MP4, WebM ou MOV.")
    elif kind in ("image", "avatar"):
        if ext not in ALLOWED_IMAGE_EXTS:
            raise HTTPException(status_code=400, detail="Formato de imagem inválido. Use JPG, PNG, WebP ou GIF.")
    else:
        raise HTTPException(status_code=400, detail="Tipo de upload inválido.")

    safe_name = f"{kind}_{int(time.time())}_{secrets.token_hex(4)}{ext}"
    dest = UPLOADS_DIR / safe_name
    with open(dest, "wb") as f:
        shutil.copyfileobj(file.file, f)

    return {"ok": True, "url": f"/uploads/{safe_name}", "filename": safe_name}


if __name__ == "__main__":
    import uvicorn

    port = int(os.environ.get("PORT", "80"))
    uvicorn.run("main:app", host="0.0.0.0", port=port, reload=False)

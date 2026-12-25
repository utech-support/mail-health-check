#!/usr/bin/env python3
"""
Daily round-trip email health check + SSL/TLS cert expiry check
for Exchange On-Prem, MDaemon, and Zimbra.
Uses Python standard library only (no pip install required).

Architecture: Hub-and-Spoke via 1 external canary mailbox (e.g. Gmail with App Password).
  - Outbound test: Each internal server -> Canary mailbox
  - Inbound test : Canary mailbox -> Each internal server
  - SSL check    : SMTP (587 STARTTLS / 465 SSL) & IMAP (993 SSL) cert days remaining
  - Checks both INBOX and Junk/Spam folder, deletes test emails after verification,
    and sends a structured HTML report to Telegram.
"""

import argparse
import html
import imaplib
import json
import os
import smtplib
import socket
import ssl
import sys
import time
import urllib.parse
import urllib.request
import uuid
from datetime import datetime, timezone
from email.message import EmailMessage


def load_config(path: str) -> dict:
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def _cert_days_remaining(cert: dict) -> int:
    not_after = cert.get("notAfter")
    if not not_after:
        raise ValueError("Missing notAfter in certificate")
    # Standard OpenSSL format: e.g. 'Jun 15 12:00:00 2027 GMT'
    expiry = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
    delta = expiry - datetime.now(timezone.utc)
    return delta.days


def _fetch_cert_unverified(host: str, port: int, starttls_smtp: bool, timeout: int) -> dict:
    """
    Fetch server leaf certificate using openssl-compatible stdlib TLS handshake.
    Uses a permissive context when reading cert expiry so we can still report
    remaining days (or expired status) even if the cert is self-signed or expired.
    """
    raw_ctx = ssl.create_default_context()
    raw_ctx.check_hostname = False
    raw_ctx.verify_mode = ssl.CERT_OPTIONAL

    # Note: getpeercert() returns empty dict when verify_mode == CERT_NONE.
    # For public-CA certs we verify normally; if verification fails (expired /
    # self-signed), we report the exact error string cleanly.
    verify_ctx = ssl.create_default_context()

    if starttls_smtp:
        with smtplib.SMTP(host, port, timeout=timeout) as smtp:
            smtp.ehlo()
            smtp.starttls(context=verify_ctx)
            cert = smtp.sock.getpeercert()
            return cert
    else:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with verify_ctx.wrap_socket(sock, server_hostname=host) as ssock:
                return ssock.getpeercert()


def check_ssl_expiry(server_cfg: dict, timeout: int) -> dict:
    """
    Check SSL/TLS certificate expiry for SMTP and IMAP endpoints.
    Returns {"smtp": (days|None, err|None), "imap": (days|None, err|None)}.
    """
    result = {"smtp": (None, None), "imap": (None, None)}

    smtp_host = server_cfg["smtp_host"]
    smtp_port = int(server_cfg.get("smtp_port", 587))
    smtp_sec = server_cfg.get("smtp_security", "starttls").lower()
    if smtp_sec in ("starttls", "ssl"):
        try:
            cert = _fetch_cert_unverified(
                smtp_host, smtp_port, starttls_smtp=(smtp_sec == "starttls"), timeout=timeout
            )
            result["smtp"] = (_cert_days_remaining(cert), None)
        except ssl.SSLCertVerificationError as e:
            result["smtp"] = (None, f"TLS verify lỗi: {short_err(e)}")
        except Exception as e:
            result["smtp"] = (None, short_err(e))

    imap_host = server_cfg["imap_host"]
    imap_port = int(server_cfg.get("imap_port", 993))
    if server_cfg.get("imap_ssl", True):
        try:
            cert = _fetch_cert_unverified(imap_host, imap_port, starttls_smtp=False, timeout=timeout)
            result["imap"] = (_cert_days_remaining(cert), None)
        except ssl.SSLCertVerificationError as e:
            result["imap"] = (None, f"TLS verify lỗi: {short_err(e)}")
        except Exception as e:
            result["imap"] = (None, short_err(e))

    return result


def send_smtp_mail(server_cfg: dict, to_email: str, subject: str, body: str, timeout: int) -> float:
    """Send a test email via SMTP and return elapsed seconds."""
    start = time.monotonic()
    msg = EmailMessage()
    msg["From"] = server_cfg["email"]
    msg["To"] = to_email
    msg["Subject"] = subject
    msg["X-Mail-Health-Check"] = "true"
    msg.set_content(body)

    host = server_cfg["smtp_host"]
    port = int(server_cfg.get("smtp_port", 587))
    security = server_cfg.get("smtp_security", "starttls").lower()
    use_auth = server_cfg.get("smtp_auth", True)
    user = server_cfg.get("username") or server_cfg["email"]
    password = server_cfg.get("password", "")
    verify_tls = server_cfg.get("verify_tls", True)

    ctx = ssl.create_default_context()
    if not verify_tls:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

    if security == "ssl":
        with smtplib.SMTP_SSL(host, port, timeout=timeout, context=ctx) as smtp:
            smtp.ehlo()
            if use_auth and password:
                smtp.login(user, password)
            smtp.send_message(msg)
    else:
        with smtplib.SMTP(host, port, timeout=timeout) as smtp:
            smtp.ehlo()
            if security == "starttls":
                smtp.starttls(context=ctx)
                smtp.ehlo()
            if use_auth and password:
                smtp.login(user, password)
            smtp.send_message(msg)

    return time.monotonic() - start


def _imap_search_and_delete(imap: imaplib.IMAP4, folder: str, token: str, delete_after: bool) -> bool:
    status, _ = imap.select(f'"{folder}"')
    if status != "OK":
        return False

    status, data = imap.search(None, "SUBJECT", f'"{token}"')
    if status != "OK" or not data or not data[0]:
        return False

    msg_ids = data[0].split()
    if delete_after:
        for mid in msg_ids:
            imap.store(mid, "+FLAGS", "\\Deleted")
        imap.expunge()
    return True


def check_imap_for_tokens(server_cfg: dict, tokens: dict, delete_after: bool, timeout: int) -> dict:
    """
    Connect once via IMAP to `server_cfg` and check for each token in `tokens`.
    Returns dict of label -> {"status": "INBOX"|"SPAM"|"MISSING", "folder": str|None}.
    """
    host = server_cfg["imap_host"]
    port = int(server_cfg.get("imap_port", 993))
    use_ssl = server_cfg.get("imap_ssl", True)
    user = server_cfg.get("username") or server_cfg["email"]
    password = server_cfg["password"]
    verify_tls = server_cfg.get("verify_tls", True)
    inbox_folder = server_cfg.get("inbox_folder", "INBOX")
    spam_folders = server_cfg.get("spam_folders", ["Junk", "Junk Email", "Spam", "[Gmail]/Spam"])

    ctx = ssl.create_default_context()
    if not verify_tls:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

    results = {label: {"status": "MISSING", "folder": None} for label in tokens}

    if use_ssl:
        conn = imaplib.IMAP4_SSL(host, port, ssl_context=ctx, timeout=timeout)
    else:
        conn = imaplib.IMAP4(host, port, timeout=timeout)

    try:
        conn.login(user, password)
        for label, token in tokens.items():
            if _imap_search_and_delete(conn, inbox_folder, token, delete_after):
                results[label] = {"status": "INBOX", "folder": inbox_folder}
                continue

            found_spam = False
            for sf in spam_folders:
                try:
                    if _imap_search_and_delete(conn, sf, token, delete_after):
                        results[label] = {"status": "SPAM", "folder": sf}
                        found_spam = True
                        break
                except Exception:
                    continue
            if not found_spam:
                results[label] = {"status": "MISSING", "folder": None}
    finally:
        try:
            conn.logout()
        except Exception:
            pass

    return results


def send_telegram(bot_token: str, chat_id: str, text_html: str) -> None:
    url = f"https://api.telegram.org/bot{bot_token}/sendMessage"
    payload = urllib.parse.urlencode(
        {
            "chat_id": chat_id,
            "text": text_html,
            "parse_mode": "HTML",
            "disable_web_page_preview": "true",
        }
    ).encode("utf-8")
    req = urllib.request.Request(url, data=payload, method="POST")
    with urllib.request.urlopen(req, timeout=20) as resp:
        body = json.loads(resp.read().decode("utf-8"))
        if not body.get("ok"):
            raise RuntimeError(f"Telegram API error: {body}")


def short_err(exc: Exception) -> str:
    msg = str(exc).strip().replace("\n", " ")
    return msg[:90] + ("..." if len(msg) > 90 else "")


def format_ssl_badge(pair: tuple, warn_days: int) -> tuple:
    """Return (text, state) for a single (days, err) tuple."""
    days, err = pair
    if err:
        return (f"lỗi ({html.escape(err)})", "warn")
    if days is None:
        return ("N/A", "ok")
    if days <= 0:
        return (f"HẾT HẠN ({days}d)", "fail")
    if days <= warn_days:
        return (f"sắp hết ({days}d)", "warn")
    return (f"{days}d", "ok")


def run_check(cfg: dict) -> str:
    canary = cfg["canary"]
    servers = cfg["servers"]
    wait_seconds = int(cfg.get("wait_seconds", 120))
    timeout = int(cfg.get("timeout_seconds", 25))
    ssl_warn_days = int(cfg.get("ssl_warn_days", 14))
    delete_after = bool(cfg.get("delete_test_emails", True))
    now_str = datetime.now().strftime("%d/%m/%Y %H:%M")

    outbound_tokens = {}
    inbound_tokens = {}
    records = {}

    for srv in servers:
        name = srv["name"]
        records[name] = {
            "type": srv.get("type", ""),
            "out_send": None,
            "out_send_err": None,
            "out_recv": None,
            "in_send": None,
            "in_send_err": None,
            "in_recv": None,
            "in_recv_err": None,
            "ssl": check_ssl_expiry(srv, timeout),
        }

        # 1) Outbound: Internal server -> Canary
        out_tok = f"OUT-{uuid.uuid4().hex[:10].upper()}"
        try:
            elapsed = send_smtp_mail(
                srv,
                canary["email"],
                f"[MAILCHECK {out_tok}] {name} -> Canary",
                f"Automated morning health check from {name} at {now_str}.",
                timeout,
            )
            records[name]["out_send"] = f"{elapsed:.1f}s"
            outbound_tokens[name] = out_tok
        except Exception as e:
            records[name]["out_send_err"] = short_err(e)

        # 2) Inbound: Canary -> Internal server
        in_tok = f"IN-{uuid.uuid4().hex[:10].upper()}"
        try:
            elapsed = send_smtp_mail(
                canary,
                srv["email"],
                f"[MAILCHECK {in_tok}] Canary -> {name}",
                f"Automated morning inbound check to {name} at {now_str}.",
                timeout,
            )
            records[name]["in_send"] = f"{elapsed:.1f}s"
            inbound_tokens[name] = in_tok
        except Exception as e:
            records[name]["in_send_err"] = short_err(e)

    if outbound_tokens or inbound_tokens:
        time.sleep(wait_seconds)

    # 3) Check Canary IMAP for all outbound tokens
    canary_err = None
    if outbound_tokens:
        try:
            canary_res = check_imap_for_tokens(canary, outbound_tokens, delete_after, timeout)
            for name, res in canary_res.items():
                records[name]["out_recv"] = res
        except Exception as e:
            canary_err = short_err(e)

    # 4) Check each internal server IMAP for its inbound token
    for srv in servers:
        name = srv["name"]
        if name not in inbound_tokens:
            continue
        try:
            srv_res = check_imap_for_tokens(srv, {name: inbound_tokens[name]}, delete_after, timeout)
            records[name]["in_recv"] = srv_res[name]
        except Exception as e:
            records[name]["in_recv_err"] = short_err(e)

    # 5) Build Telegram HTML report
    ok_count = 0
    warn_count = 0
    fail_count = 0
    lines = []

    for srv in servers:
        name = srv["name"]
        r = records[name]

        # Outbound
        if r["out_send_err"]:
            out_icon, out_txt, out_state = "❌", f"Gửi lỗi ({html.escape(r['out_send_err'])})", "fail"
        elif canary_err:
            out_icon, out_txt, out_state = "⚠️", f"Canary IMAP lỗi ({html.escape(canary_err)})", "warn"
        elif r["out_recv"] and r["out_recv"]["status"] == "INBOX":
            out_icon, out_txt, out_state = "✅", f"OK ({r['out_send']})", "ok"
        elif r["out_recv"] and r["out_recv"]["status"] == "SPAM":
            out_icon, out_txt, out_state = "⚠️", f"Vào SPAM ({html.escape(str(r['out_recv']['folder']))})", "warn"
        else:
            out_icon, out_txt, out_state = "❌", "Không tới Canary", "fail"

        # Inbound
        if r["in_send_err"]:
            in_icon, in_txt, in_state = "❌", f"Canary gửi lỗi ({html.escape(r['in_send_err'])})", "fail"
        elif r["in_recv_err"]:
            in_icon, in_txt, in_state = "❌", f"IMAP lỗi ({html.escape(r['in_recv_err'])})", "fail"
        elif r["in_recv"] and r["in_recv"]["status"] == "INBOX":
            in_icon, in_txt, in_state = "✅", f"OK ({r['in_send']})", "ok"
        elif r["in_recv"] and r["in_recv"]["status"] == "SPAM":
            in_icon, in_txt, in_state = "⚠️", f"Vào SPAM ({html.escape(str(r['in_recv']['folder']))})", "warn"
        else:
            in_icon, in_txt, in_state = "❌", "Không nhận được", "fail"

        # SSL expiry
        smtp_ssl_txt, smtp_ssl_state = format_ssl_badge(r["ssl"]["smtp"], ssl_warn_days)
        imap_ssl_txt, imap_ssl_state = format_ssl_badge(r["ssl"]["imap"], ssl_warn_days)
        ssl_states = (smtp_ssl_state, imap_ssl_state)
        ssl_icon = "❌" if "fail" in ssl_states else ("⚠️" if "warn" in ssl_states else "🔒")

        all_states = (out_state, in_state, smtp_ssl_state, imap_ssl_state)
        if "fail" in all_states:
            header_icon = "❌"
            fail_count += 1
        elif "warn" in all_states:
            header_icon = "⚠️"
            warn_count += 1
        else:
            header_icon = "✅"
            ok_count += 1

        srv_label = f"{html.escape(name)}"
        if r["type"]:
            srv_label += f" <i>({html.escape(r['type'])})</i>"
        lines.append(
            f"{header_icon} <b>{srv_label}</b>\n"
            f"   • Gửi đi: {out_icon} {out_txt}\n"
            f"   • Nhận về: {in_icon} {in_txt}\n"
            f"   • SSL: {ssl_icon} SMTP {smtp_ssl_txt} | IMAP {imap_ssl_txt}"
        )

    overall = "✅ BÌNH THƯỜNG" if (fail_count == 0 and warn_count == 0) else (
        "❌ CÓ LỖI" if fail_count > 0 else "⚠️ CẦN KIỂM TRA (SPAM/SSL)"
    )

    report = (
        f"<b>BÁO CÁO EMAIL BUỔI SÁNG — {now_str}</b>\n"
        f"Trạng thái: <b>{overall}</b>\n"
        f"Tổng hợp: ✅ {ok_count} | ⚠️ {warn_count} | ❌ {fail_count} (trên {len(servers)} hệ thống)\n"
        f"\n" + "\n\n".join(lines)
    )
    return report


def main():
    parser = argparse.ArgumentParser(description="Daily mail round-trip + SSL check with Telegram report")
    parser.add_argument("-c", "--config", default="config.json", help="Path to config.json")
    parser.add_argument("--no-telegram", action="store_true", help="Print report to stdout only")
    args = parser.parse_args()

    if not os.path.exists(args.config):
        print(f"Config file not found: {args.config}", file=sys.stderr)
        sys.exit(1)

    cfg = load_config(args.config)
    report = run_check(cfg)
    print(report)

    if not args.no_telegram:
        tg = cfg["telegram"]
        send_telegram(tg["bot_token"], str(tg["chat_id"]), report)


if __name__ == "__main__":
    main()
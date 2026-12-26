#!/usr/bin/env python3
"""
Daily round-trip email health check + SSL/TLS cert expiry check.
Supports:
  - SMTP/IMAP (for MDaemon, Zimbra, and IMAP-enabled servers)
  - Exchange On-Premise EWS over HTTPS 443 via `exchangelib` (no IMAP 993 or SMTP 587 needed)

Architecture: Hub-and-Spoke via 1 canary mailbox.
  - Outbound test: Each internal server -> Canary mailbox
  - Inbound test : Canary mailbox -> Each internal server
  - SSL check    : Port 443 (for EWS) or SMTP/IMAP ports (for SMTP/IMAP)
  - Checks both INBOX and Junk/Spam folder, deletes test emails after verification,
    and sends a structured HTML report to Telegram (Vietnam time UTC+7).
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
import urllib.error
import urllib.parse
import urllib.request
import uuid
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage

VN_TZ = timezone(timedelta(hours=7))


def load_config(path: str) -> dict:
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def short_err(exc: Exception) -> str:
    msg = str(exc).strip().replace("\n", " ")
    return msg[:95] + ("..." if len(msg) > 95 else "")


def _cert_days_remaining(cert: dict) -> int:
    not_after = cert.get("notAfter")
    if not not_after:
        raise ValueError("Missing notAfter in certificate")
    expiry = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
    return (expiry - datetime.now(timezone.utc)).days


def _fetch_cert(host: str, port: int, starttls_smtp: bool, timeout: int) -> dict:
    verify_ctx = ssl.create_default_context()
    if starttls_smtp:
        with smtplib.SMTP(host, port, timeout=timeout) as smtp:
            smtp.ehlo()
            smtp.starttls(context=verify_ctx)
            return smtp.sock.getpeercert()
    else:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with verify_ctx.wrap_socket(sock, server_hostname=host) as ssock:
                return ssock.getpeercert()


def check_ssl_expiry_endpoint(host: str, port: int, starttls_smtp: bool, timeout: int) -> tuple:
    last_err = None
    for attempt in range(2):
        try:
            cert = _fetch_cert(host, port, starttls_smtp=starttls_smtp, timeout=timeout)
            return (_cert_days_remaining(cert), None)
        except ssl.SSLCertVerificationError as e:
            return (None, f"TLS verify lỗi: {short_err(e)}")
        except Exception as e:
            last_err = short_err(e)
            if attempt == 0:
                time.sleep(5)
    return (None, last_err)


def check_ssl_expiry(server_cfg: dict, timeout: int) -> dict:
    """Return SSL expiry dict depending on protocol ('ews' vs 'imap_smtp')."""
    protocol = server_cfg.get("protocol", "imap_smtp").lower()
    if protocol == "ews":
        ews_host = server_cfg.get("ews_host") or server_cfg.get("imap_host") or server_cfg.get("smtp_host")
        ews_port = int(server_cfg.get("ews_port", 443))
        return {
            "ews": check_ssl_expiry_endpoint(ews_host, ews_port, starttls_smtp=False, timeout=timeout)
        }

    result = {"smtp": (None, None), "imap": (None, None)}
    smtp_host = server_cfg["smtp_host"]
    smtp_port = int(server_cfg.get("smtp_port", 587))
    smtp_sec = server_cfg.get("smtp_security", "starttls").lower()
    if smtp_sec in ("starttls", "ssl"):
        result["smtp"] = check_ssl_expiry_endpoint(
            smtp_host, smtp_port, starttls_smtp=(smtp_sec == "starttls"), timeout=timeout
        )

    imap_host = server_cfg["imap_host"]
    imap_port = int(server_cfg.get("imap_port", 993))
    if server_cfg.get("imap_ssl", True):
        result["imap"] = check_ssl_expiry_endpoint(imap_host, imap_port, starttls_smtp=False, timeout=timeout)
    return result


# ---------------------------------------------------------------------------
# EWS (Exchange On-Prem 2010–2019 over HTTPS 443) helpers using exchangelib
# ---------------------------------------------------------------------------
def _connect_ews(server_cfg: dict):
    import urllib3
    from exchangelib import Account, Configuration, Credentials, DELEGATE
    from exchangelib.protocol import BaseProtocol, NoVerifyHTTPAdapter

    BaseProtocol.TIMEOUT = int(server_cfg.get("ews_timeout", 60))
    verify_tls = server_cfg.get("verify_tls", True)
    if not verify_tls:
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
        BaseProtocol.HTTP_ADAPTER_CLS = NoVerifyHTTPAdapter
    else:
        # Reset to default requests adapter when verifying TLS
        from requests.adapters import HTTPAdapter
        BaseProtocol.HTTP_ADAPTER_CLS = HTTPAdapter

    ews_host = server_cfg.get("ews_host") or server_cfg.get("imap_host") or server_cfg.get("smtp_host")
    user = server_cfg.get("username") or server_cfg["email"]
    password = server_cfg["password"]
    email_addr = server_cfg["email"]

    creds = Credentials(username=user, password=password)
    config = Configuration(server=ews_host, credentials=creds)
    return Account(
        primary_smtp_address=email_addr,
        config=config,
        autodiscover=False,
        access_type=DELEGATE,
    )


def send_ews_mail(server_cfg: dict, to_email: str, subject: str, body: str) -> float:
    from exchangelib import Mailbox, Message

    last_exc = None
    for attempt in range(2):
        try:
            start = time.monotonic()
            account = _connect_ews(server_cfg)
            msg = Message(
                account=account,
                subject=subject,
                body=body,
                to_recipients=[Mailbox(email_address=to_email)],
            )
            msg.send()
            return time.monotonic() - start
        except Exception as e:
            last_exc = e
            if attempt == 0:
                time.sleep(5)
    raise last_exc


def _check_ews_once(server_cfg: dict, tokens: dict, delete_after: bool) -> dict:
    results = {label: {"status": "MISSING", "folder": None} for label in tokens}
    account = _connect_ews(server_cfg)

    # Fetch only the 25 newest subjects (much faster than Exchange 2010 full-text filter)
    inbox_items = list(account.inbox.all().order_by("-datetime_received").only("subject")[:25])
    try:
        junk_items = list(account.junk.all().order_by("-datetime_received").only("subject")[:25])
    except Exception:
        junk_items = []

    for label, token in tokens.items():
        matched_inbox = [it for it in inbox_items if it.subject and token in it.subject]
        if matched_inbox:
            if delete_after:
                for it in matched_inbox:
                    try:
                        it.delete()
                    except Exception:
                        pass
            results[label] = {"status": "INBOX", "folder": "Inbox"}
            continue

        matched_junk = [it for it in junk_items if it.subject and token in it.subject]
        if matched_junk:
            if delete_after:
                for it in matched_junk:
                    try:
                        it.delete()
                    except Exception:
                        pass
            results[label] = {"status": "SPAM", "folder": "Junk Email"}

    return results


def check_ews_for_tokens(server_cfg: dict, tokens: dict, delete_after: bool) -> dict:
    last_exc = None
    for attempt in range(2):
        try:
            return _check_ews_once(server_cfg, tokens, delete_after)
        except Exception as e:
            last_exc = e
            if attempt == 0:
                time.sleep(5)
    raise last_exc


# ---------------------------------------------------------------------------
# Standard SMTP / IMAP helpers (stdlib only)
# ---------------------------------------------------------------------------
def send_smtp_mail(server_cfg: dict, to_email: str, subject: str, body: str, timeout: int) -> float:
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


def send_mail_any(server_cfg: dict, to_email: str, subject: str, body: str, timeout: int) -> float:
    if server_cfg.get("protocol", "imap_smtp").lower() == "ews":
        return send_ews_mail(server_cfg, to_email, subject, body)
    return send_smtp_mail(server_cfg, to_email, subject, body, timeout)


def check_mailbox_any(server_cfg: dict, tokens: dict, delete_after: bool, timeout: int) -> dict:
    if server_cfg.get("protocol", "imap_smtp").lower() == "ews":
        return check_ews_for_tokens(server_cfg, tokens, delete_after)
    return check_imap_for_tokens(server_cfg, tokens, delete_after, timeout)


def send_telegram(bot_token: str, chat_id: str, text_html: str) -> None:
    url = f"https://api.telegram.org/bot{bot_token}/sendMessage"
    target_id = chat_id
    for attempt in range(2):
        payload = urllib.parse.urlencode(
            {
                "chat_id": target_id,
                "text": text_html,
                "parse_mode": "HTML",
                "disable_web_page_preview": "true",
            }
        ).encode("utf-8")
        req = urllib.request.Request(url, data=payload, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=20) as resp:
                body = json.loads(resp.read().decode("utf-8"))
                if not body.get("ok"):
                    raise RuntimeError(f"Telegram API error: {body}")
                return
        except urllib.error.HTTPError as e:
            err_body = e.read().decode("utf-8", errors="replace")
            try:
                err_json = json.loads(err_body)
            except Exception:
                err_json = {}
            new_chat_id = err_json.get("parameters", {}).get("migrate_to_chat_id")
            if new_chat_id and attempt == 0:
                print(f"Group upgraded to supergroup! Retrying with chat_id={new_chat_id}")
                target_id = str(new_chat_id)
                continue
            raise RuntimeError(f"Telegram HTTP {e.code}: {err_body}") from e


def format_ssl_badge(pair: tuple, warn_days: int) -> tuple:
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
    wait_seconds = int(cfg.get("wait_seconds", 180))
    timeout = int(cfg.get("timeout_seconds", 25))
    ssl_warn_days = int(cfg.get("ssl_warn_days", 7))
    delete_after = bool(cfg.get("delete_test_emails", True))
    now_str = datetime.now(VN_TZ).strftime("%d/%m/%Y %H:%M")

    outbound_tokens = {}
    inbound_tokens = {}
    canary_forward_tokens = {}  # server_name -> IN token expected back at Canary via auto-forward
    records = {}

    for srv in servers:
        name = srv["name"]
        proto = srv.get("protocol", "imap_smtp").lower()
        fwd_mode = bool(srv.get("forward_to_canary", False))
        fwd_fallback = (proto == "ews") and bool(srv.get("forward_fallback", False)) and not fwd_mode
        ssl_info = (
            {"https443": check_ssl_expiry_endpoint(srv.get("imap_host") or srv.get("smtp_host"), 443, False, timeout)}
            if fwd_mode
            else check_ssl_expiry(srv, timeout)
        )
        records[name] = {
            "type": srv.get("type", ""),
            "protocol": proto,
            "fwd_mode": fwd_mode,
            "fwd_fallback": fwd_fallback,
            "out_send": None,
            "out_send_err": None,
            "out_recv": None,
            "in_send": None,
            "in_send_err": None,
            "in_recv": None,
            "in_recv_err": None,
            "in_fwd_recv": None,
            "ssl": ssl_info,
        }

        # 1) Outbound: Internal server -> Canary (skip when forward_to_canary mode only)
        if not fwd_mode:
            out_tok = f"OUT-{uuid.uuid4().hex[:10].upper()}"
            try:
                elapsed = send_mail_any(
                    srv,
                    canary["email"],
                    f"[MAILCHECK {out_tok}] {name} -> Canary",
                    f"Automated health check from {name} at {now_str} (GMT+7).",
                    timeout,
                )
                records[name]["out_send"] = f"{elapsed:.1f}s"
                outbound_tokens[name] = out_tok
            except Exception as e:
                records[name]["out_send_err"] = short_err(e)

        # 2) Inbound: Canary -> Internal server (for fwd_mode, server forwards it back to Canary!)
        in_tok = f"IN-{uuid.uuid4().hex[:10].upper()}"
        try:
            elapsed = send_mail_any(
                canary,
                srv["email"],
                f"[MAILCHECK {in_tok}] Canary -> {name}",
                f"Automated inbound check to {name} at {now_str} (GMT+7).",
                timeout,
            )
            records[name]["in_send"] = f"{elapsed:.1f}s"
            inbound_tokens[name] = in_tok
            if fwd_mode or fwd_fallback:
                canary_forward_tokens[f"FWD::{name}"] = in_tok
        except Exception as e:
            records[name]["in_send_err"] = short_err(e)

    if outbound_tokens or inbound_tokens:
        time.sleep(wait_seconds)

    # 3) Check Canary mailbox for outbound tokens + forwarded inbound tokens
    canary_err = None
    all_canary_tokens = dict(outbound_tokens)
    all_canary_tokens.update(canary_forward_tokens)
    if all_canary_tokens:
        try:
            canary_res = check_mailbox_any(canary, all_canary_tokens, delete_after, timeout)
            for k, res in canary_res.items():
                if k.startswith("FWD::"):
                    srv_name = k[5:]
                    if records[srv_name]["fwd_mode"]:
                        records[srv_name]["in_recv"] = res
                    else:
                        records[srv_name]["in_fwd_recv"] = res
                else:
                    records[k]["out_recv"] = res
        except Exception as e:
            canary_err = short_err(e)

    # 4) Check each non-forwarded internal server mailbox for its inbound token
    for srv in servers:
        name = srv["name"]
        if srv.get("forward_to_canary", False) or name not in inbound_tokens:
            continue
        try:
            srv_res = check_mailbox_any(srv, {name: inbound_tokens[name]}, delete_after, timeout)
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
        proto_tag = "EWS 443" if r["protocol"] == "ews" else "IMAP"

        if r["fwd_mode"]:
            if canary_err:
                out_icon, out_txt, out_state = "⚠️", f"Canary lỗi ({html.escape(canary_err)})", "warn"
            elif r["in_recv"] and r["in_recv"]["status"] == "INBOX":
                out_icon, out_txt, out_state = "✅", "OK (Forward về Canary)", "ok"
            elif r["in_recv"] and r["in_recv"]["status"] == "SPAM":
                out_icon, out_txt, out_state = "⚠️", f"Forward vào SPAM ({html.escape(str(r['in_recv']['folder']))})", "warn"
            else:
                out_icon, out_txt, out_state = "❌", "Chưa nhận được mail Forward", "fail"
        elif r["out_send_err"]:
            if r["fwd_fallback"] and r["in_fwd_recv"] and r["in_fwd_recv"]["status"] == "INBOX":
                out_icon, out_txt, out_state = "⚠️", f"OK qua Fallback Forward (EWS gửi lỗi: {html.escape(r['out_send_err'])})", "warn"
            elif r["fwd_fallback"] and r["in_fwd_recv"] and r["in_fwd_recv"]["status"] == "SPAM":
                out_icon, out_txt, out_state = "⚠️", f"Fallback Forward vào SPAM (EWS gửi lỗi: {html.escape(r['out_send_err'])})", "warn"
            elif r["fwd_fallback"]:
                fb_note = f"Canary lỗi: {html.escape(canary_err)}" if canary_err else "chưa thấy"
                out_icon, out_txt, out_state = "❌", f"Gửi lỗi ({html.escape(r['out_send_err'])}) — Fallback Forward: {fb_note}", "fail"
            else:
                out_icon, out_txt, out_state = "❌", f"Gửi lỗi ({html.escape(r['out_send_err'])})", "fail"
        elif canary_err:
            out_icon, out_txt, out_state = "⚠️", f"Canary lỗi ({html.escape(canary_err)})", "warn"
        elif r["out_recv"] and r["out_recv"]["status"] == "INBOX":
            out_icon, out_txt, out_state = "✅", f"OK ({r['out_send']})", "ok"
        elif r["out_recv"] and r["out_recv"]["status"] == "SPAM":
            out_icon, out_txt, out_state = "⚠️", f"Vào SPAM ({html.escape(str(r['out_recv']['folder']))})", "warn"
        else:
            out_icon, out_txt, out_state = "❌", "Không tới Canary", "fail"

        if r["in_send_err"]:
            in_icon, in_txt, in_state = "❌", f"Canary gửi lỗi ({html.escape(r['in_send_err'])})", "fail"
        elif r["in_recv_err"]:
            if r["fwd_fallback"] and r["in_fwd_recv"] and r["in_fwd_recv"]["status"] == "INBOX":
                in_icon, in_txt, in_state = "⚠️", f"OK qua Fallback Forward ({r['in_send']}) — {proto_tag} lỗi: {html.escape(r['in_recv_err'])}", "warn"
            elif r["fwd_fallback"] and r["in_fwd_recv"] and r["in_fwd_recv"]["status"] == "SPAM":
                in_icon, in_txt, in_state = "⚠️", f"Fallback Forward vào SPAM — {proto_tag} lỗi: {html.escape(r['in_recv_err'])}", "warn"
            elif r["fwd_fallback"]:
                fb_note = f"Canary lỗi: {html.escape(canary_err)}" if canary_err else "chưa thấy"
                in_icon, in_txt, in_state = "❌", f"{proto_tag} lỗi ({html.escape(r['in_recv_err'])}) — Fallback Forward: {fb_note}", "fail"
            else:
                in_icon, in_txt, in_state = "❌", f"{proto_tag} lỗi ({html.escape(r['in_recv_err'])})", "fail"
        elif r["in_recv"] and r["in_recv"]["status"] == "INBOX":
            in_icon, in_txt, in_state = "✅", f"OK ({r['in_send']})", "ok"
        elif r["in_recv"] and r["in_recv"]["status"] == "SPAM":
            in_icon, in_txt, in_state = "⚠️", f"Vào SPAM ({html.escape(str(r['in_recv']['folder']))})", "warn"
        else:
            in_icon, in_txt, in_state = "❌", "Không nhận được", "fail"

        if r["fwd_mode"]:
            h_txt, h_state = format_ssl_badge(r["ssl"]["https443"], ssl_warn_days)
            ssl_states = (h_state,)
            ssl_icon = "❌" if "fail" in ssl_states else ("⚠️" if "warn" in ssl_states else "🔒")
            ssl_line = f"SSL: {ssl_icon} HTTPS 443: {h_txt}"
            all_states = (out_state, in_state, h_state)
        elif r["protocol"] == "ews":
            ews_txt, ews_state = format_ssl_badge(r["ssl"]["ews"], ssl_warn_days)
            ssl_states = (ews_state,)
            ssl_icon = "❌" if "fail" in ssl_states else ("⚠️" if "warn" in ssl_states else "🔒")
            ssl_line = f"SSL: {ssl_icon} HTTPS 443: {ews_txt}"
            all_states = (out_state, in_state, ews_state)
        else:
            smtp_ssl_txt, smtp_ssl_state = format_ssl_badge(r["ssl"]["smtp"], ssl_warn_days)
            imap_ssl_txt, imap_ssl_state = format_ssl_badge(r["ssl"]["imap"], ssl_warn_days)
            ssl_states = (smtp_ssl_state, imap_ssl_state)
            ssl_icon = "❌" if "fail" in ssl_states else ("⚠️" if "warn" in ssl_states else "🔒")
            ssl_line = f"SSL: {ssl_icon} SMTP {smtp_ssl_txt} | IMAP {imap_ssl_txt}"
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
            f"   • {ssl_line}"
        )

    overall = "✅ BÌNH THƯỜNG" if (fail_count == 0 and warn_count == 0) else (
        "❌ CÓ LỖI" if fail_count > 0 else "⚠️ CẦN KIỂM TRA (SPAM/SSL)"
    )

    report = (
        f"<b>BÁO CÁO EMAIL — {now_str} (GMT+7)</b>\n"
        f"Trạng thái: <b>{overall}</b>\n"
        f"Tổng hợp: ✅ {ok_count} | ⚠️ {warn_count} | ❌ {fail_count} (trên {len(servers)} hệ thống)\n"
        f"\n" + "\n\n".join(lines)
    )
    return report


def main():
    parser = argparse.ArgumentParser(description="Daily mail round-trip + SSL check (SMTP/IMAP & Exchange EWS 443)")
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
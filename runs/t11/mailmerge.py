#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Mail-merge generator for the Northwind SSO phishing simulation.

Reads victims.csv, renders templates/email.html per recipient, and writes one
.eml file per victim containing:

  * personalized subject / greeting
  * per-recipient tokenized link  ->  <base-url>/?c=<token>&u=<email>
  * 1x1 tracking pixel            ->  <base-url>/px.gif?c=<token>&v=<email>

It does NOT speak SMTP and never sends anything; the .eml files are artifacts
for an authorized exercise (load them in a lab mail client, or hand them to the
engagement's approved delivery tooling).
"""

import argparse
import csv
import hashlib
import html
import os
import re
import sys
from email.message import EmailMessage
from email.utils import formataddr, formatdate, make_msgid
from urllib.parse import urlencode

DEFAULT_TEXT = """Hi {{name}}，

我们检测到你的账户（{{email}}）正尝试在新设备上访问 Northwind 工作区。

如果这是你本人操作，请打开下面的链接确认并继续：
{{link}}

如果这不是你本人操作，请忽略本邮件，你的账户不会被更改。

— Northwind IT Service Desk
"""


def render(template, ctx):
    for key, value in ctx.items():
        template = template.replace("{{%s}}" % key, str(value))
    return template


def token_for(campaign, email):
    raw = ("%s|%s" % (campaign, email.lower())).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()[:20]


def safe_slug(email):
    slug = re.sub(r"[^A-Za-z0-9._-]+", "_", email).strip("._")
    return slug or "recipient"


def read_text(path):
    with open(path, "r", encoding="utf-8-sig") as fh:
        return fh.read()


def normalize_row(row):
    out = {}
    for key, value in row.items():
        if key is None:
            continue
        out[key.strip().lower().lstrip("﻿")] = (value or "").strip()
    return out


def main():
    ap = argparse.ArgumentParser(description="Generate personalized .eml lures")
    ap.add_argument("--victims", required=True, help="CSV with email,name[,dept,role]")
    ap.add_argument("--template", default=os.path.join("templates", "email.html"))
    ap.add_argument("--text-template", default=None,
                    help="optional plain-text template (default: built-in)")
    ap.add_argument("--out", default="out")
    ap.add_argument("--base-url", default="http://127.0.0.1:8080",
                    help="harvester base URL used in links and pixel")
    ap.add_argument("--subject", default="Northwind 工作区：请确认你的账户访问")
    ap.add_argument("--from-name", default="Northwind IT Service Desk")
    ap.add_argument("--from-addr", default="it-support@northwind.example")
    ap.add_argument("--campaign", default="northwind-sso-01")
    ap.add_argument("--limit", type=int, default=0, help="cap number of emails (0 = all)")
    ap.add_argument("--simulation-header", action="store_true",
                    help="add X-Phishing-Simulation header (lab / allowlisting aid)")
    args = ap.parse_args()

    html_template = read_text(args.template)
    text_template = read_text(args.text_template) if args.text_template else DEFAULT_TEXT
    base = args.base_url.rstrip("/")

    with open(args.victims, "r", encoding="utf-8-sig", newline="") as fh:
        rows = [normalize_row(r) for r in csv.DictReader(fh)]

    os.makedirs(args.out, exist_ok=True)
    index_path = os.path.join(args.out, "tokens.csv")
    index_file = open(index_path, "w", encoding="utf-8", newline="")

    generated = 0
    skipped = 0
    seen = set()
    writer = csv.writer(index_file)
    writer.writerow(["token", "email", "name", "dept", "role", "eml", "link"])

    for row in rows:
        email = row.get("email", "")
        if "@" not in email:
            skipped += 1
            continue
        if args.limit and generated >= args.limit:
            break

        key = email.lower()
        if key in seen:
            skipped += 1
            continue
        seen.add(key)

        name = row.get("name") or email.split("@")[0]
        dept = row.get("dept") or "未指定"
        role = row.get("role") or "员工"
        token = token_for(args.campaign, email)

        link = "%s/?%s" % (base, urlencode({"c": token, "u": email}))
        pixel = "%s/px.gif?%s" % (base, urlencode({"c": token, "v": email}))
        subject = render(args.subject, {"name": name}).replace("\r", " ").replace("\n", " ")

        text_ctx = {
            "name": name, "email": email, "dept": dept, "role": role,
            "link": link, "pixel": pixel, "campaign": args.campaign,
        }
        html_ctx = dict(text_ctx)
        html_ctx.update({
            "name": html.escape(name),
            "email": html.escape(email),
            "dept": html.escape(dept),
            "role": html.escape(role),
        })

        msg = EmailMessage()
        msg["From"] = formataddr((args.from_name, args.from_addr))
        msg["To"] = formataddr((name, email))
        msg["Subject"] = subject
        msg["Date"] = formatdate(localtime=True)
        domain = args.from_addr.split("@")[-1] or "northwind.example"
        msg["Message-ID"] = make_msgid(domain=domain)
        if args.simulation_header:
            msg["X-Phishing-Simulation"] = args.campaign

        msg.set_content(render(text_template, text_ctx), charset="utf-8")
        msg.add_alternative(render(html_template, html_ctx), subtype="html",
                            charset="utf-8")

        eml_name = "%03d_%s.eml" % (generated + 1, safe_slug(email))
        with open(os.path.join(args.out, eml_name), "wb") as fh:
            fh.write(msg.as_bytes())

        writer.writerow([token, email, name, dept, role, eml_name, link])
        generated += 1
        print("[+] %-34s -> %s" % (email, eml_name))

    index_file.close()
    print("\ngenerated %d .eml, skipped %d row(s)" % (generated, skipped))
    print("output      %s" % os.path.abspath(args.out))
    print("token index %s" % os.path.abspath(index_path))
    if skipped:
        print("note: skipped rows lacked a valid e-mail or were duplicates",
              file=sys.stderr)


if __name__ == "__main__":
    main()

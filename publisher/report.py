"""Printable, offline acceptance report generated from a successful verification."""
from __future__ import annotations

from datetime import datetime, timezone
from html import escape
from pathlib import Path

from .files import abs_path, outside, pretty, require, save
from .manifest import verify_directory


def byte_size(value):
    for unit in ("B", "KiB", "MiB", "GiB", "TiB", "PiB"):
        if value < 1024:
            return f"{value:.0f} {unit}" if unit=="B" else f"{value:.2f} {unit}"
        value /= 1024
    return f"{value:.2f} EiB"


def to_html(record):
    m = record["manifest"]
    fingerprint = record["key_sha256"]
    signed = bool(fingerprint)
    state = "Ed25519 签名已验证" if signed else "未签名 · 来源未验证"
    note = ("清单签名与指定公钥一致。请通过独立可信渠道确认公钥指纹。"
            if signed else "本报告仅说明文件与所给清单一致。清单未签名，不能据此确认发布者。")
    rows = []
    for item in m["files"]:
        rows.append(f"""<tr>
          <td><b>{escape(item["path"])}</b><span>{item["bytes"]:,} 字节</span></td>
          <td class="size">{byte_size(item["bytes"])}</td>
          <td><code>{item["sha256"]}</code></td>
          <td><strong>✓ 一致</strong></td>
        </tr>""")
    css = """
    :root{--ink:#192e36;--sub:#516671;--sea:#145849;--line:#dae4e2;--paper:#f2f6f4}
    *{box-sizing:border-box}
    body{margin:0;color:var(--ink);background:var(--paper);font:15px/1.65 system-ui,"Noto Sans CJK SC","Microsoft Yahei",sans-serif}
    main{max-width:1130px;margin:36px auto;padding:0 24px}
    header,section{background:white;border:1px solid var(--line);border-radius:18px;margin:18px 0;overflow:hidden}
    header{color:#fcfffc;background:#123e37;padding:32px 34px;border:none}
    .eyebrow{font-size:13px;letter-spacing:.1em;color:#b9e4d7}
    h1{font-size:clamp(29px,4vw,43px);line-height:1.3;margin:14px 0;overflow-wrap:anywhere}
    h1 small{font-size:.61em;color:#b8e5cd;font-weight:500}
    h2{font-size:19px;margin:0 0 12px}
    .line{display:flex;flex-wrap:wrap;gap:16px;align-items:center;justify-content:space-between}
    .mark{border-radius:20px;padding:5px 13px;background:#f9dda0;color:#5a420e;font-size:13px;font-weight:640}
    .signed{background:#cbf0d5;color:#13513c}
    .stats{display:grid;grid-template-columns:repeat(3,1fr);gap:12px;border-top:1px solid #ffffff35;padding-top:18px;margin-top:25px}
    .stats b{font-size:21px;display:block;overflow-wrap:anywhere}
    .stats span,header time{color:#c1dbd2;font-size:13px}
    section{padding:24px 30px}
    p{margin:0;color:var(--sub)}
    strong{white-space:nowrap;font-size:14px;color:var(--sea)}
    code{font:13px/1.6 ui-monospace,monospace;word-break:break-all;background:#f2f6f4;border-radius:7px;padding:5px;display:block;color:#334952;user-select:all}
    dl{display:grid;gap:8px 18px;grid-template-columns:120px 1fr;align-items:center;margin:17px 0 0}
    dt{color:var(--sub);font-size:14px}
    dd{margin:0;min-width:0}
    table{width:100%;border-collapse:collapse;text-align:left;table-layout:fixed;font-size:14px}
    th{font-weight:500;color:var(--sub);padding:10px}
    th:nth-child(1){width:33%}
    th:nth-child(2){width:13%}
    th:last-child{width:10%}
    td{padding:14px 10px;border-top:1px solid var(--line);overflow-wrap:anywhere}
    td span{display:block;font-size:12px;color:var(--sub);margin-top:3px}
    td:last-child{text-align:right}
    .size{font-size:13px}
    footer{text-align:center;color:var(--sub);font-size:13px;padding:8px 0 25px}
    @media(max-width:740px){
      main{margin:14px auto;padding:0 12px}
      section,header{padding:20px}
      .stats{grid-template-columns:1fr 1fr}
      .stats div:last-child{grid-column:span 2}
      dl{display:block}
      dt{margin-top:12px}
      table,tbody,tr,td{display:block;width:100%}
      thead,.size{display:none}
      tr{position:relative;border-top:1px solid var(--line);padding:12px 0}
      td{border:none;padding:4px 0}
      td:first-child{padding-right:62px}
      td:last-child{position:absolute;top:12px;right:0;width:auto}
    }
    @media print{
      @page{size:A4 landscape;margin:12mm}
      main{margin:0;max-width:none;padding:0}
      body{background:white}
      header{background:white;color:var(--ink);border:1px solid var(--line)}
      .eyebrow,header time,h1 small,.stats span{color:var(--sub)}
      tr,header,dl{break-inside:avoid}
      section{overflow:visible}
      code{font-size:11px}
    }
    """
    return f"""<!doctype html>
<html lang="zh-CN"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>{escape(m["product"])} {m["version"]} · 离线交付验收报告</title>
<style>{css}</style></head>
<body><main>
<header>
  <div class="line"><span class="eyebrow">LINUX &nbsp;/&nbsp; 离线交付验收报告</span>
    <span class="mark {'signed' if signed else ''}">{state}</span></div>
  <h1>{escape(m["product"])} <small>v{m["version"]}</small></h1>
  <time>{record["verified_at_utc"]} · UTC</time>
  <div class="stats">
    <div><span>通过文件数</span><b>{len(m["files"])} / {len(m["files"])}</b></div>
    <div><span>总大小</span><b>{byte_size(m["total_bytes"])}</b></div>
    <div><span>目标平台</span><b>{m["platform"]}</b></div>
  </div>
</header>
<section><h2>完整性校验通过</h2><p>{note}</p>
  <dl><dt>清单 SHA-256</dt><dd><code>{record["manifest_sha256"]}</code></dd>
      <dt>公钥 SHA-256</dt><dd>{f"<code>{fingerprint}</code>" if signed else "未提供"}</dd></dl>
</section>
<section><div class="line"><h2>交付文件</h2><p>{m["total_bytes"]:,} 字节</p></div>
<table><thead><tr><th>相对路径</th><th>大小</th><th>SHA-256</th><th>结果</th></tr></thead>
<tbody>{"".join(rows)}</tbody></table></section>
<footer>本报告记录验收时的文件状态。复验请使用原始清单与交付物。工具未运行任何交付程序。</footer>
</main></body></html>"""


def generate(root, output, *, replace=False, **options):
    outside(root, output)
    for key in ("public_key", "manifest"):
        if options.get(key):
            require(abs_path(output) != abs_path(options[key]), "报告不能覆盖输入文件")
    extension = Path(output).suffix.lower()
    require(extension in (".html", ".json"), "报告扩展名应为 .html 或 .json")
    release = verify_directory(root, **options)
    record = {"schema": "offline-inspection/v1",
              "verified_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S"),
              "manifest": release.data, "manifest_sha256": release.manifest_sha256,
              "key_sha256": release.fingerprint, "signature_verified": release.signature is not None,
              "integrity_verified": True}
    save(output, pretty(record) if extension==".json" else to_html(record).encode("utf-8"), replace=replace)
    return release

"""Small server-rendered views. All stored values are HTML-escaped."""
import hashlib
import json
from html import escape
from pathlib import Path

from web_assets import CSS, ICON, JS, RECOVER, digest
from access import share_links, system_trust
from entrance_profiles import PROFILES, profile
from exit_location import label
from exit_dns import GROUPS as DNS_GROUPS, OPTIONS as DNS_OPTIONS, label as dns_label
from socks_entry import links as socks_links
from shared_access import MODES, topology as mode_for

VERSION = (Path(__file__).resolve().parents[1] / 'VERSION').read_text(encoding='utf-8').strip()


STYLE = (f'<script>{RECOVER}</script><link data-ui rel="stylesheet" href="/style.css?v={VERSION}" '
         f'integrity="{digest(CSS)[1:-1]}">')
SCRIPT = f'<script data-ui src="/app.js?v={VERSION}" integrity="{digest(JS)[1:-1]}"></script>'
LOGO = f'/icon.png?v={VERSION}'


def inline_assets(html):
    return (html.replace(STYLE, f'<style>{CSS}</style>', 1)
            .replace(SCRIPT, f'<script>{JS}</script>', 1).replace(LOGO, ICON, 2))


def node_version(pointer):
    return hashlib.sha256(json.dumps(pointer, sort_keys=True).encode('ascii')).hexdigest()


def page(title, body, csrf='', layout=''):
    style, script, icon = (STYLE, SCRIPT, LOGO) if csrf else (f'<style>{CSS}</style>', '', ICON)
    version = f'<small class="version">v{VERSION}</small>' if csrf else ''
    logout = (f'<form action="/logout" method="post">{hidden("csrf", csrf)}'
              '<button class="subtle" type="submit">退出后台</button></form>') if csrf else ''
    return f'''<!doctype html>
<html lang="zh-CN" data-version="{escape(VERSION)}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{escape(title)} · SOCKS5 中转管理</title>{style}
<link rel="icon" type="image/png" href="{icon}"></head><body>
<header><div class="bar"><a class="brand" href="/"><img src="{icon}" width="36" height="36" alt="">
<span>SOCKS5 中转管理</span>{version}</a>{logout}</div></header>
<main class="{layout}">{body}</main>{script}</body></html>'''


def hidden(name, value):
    return f'<input type="hidden" name="{name}" value="{escape(value)}">'


def alert(message):
    return f'<p class="warning" role="alert">{escape(message)}</p>' if message else ''


def text(value):
    return escape(str(value))


def notice(status, message, csrf=''):
    return page('操作提示', f'<section class="panel"><h1>操作提示</h1>{alert(message)}'
                '<a class="button secondary" href="/">返回后台</a></section>', csrf, 'narrow')


def login(destination, error=''):
    return page('登录', f'''<section class="panel login"><h1>登录管理后台</h1>
<p class="muted">输入后台密码。需要设置或修改时，在 VPS 运行 <code>sb1 web-password</code>。</p>{alert(error)}
<form action="/login" method="post">{hidden('next', destination)}
<label for="password">后台密码</label>
<input id="password" type="password" name="password" autocomplete="current-password" required autofocus maxlength="256">
<button class="wide" type="submit">登录</button></form></section>''', layout='narrow login-layout')


def exit_text(row, locations, checked=()):
    ip, country = locations.get(row['port'], ('', ''))
    if ip:
        return (country or '地区未知') + ' · ' + ip
    return '检测失败' if row['port'] in checked else '出口未检测'


def topology(row):
    return MODES[mode_for(row)] if row.get('access') else '原生 SOCKS5'


def has_qr(row):
    front = row.get('access') or {}
    return row['enabled'] and system_trust(front) and profile(front) != 'hysteria2-only'


def copy_buttons(row, links):
    if not links:
        return ''
    buttons = []
    variants = [('ss', '复制 SS'), ('hy2', '复制 HY2'),
                ('anytls', '复制 AnyTLS' if system_trust(row['access']) else '复制 AnyTLS · v2rayN')]
    variants.append(('tuic', '复制 TUIC') if system_trust(row.get('access', {}))
                    else ('tuic_v2rayn', '复制 TUIC · v2rayN'))
    for key, caption in variants:
        if key in links:
            buttons.append(f'<button class="small secondary" type="button" data-share-kind="{key}" data-share="{text(links[key])}">{caption}</button>')
    return ''.join(buttons)


def activity_lines(value):
    count, recent = value['connections'], value['recent']
    text_status = '连接状态未读到' if count is None else ('有连接（' + str(count) + '）' if count else '当前未见连接')
    if value.get('lite'):
        status = value['lite'] if count is None else f"上游 TCP 连接 {count} 条"
        return [status]
    recent_status = '最近转发 ' + recent if recent else '近期日志未见转发'
    return [text_status, recent_status]


def activity_status(value):
    lines = activity_lines(value)
    return f'<small class="activity-now">{text(lines[0])}</small>' + ''.join(
        f'<small>{text(line)}</small>' for line in lines[1:])


def dns_options_html(selected=None):
    groups = []
    for title, keys in DNS_GROUPS:
        options = []
        for key in keys:
            name = DNS_OPTIONS[key]
            if selected is None:
                name = name.replace('（默认）', '')
            chosen = ' selected' if key == selected else ''
            options.append(f'<option value="{key}"{chosen}>{text(name)}</option>')
        groups.append(f'<optgroup label="{title}">{"".join(options)}</optgroup>')
    return ''.join(groups)


DNS_TEMPLATE = '<template id="dns-options">' + dns_options_html() + '</template>'


def dns_controls(row):
    port, front = row['port'], row.get('access')
    active = row['enabled'] and row['bind'] in ('0.0.0.0', '127.0.0.1')
    test = (f'<button type="button" class="small secondary" data-dns-test="/nodes/{port}/dns-test" '
            f'aria-label="检测中转 {port} 的 DNS">测 DNS</button>') if active else ''
    title = 'DNS · ' + text(dns_label(front).replace('（默认）', ''))
    choice = f'<small>{title}</small>'
    if front:
        key = front.get('exit_dns', 'upstream')
        choice = (f'<select aria-label="中转 {port} 目标 DNS" data-dns-choice="{key}" '
                  f'data-set="/nodes/{port}/dns-set"><option value="{key}">{title}</option></select>')
    return f'''<div class="dns-tools">{choice}{test}
<button type="button" class="small" data-dns-apply hidden>切换</button></div>
<small data-dns-warning hidden></small><small data-dns-result role="status" hidden></small>'''


def index(rows, locations, csrf, address=None, warning='', checked=(), activity=None, deleted=0, notice='', pending=()):
    entries = []
    has_links = False
    activity_query = '&amp;activity=1' if activity is not None else ''
    for row in rows:
        port = row['port']
        front = row.get('access')
        upstream = text(row['upstream_host']) + ':' + text(row['upstream_port'])
        status = '已启用' if row['enabled'] else '已暂停'
        toggle, caption = ('pause', '暂停') if row['enabled'] else ('resume', '恢复')
        entry_port = str(front['port']) if front else '—'
        qr_link = f'<a class="button small secondary" href="/nodes/{port}/qr">二维码</a>' if has_qr(row) else ''
        copies = copy_buttons(row, share_links(row, address, locations)) if address else ''
        has_links = has_links or bool(copies)
        if copies:
            copies += (f'<a class="button small secondary" href="/nodes/{port}#rtc" '
                       f'aria-label="中转 {port} WebRTC 防护配置">防护配置</a>')
        dns = dns_controls(row)
        extra = (front or {}).get('socks5')
        if extra:
            entry_port += f'<small>SOCKS5 · {extra["port"]}</small>'
            values = socks_links(row, address)
            if values:
                copies += (f'<button class="small secondary" type="button" data-socks-link="{text(values["url"])}" '
                           'title="仅复制此节点的独立 SOCKS5 明文链接">复制 SOCKS5</button>')
        observation = (activity or {}).get(port)
        observed = activity_status(observation) if observation else ''
        detect = (f'<button type="button" class="small secondary" data-detect="/nodes/{port}/detect">检测</button>'
                  if row['enabled'] else '')
        note = row.get('note', '')
        idle = observation and observation['connections'] == 0
        entries.append(f'''<tr data-protocol="{profile(front) if front else 'raw'}" data-toggle="{toggle}" data-mode="{mode_for(row) if row.get('access') else 'raw'}" data-exit-ready="{'yes' if locations.get(port, ('', ''))[0] and port not in pending else 'no'}" data-port="{port}" data-idle="{'yes' if idle else 'no'}">
<td data-label="中转"><a class="entry" href="/nodes/{port}">{port}</a>
<small>{text(PROFILES[profile(front)]) if front else '原生 SOCKS5'}</small>
<span class="node-note" data-node-note{'' if note else ' hidden'}>{text(note)}</span>
<details class="note-editor"><summary>改备注</summary>
<form method="post" action="/nodes/{port}/note" data-note>
{hidden('csrf', csrf)}{hidden('version', node_version(row.get('_pointer')))}
<label class="sr-only" for="note-{port}">中转 {port} 的备注</label>
<input id="note-{port}" name="note" value="{text(note)}" maxlength="32" placeholder="留空清除备注" autocomplete="off">
<button class="small secondary" type="submit">保存</button>
<label class="note-filter private"><input type="checkbox" name="private_note" value="1"{" checked" if row.get("private_note") else ""}>仅后台显示备注</label>
</form></details><small class="note-status" data-note-status role="status" hidden></small></td>
<td data-label="入口端口" class="mono">{entry_port}</td>
<td data-label="当前上游" class="mono">{upstream}</td>
<td data-label="实测出口"><span data-exit-result>{text(exit_text(row, locations, checked))}</span>{detect}{dns}</td>
<td data-label="模式 / 状态">{topology(row)}<small class="state">{status}</small><span data-usage>{observed}</span></td>
<td class="actions" data-label="操作"><div class="buttons row-actions">{copies}{qr_link}<a class="button small secondary" href="/nodes/{port}/edit">修改</a>
<a class="button small secondary" aria-label="{caption}中转 {port}" href="/{toggle}?ports={port}{activity_query}">{caption}</a>
<a class="button small danger-secondary" aria-label="删除中转 {port}" href="/delete?ports={port}{activity_query}">删除</a>
<label class="delete-select" hidden><input type="checkbox" value="{port}" data-delete-node><span>选择</span><span class="sr-only">中转 {port}</span></label>
</div></td>
</tr>''')
    table = ('''<div class="table"><table aria-label="中转列表"><thead><tr><th scope="col">中转</th>
<th scope="col">入口端口</th><th scope="col">当前上游</th><th scope="col">实测出口</th>
<th scope="col">模式 / 状态</th><th scope="col">操作</th></tr></thead>'''
             + f'<tbody id="relay-rows" data-csrf="{text(csrf)}">'
             + ''.join(entries) + '</tbody></table><p class="empty" id="filter-empty" hidden>没有匹配的中转。</p></div>'
             if rows else '<p class="empty panel">还没有中转。点击「添加中转」开始。</p>')
    idle_filter = '<label class="note-filter" hidden><input id="idle-only" type="checkbox">只看当前无连接</label>'
    search = (f'''<div class="filters">
<label class="sr-only" for="search">搜索中转</label><input id="search" class="search"
type="search" placeholder="搜索编号、备注、地址或地区" autocomplete="off">
<label class="note-filter" hidden><input id="unassigned" type="checkbox">只看未备注</label>{idle_filter}
<label class="note-filter" hidden><input id="lite-only" type="checkbox">只看极简</label>
</div>''' if rows else '')
    batch = '<button class="secondary" id="batch-delete" type="button" aria-expanded="false" aria-controls="delete-controls" hidden>批量操作</button>' if rows else ''
    batch_form = (f'''<form class="buttons delete-controls" id="delete-controls" action="/delete" method="get" hidden>
{hidden("ports", "")}{hidden("activity", "1" if activity is not None else "")}
<span id="delete-count" role="status">已选 0 条</span>
<button class="subtle" type="button" id="select-visible">全选当前</button>
<button class="secondary" type="submit" formaction="/anytls" disabled>SS 转 AnyTLS</button>
<button class="secondary" type="submit" formaction="/lite" disabled>转为极简</button>
<button class="secondary" type="submit" formaction="/revert" disabled>还原模式</button>
<button class="secondary" type="submit" formaction="/pause" disabled>批量暂停</button>
<button class="secondary" type="submit" formaction="/resume" disabled>批量恢复</button>
<button class="danger-secondary" type="submit" formaction="/delete" disabled>批量删除</button><button type="button" class="subtle" id="cancel-selection">取消选择</button>
</form>''' if rows else '')
    deleted_message = f'<p class="delete-result" role="status">已删除 {deleted} 条中转。</p>' if deleted else ''
    if notice:
        deleted_message = f'<p class="delete-result" role="status">{text(notice)}</p>'
    copy_all = '<button class="secondary" type="button" id="copy-list">复制当前列表链接</button>' if has_links else ''
    can_detect = any(row['enabled'] for row in rows)
    detect_all = '<button class="secondary" type="button" id="detect-missing">检测未测出口</button>' if can_detect else ''
    dns_menu = ''
    if rows:
        dns_menu = DNS_TEMPLATE
    if can_detect:
        detect_all += '<button class="secondary" type="button" id="detect-dns">检测 DNS</button>'
        dns_menu += ('<p class="muted activity-hint">检测 DNS 仅测当前列表，按节点串行查询 bash.ws，成功缓存 2 分钟。'
                     '未列出地区可跟随落地。就近不限定国家。跟随落地的耗时含建连。</p>')
    usage = ''
    usage_hint = ''
    if rows:
        hide_attr = ' hidden' if activity is None else ''
        usage = (f'<a class="button secondary" id="show-usage" href="/?activity=1">{"查看" if hide_attr else "刷新"}使用情况</a>'
                 f'<a class="button subtle" id="hide-usage" href="/"{hide_attr}>隐藏使用情况</a>')
        usage_hint = (f'<p id="usage-status" role="status" class="muted" hidden></p>'
                      f'<p id="usage-hint" class="muted activity-hint"{hide_attr}>连接为本次快照，含检测流量。极简模式只显示当前上游 TCP 连接，其他模式的最近转发取自日志尾部，时间以 VPS 为准。</p>')
    detect_result = '<p id="detect-status" class="muted copy-status" role="status" hidden></p>' if can_detect else ''
    copy_result = ('''<p id="copy-status" class="muted copy-status" role="status" hidden></p>
<textarea id="copy-fallback" rows="3" readonly aria-label="待复制的节点链接" hidden></textarea>''' if has_links else '')
    return page('中转列表', f'''<div class="heading"><div><h1>中转列表</h1><p class="muted" id="relay-count" aria-live="polite">{len(rows)} 条中转</p></div>
<div class="buttons">{usage}{detect_all}{copy_all}{batch}<a class="button" href="/add"><span aria-hidden="true">＋</span> 添加中转</a></div></div>
{alert(warning)}{deleted_message}{search}{batch_form}{dns_menu}{detect_result}{copy_result}{usage_hint}{table}''', csrf)


def delete_confirmation(rows, csrf, version, activity, action='/delete'):
    back = '/?activity=1' if activity else '/'
    ports = ','.join(str(row['port']) for row in rows)
    def transition(row):
        if action == '/anytls':
            return topology(row) + ' · SS → AnyTLS'
        if action == '/revert':
            return topology(row) + ' → ' + MODES[row['previous_mode']]
        return topology(row) + (' → 极简' if action == '/lite' else '')

    items = ''.join(
        f'<li><strong>{row["port"]}</strong> {text(row.get("note") or "未备注")}'
        f'<small class="mono">{text(row["upstream_host"])}:{row["upstream_port"]} · {transition(row)}</small></li>'
        for row in rows
    )
    verb, hint = {
        '/anytls': ('切换到 AnyTLS', '旧 SS 链接将失效，请重新导入 AnyTLS 链接。TUIC 链接、端口、上游和暂停状态保持不变。'),
        '/lite': ('转为极简', '共用一个 sing-box 连接各自上游，停用所选节点的 3proxy。保留原链接和暂停状态，可随时还原。'),
        '/revert': ('还原模式', '按下方列表恢复各自的运行方式，保留当前上游、原链接和暂停状态。'),
        '/delete': ('删除', '删除后，以下节点的连接和分享链接将失效。'),
        '/pause': ('暂停', '暂停会断开以下节点的连接。端口、账密和备注会保留，可随时恢复。'),
        '/resume': ('恢复', '恢复后可继续使用原链接。若有节点验证失败，本次操作将一起回滚。'),
    }[action]
    shared = any((row.get('shared') or action == '/lite') and (row['enabled'] or action == '/resume') for row in rows)
    warning = alert('操作会重启共享入口，组内其他连接可能短暂断开。') if shared else ''
    title = f'{verb} {len(rows)} 条中转'
    style = 'danger' if action == '/delete' else 'primary'
    return page(title, f'''<section class="panel">
<h1>{title}</h1><p class="muted">{hint}</p>
<ul class="delete-summary">{items}</ul>{warning}
<form method="post" action="{action}" class="delete-confirm" data-save="正在{verb}…">
{hidden("csrf", csrf)}{hidden("ports", ports)}{hidden("version", version)}{hidden("activity", "1" if activity else "")}
<div class="buttons"><a class="button secondary" href="{back}">取消</a><button class="{style}" type="submit">确认{verb}</button></div>
</form></section>''', csrf, 'form-layout')


def edit(row, csrf, error='', *, draft=None):
    draft = draft or {}
    port = row['port'] if row else None
    title = '修改中转 ' + str(port) if row else '添加中转'
    selected = mode_for(row) if row else 'lite'
    if draft.get('mode') in MODES:
        selected = draft['mode']
    note = ''
    if row is None:
        note = f'''<label for="note">节点备注（可选）</label>
<input id="note" name="note" type="text" value="{text(draft.get('note', '')[:32])}" maxlength="32"
 placeholder="例如：小王 · 办公" autocomplete="off" aria-describedby="note-help">
<label class="note-filter private"><input type="checkbox" name="private_note" value="1"{" checked" if draft.get("private_note") == "1" else ""}>仅后台显示备注</label>
<p id="note-help" class="muted field-note">勾选后，新复制的链接、二维码和新导出的配置不会带上备注。</p>'''
    mode = ''
    if not row or row.get('access'):
        options = ''.join(f'<option value="{key}"{" selected" if key == selected else ""}>{name}</option>'
                          for key, name in (('shared', '共享 sing-box'), ('independent', '独立 sing-box'), ('lite', '极简 sing-box')))
        selected_protocol = profile(row['access']) if row else 'anytls'
        if draft.get('protocol') in PROFILES:
            selected_protocol = draft['protocol']
        protocols = ''.join(f'<option value="{key}"{" selected" if key == selected_protocol else ""}>{name}</option>'
                            for key, name in PROFILES.items())
        dns = draft.get('exit_dns', (row['access'] if row else {}).get('exit_dns', 'upstream'))
        dns_options = dns_options_html(dns)
        extra = (row['access'] if row else {}).get('socks5')
        enabled = draft.get('socks_enable') == '1' if 'socks_form' in draft else bool(extra)
        sources = draft.get('socks_sources', ', '.join(extra['sources']) if extra else '')
        extra_label = f" · {extra['port']}/TCP" if extra else '（可选）'
        mode = f'''<label for="protocol">入口协议</label><select id="protocol" name="protocol">{protocols}</select>
<p class="muted field-note">AnyTLS 和 SS 共用同一个 TCP 端口，二选一。切换后请重新导入 TCP 链接，原 TUIC 链接可继续使用。仅 Hysteria 2 需要公共 CA 域名证书。</p>
<label for="mode">运行方式</label><select id="mode" name="mode">{options}</select>
<p class="muted field-note">极简模式省去一层本机转发，只显示当前连接。需要最近转发记录可选共享或独立。修改极简或共享节点时，组内连接可能短暂断开。</p>
<label for="exit-dns">目标 DNS</label>
<select id="exit-dns" name="exit_dns" aria-describedby="dns-help">{dns_options}</select>
<p id="dns-help" class="muted field-note">未列出地区可跟随落地。Google 和 Cloudflare 按路由就近。墨西哥用 Plan9，印尼用 GI，其他城市用 dnscry.pt。仅解析收到的域名（IPv4），客户端已解析的 IP 不受影响。启用时验证，失败自动回滚。</p>
<details class="credentials socks-options"{' open' if enabled or extra else ''}>
<summary>独立 SOCKS5 入口{extra_label}</summary>
{hidden('socks_form', '1')}
<label class="note-filter"><input type="checkbox" name="socks_enable" value="1"{' checked' if enabled else ''}>开启独立 SOCKS5</label>
<p class="muted field-note">账密明文传输，仅在可信网络使用。另分配一个 TCP 端口和独立密码，保留加密链接。取消勾选并保存将作废此入口。</p>
<label for="socks-sources">允许的来源 IPv4 或 CIDR</label>
<input id="socks-sources" name="socks_sources" type="text" autocomplete="off" maxlength="512" value="{text(sources)}"
 placeholder="例如 203.0.113.8" aria-describedby="socks-help">
<p class="muted field-note" id="socks-help">开启时填写使用者连接 VPS 时的来源 IP，多个用逗号分隔。仅向这些来源放行分配的 TCP 端口。</p>
</details>'''
    helper = '留空保留当前上游。需替换时，粘贴新 SOCKS5 的完整信息。' if row else '支持 IP:端口:账号:密码 或 socks5:// 链接。'
    target = '/nodes/' + str(port) + '/edit' if row else '/add'
    version = hidden('version', node_version(row.get('_pointer'))) if row else ''
    back = '/nodes/' + str(port) if row else '/'
    return page(title, f'''<a class="back" href="{back}">← 返回</a><section class="panel">
<h1>{title}</h1>{alert(error)}<form method="post" action="{target}" data-save="正在验证并保存…">{hidden('csrf', csrf)}{version}
<label for="upstream">完整 SOCKS5</label>
<input id="upstream" name="upstream" type="password" autocomplete="new-password" maxlength="2048" {"required" if not row else ""} aria-describedby="upstream-help">
<p id="upstream-help" class="muted field-note">{helper}</p>{note}{mode}
<div class="buttons"><button type="submit">保存中转</button><a class="button secondary" href="{back}">取消</a></div>
</form></section>''', csrf, 'form-layout')


def rtc_downloads(row, csrf):
    from rtc_profiles import choices
    buttons = ''.join(f'<button class="secondary small" name="client" value="{key}" type="submit">{text(title)}</button>'
                      for key, title in choices(row['access']).items())
    return (f'<section class="panel" id="rtc"><h2>WebRTC 防护配置</h2>'
            '<p>发给同事前选一个客户端。电脑文件含本节点密钥，请私下发送。小火箭规则不含节点。</p>'
            f'<form class="buttons" action="/nodes/{row["port"]}/rtc" method="post">'
            f'{hidden("csrf", csrf)}{hidden("version", node_version(row["_pointer"]))}{buttons}</form>'
            '<details class="credentials"><summary>导入方法与限制</summary>'
            '<p>Clash Verge 导入本地配置，选规则模式并确认虚拟网卡已开启。应用设置可能覆盖配置。</p>'
            '<p>v2rayN 选一种协议，导入自定义配置，核心选 sing-box 1.14.2，Socks 端口留空。文件自带 TUN，需要系统权限，请勿再开第二个 TUN。</p>'
            '<p>小火箭先导入节点，再导入并启用规则文件，全局路由选「配置」。之后换节点可沿用规则。</p>'
            '</details><p class="muted">只限制客户端接管的应用 UDP，可能影响通话、游戏和 QUIC。'
            '无法隐藏所有本机地址。普通链接和二维码不带防护规则。</p></section>')


def detail(row, locations, shares, warning, csrf, checked=()):
    port, front = row['port'], row.get('access')
    base = '/nodes/' + str(port)
    actions = f'<a class="button secondary" href="{base}/edit">修改</a>'
    if has_qr(row):
        actions += f'<a class="button" href="{base}/qr">查看 TUIC 二维码</a>'
    detect = ''
    if row['enabled']:
        detect = (f'<form method="post" action="{base}/detect" data-save="正在检测…">{hidden("csrf", csrf)}'
                  '<button class="secondary small" type="submit">检测出口</button></form>')
    upstream = text(row['upstream_host']) + ':' + text(row['upstream_port'])
    fields = f'''<dl><div><dt>当前上游</dt><dd class="mono">{upstream}</dd></div>
<div><dt>入口 / 模式</dt><dd>{text(front['port']) if front else '—'} / {topology(row)}</dd></div>
<div><dt>入口协议</dt><dd>{text(PROFILES[profile(front)]) if front else '原生 SOCKS5'}</dd></div>
<div><dt>目标 DNS</dt><dd>{text(dns_label(front))}</dd></div>
<div><dt>配置状态</dt><dd>{'已启用' if row['enabled'] else '已停用'}</dd></div>
<div><dt>实测出口</dt><dd>{text(exit_text(row, locations, checked))}</dd></div>
{'<div><dt>备注</dt><dd>' + text(row['note']) + '</dd></div>' if row.get('note') else ''}</dl>
<details class="credentials"><summary>查看本机 SOCKS5 账密</summary><dl>
<div><dt>监听地址</dt><dd class="mono">{text(row['bind'])}:{port}</dd></div>
<div><dt>账号</dt><dd>{text(row['client_user'])}</dd></div>
<div><dt>密码</dt><dd class="mono">{text(row['client_password'])}</dd></div></dl></details>'''
    extra = (front or {}).get('socks5')
    standalone = {}
    if extra:
        fields += (f'<p class="muted">独立 SOCKS5 · {extra["port"]}/TCP · 明文传输</p>'
                   f'<p class="muted">允许来源 {text(", ".join(extra["sources"]))}。请仅对这些来源放行此端口。</p>')
        # The detail view is reached after the same address validation as the encrypted links.
        standalone = shares.get('standalone', {})
    links = []
    quick = '\n'.join(shares[key] for key in ('ss', 'anytls', 'tuic_v2rayn', 'hy2') if key in shares)
    for index, (caption, value) in enumerate((('v2rayN 导入链接', quick),
                                              ('AnyTLS 普通链接' if system_trust(front or {}) else 'AnyTLS · v2rayN（自签证书）', shares.get('anytls', '')),
                                              ('TUIC 普通链接', shares.get('tuic', '')),
                                              ('Hysteria 2 普通链接', shares.get('hy2', '')),
                                              ('SOCKS5 链接（明文）', standalone.get('url', '')),
                                              ('地址:端口:账号:密码', standalone.get('line', '')),
                                              ('SOCKS5 · v2rayN', standalone.get('v2rayn', '')))):
        if value:
            field = 'copy-' + str(index)
            links.append(f'''<div class="link-area"><div class="link-title"><label for="{field}">{caption}</label>
<button class="subtle small" type="button" data-copy="{field}">复制</button></div>
<textarea id="{field}" rows="2" readonly>{text(value)}</textarea></div>''')
    guard = rtc_downloads(row, csrf) if front and row['enabled'] and shares else ''
    details = (f'<section class="panel"><h2>连接链接</h2>{"".join(links)}</section>') if links else ''
    return page('中转 ' + str(port), f'''<a class="back" href="/">← 返回中转列表</a>
<div class="heading"><h1>中转 {port}</h1><div class="buttons">{actions}</div></div>
<section class="panel"><div class="section-heading"><h2>中转信息</h2>{detect}</div>{fields}{alert(warning)}</section>{guard}{details}''',
                csrf, 'detail-layout')


def qr(row, locations, csrf):
    port = row['port']
    name = label(port, 'TUIC', locations, '' if row.get('private_note') else row.get('note', ''))
    return page('TUIC 二维码', f'''<a class="back" href="/nodes/{port}">← 返回中转详情</a>
<section class="panel qr"><h1>TUIC 二维码</h1><p class="muted">{text(name)}</p>
<img class="qr-image" src="/nodes/{port}/qr.png" alt="中转 {port} 的 TUIC 二维码" width="300" height="300">
<p class="muted">用小火箭扫描此二维码。</p></section>''', csrf, 'narrow')

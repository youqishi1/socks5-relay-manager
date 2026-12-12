"""Keyboard selection for the interactive delete menu, using the current TTY."""

import os
from shutil import get_terminal_size
import sys
import unicodedata


ARROWS = {
    b'\x1b[A': 'up', b'\x1bOA': 'up',
    b'\x1b[B': 'down', b'\x1bOB': 'down',
    b'\x1b[C': 'right', b'\x1bOC': 'right',
    b'\x1b[D': 'left', b'\x1bOD': 'left',
}


def available():
    return (os.name == 'posix' and sys.stdin.isatty() and sys.stdout.isatty()
            and os.environ.get('TERM', '') not in ('', 'dumb'))


def read_key(fd):
    from select import select

    byte = os.read(fd, 1)
    if byte != b'\x1b':
        return {b'': 'exit', b'\x04': 'exit', b' ': 'space', b'a': 'all', b'A': 'all', b'\r': 'enter', b'\n': 'enter'}.get(byte, '')
    sequence = bytearray(byte)
    while len(sequence) < 16 and select([fd], [], [], 0.08)[0]:
        character = os.read(fd, 1)
        if not character:
            break
        sequence.extend(character)
        if len(sequence) > 2 and 0x40 <= character[0] <= 0x7e:
            break
    return ARROWS.get(bytes(sequence), 'escape' if len(sequence) == 1 else '')


def row_label(row):
    return (f'{row["port"]}  {row.get("note") or "未备注"}  '
            f'{row["upstream_host"]}:{row["upstream_port"]}')


def fit(text, width):
    result = []
    for char in text:
        size = 0 if unicodedata.combining(char) else 2 if unicodedata.east_asian_width(char) in 'FW' else 1
        if width < size:
            break
        result.append(char)
        width -= size
    return ''.join(result)


def draw(title, hint, entries, cursor, footer):
    width, height = get_terminal_size()
    capacity = max(1, height - len(footer) - 2)
    first = max(0, min(cursor - capacity // 2, len(entries) - capacity))
    lines = [fit(title, width - 1), fit(hint, width - 1)]
    for index, entry in enumerate(entries[first:first + capacity], first):
        content = fit(('> ' if index == cursor else '  ') + entry, width - 1)
        lines.append('\x1b[7m' + content + '\x1b[0m' if index == cursor else content)
    lines.extend(fit(line, width - 1) for line in footer)
    sys.stdout.write('\x1b[H\x1b[2J' + '\n'.join(lines))
    sys.stdout.flush()


def review(fd, rows):
    labels = [row_label(row) for row in rows]
    cursor = 0
    accept = False
    warning = ['共享入口将重启，同组连接可能短暂断开。'] if any(row.get('shared') for row in rows) else []
    while True:
        actions = ['  返回勾选', '> 确认删除'] if accept else ['> 返回勾选', '  确认删除']
        draw(f'核对 {len(rows)} 条待删除中转 · {cursor + 1}/{len(rows)}',
             '↑↓ 查看 · ←→ 选择操作 · 回车执行', labels, cursor, warning + actions)
        key = read_key(fd)
        if key == 'exit':
            return None
        if key == 'escape':
            return False
        if key == 'enter':
            return accept
        if key in ('left', 'right'):
            accept = key == 'right'
        if key in ('up', 'down'):
            cursor = min(max(0, cursor + (1 if key == 'down' else -1)), len(rows) - 1)


def choose(rows, *, layout=False):
    import termios
    import tty

    fd = sys.stdin.fileno()
    original = termios.tcgetattr(fd)
    labels = [row_label(row) for row in rows]
    heading, hint = '勾选要删除的中转', '↑↓ 移动 · 空格勾选 · 回车核对 · Esc 退出'
    if layout:
        from shared_access import MODES, topology
        labels = [MODES[topology(row)] + '  ' + row_label(row) for row in rows]
        heading, hint = '切换运行方式', '↑↓ 移动 · 空格勾选 · A 全选/清空 · 回车选模式 · Esc 退出'
    checked = set()
    cursor = 0
    try:
        tty.setcbreak(fd)
        sys.stdout.write('\x1b[?1049h\x1b[?25l')
        while True:
            entries = [('[x] ' if index in checked else '[ ] ') + label
                       for index, label in enumerate(labels)]
            draw(f'{heading} · 已选 {len(checked)} 条 · {cursor + 1}/{len(rows)}',
                 hint, entries, cursor, ['切换可能短暂中断共享组连接。'] if layout else [])
            key = read_key(fd)
            if key in ('exit', 'escape'):
                return []
            if key in ('up', 'down'):
                cursor = min(max(0, cursor + (1 if key == 'down' else -1)), len(rows) - 1)
            if layout and key == 'all':
                checked = set() if len(checked) == len(rows) else set(range(len(rows)))
            if key == 'space':
                checked.symmetric_difference_update([cursor])
            if key == 'enter' and checked:
                selected = [rows[index] for index in sorted(checked)]
                if layout:
                    return [row['port'] for row in selected]
                confirmed = review(fd, selected)
                if confirmed is None:
                    return []
                if confirmed:
                    return [row['port'] for row in selected]
    except KeyboardInterrupt:
        return []
    finally:
        termios.tcsetattr(fd, termios.TCSADRAIN, original)
        sys.stdout.write('\x1b[0m\x1b[?25h\x1b[?1049l')
        sys.stdout.flush()

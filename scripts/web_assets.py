"""Load only the release's static dashboard resources, once per web worker."""
import base64
import hashlib
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
BUNDLE = HERE / 'web-assets.json'


def source(directory):
    return {'css': (directory / 'style.css').read_text(encoding='utf-8'),
            'js': (directory / 'app.js').read_text(encoding='utf-8'),
            'icon': base64.b64encode((directory / 'icon.png').read_bytes()).decode('ascii')}


def validate(data):
    for key, tag in (('css', 'style'), ('js', 'script')):
        value = data[key]
        if not value.strip() or '</' + tag in value.lower():
            raise ValueError('网页资源为空或包含意外的结束标签。')
    if not base64.b64decode(data['icon'], validate=True).startswith(b'\x89PNG\r\n\x1a\n'):
        raise ValueError('网页图标不是有效的 PNG。')
    return data


def load():
    # Installed copies can start even if the standalone web directory is missing.
    try:
        return validate(json.loads(BUNDLE.read_text(encoding='utf-8')))
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return validate(source(HERE.parent / 'web'))


def digest(value):
    return "'sha256-" + base64.b64encode(hashlib.sha256(value.encode('utf-8')).digest()).decode('ascii') + "'"


# One GET-only recovery if an intermediary blocks separate assets. The fallback
# page embeds its assets and has no recovery script, so it cannot loop.
RECOVER = """addEventListener('error', e => {
  if (e.target.matches?.('[data-ui]')) {
    const url = new URL(location.href);
    if (!url.searchParams.has('inline')) {
      url.searchParams.set('inline', '1');
      location.replace(url);
    }
  }
}, true);"""


if __name__ == '__main__':
    # Run only against the installer's private staging directory.
    files = validate(source(HERE.parent / 'web'))
    BUNDLE.write_text(json.dumps(files, ensure_ascii=False), encoding='utf-8')
else:
    files = load()
    CSS, JS = files['css'], files['js']
    ICON = 'data:image/png;base64,' + files['icon']
    POLICY = (f"default-src 'none'; style-src 'self' {digest(CSS)}; script-src {digest(JS)} {digest(RECOVER)}; "
              "img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; "
              "base-uri 'none'; form-action 'self'")
    STATIC = {'/style.css': ('text/css', CSS.encode('utf-8')),
              '/app.js': ('text/javascript', JS.encode('utf-8')),
              '/icon.png': ('image/png', base64.b64decode(files['icon']))}

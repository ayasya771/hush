import html
import pathlib
import posixpath
import re

ROOT = pathlib.Path(__file__).resolve().parent.parent
PAGE = ROOT / 'docs/docs/index.html'
SITE = 'https://ayasya771.github.io/hush/'
REPO = 'https://github.com/ayasya771/hush/blob/main/'
DOCS = [
    ('help', 'Help', 'README.md'),
    ('relay', 'Relay guide', 'DEPLOYMENT.md'),
    ('chromeos', 'ChromeOS', 'installer/chromeos/INSTALL.md'),
    ('license', 'License', 'LICENSE'),
    ('security', 'Security', 'SECURITY.md'),
]
KEYS = {path: key for key, _, path in DOCS}
ITEM = re.compile(r'([-*]|\d+\.) +')
BREAK = re.compile(r'- |1\. |#+ |```|\||>')


def slug(text):
    return re.sub(r'\s', '-', re.sub(r'[^\w\s-]', '', text.lower()))


def link(url, key, path):
    if url.startswith('#'):
        return f'#{key}-{url[1:]}'
    if url.startswith(SITE):
        return '../' + url[len(SITE):]
    if '://' in url:
        return url
    target = posixpath.normpath(posixpath.join(posixpath.dirname(path), url))
    return f'#{KEYS[target]}' if target in KEYS else REPO + target


def inline(text, key, path):
    codes = []

    def keep(match):
        codes.append(f'<code>{html.escape(match[1], False)}</code>')
        return f'\0{len(codes) - 1}\0'

    text = html.escape(re.sub(r'`([^`]+)`', keep, text), False)
    text = re.sub(r'\[([^\]]+)\]\(([^)]+)\)', lambda m: f'<a href="{link(m[2], key, path)}">{m[1]}</a>', text)
    text = re.sub(r'\*\*(.+?)\*\*', r'<b>\1</b>', text)
    text = re.sub(r'[\w.+-]+@[\w-]+(?:\.[\w-]+)+', r'<a href="mailto:\g<0>">\g<0></a>', text)
    return re.sub(r'\0(\d+)\0', lambda m: codes[int(m[1])], text)


def table(rows, key, path):
    cells = [[inline(cell.strip(), key, path) for cell in row.strip('|').split('|')] for row in rows]
    head = ''.join(f'<th>{cell}</th>' for cell in cells[0])
    label = f' data-label="{cells[0][1]}"' if len(cells[0]) > 2 else ''
    body = ''.join('<tr>' + ''.join(f'<td{label if n == 1 else ""}>{cell}</td>' for n, cell in enumerate(row)) + '</tr>' for row in cells[2:])
    return f'<div class="table" tabindex="0"><table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table></div>'


def blocks(lines, key, path, sections):
    out, i = [], 0
    while i < len(lines):
        line, start = lines[i], i
        i += 1
        if not line.strip():
            continue
        if line.startswith('```'):
            i = lines.index('```', i) + 1
            code = '\n'.join(lines[start + 1:i - 1])
            out.append(f'<pre tabindex="0"><code>{html.escape(code, False)}</code></pre>')
        elif line == '<picture>':
            i = lines.index('</picture>', i) + 1
        elif line.startswith('#'):
            marks, text = line.split(' ', 1)
            if len(marks) == 1:
                out.append(f'<h2>{"Help" if path == "README.md" else inline(text, key, path)}</h2>')
                continue
            name = f'{key}-{slug(text)}'
            if len(marks) == 2:
                sections.append((name, inline(text, key, path)))
            out.append(f'<h{len(marks) + 1} id="{name}">{inline(text, key, path)}</h{len(marks) + 1}>')
        elif line.startswith('|') or line.startswith('>'):
            while i < len(lines) and lines[i].startswith(line[0]):
                i += 1
            if line[0] == '|':
                out.append(table(lines[start:i], key, path))
            else:
                quote = [row[1:].removeprefix(' ') for row in lines[start:i]]
                out.append(f'<blockquote>{"".join(blocks(quote, key, path, sections))}</blockquote>')
        elif ITEM.match(line):
            tag, i, items = 'ol' if line[0].isdigit() else 'ul', start, []
            while i < len(lines) and (mark := ITEM.match(lines[i])) and mark[1][0].isdigit() == (tag == 'ol'):
                width, body = mark.end(), [lines[i][mark.end():]]
                i += 1
                while i < len(lines) and not lines[i][:width].strip():
                    body.append(lines[i][width:])
                    i += 1
                items.append(re.sub(r'^<p>(.*?)</p>', r'\1', ''.join(blocks(body, key, path, sections)), count=1, flags=re.S))
            out.append(f'<{tag}>{"".join(f"<li>{item}</li>" for item in items)}</{tag}>')
        else:
            while i < len(lines) and lines[i].strip() and not BREAK.match(lines[i]):
                i += 1
            out.append(f'<p>{inline(" ".join(row.strip() for row in lines[start:i]), key, path)}</p>')
    return out


contents, articles = [], []
for key, label, path in DOCS:
    sections = []
    text = blocks((ROOT / path).read_text('utf-8').splitlines(), key, path, sections)
    links = ''.join(f'<li><a href="#{name}">{title}</a></li>' for name, title in sections)
    contents.append(f'        <li><a href="#{key}">{label}</a><ul>{links}</ul></li>')
    articles.append(f'      <article id="{key}">\n' + '\n'.join(text) + '\n      </article>')

page = PAGE.read_text('utf-8')
for start, end, body in (('<ul id="contents">\n', '\n      </ul>', contents), ('<div id="text">\n', '\n    </div>\n  </main>', articles)):
    before, rest = page.split(start)
    page = before + start + '\n'.join(body) + rest[rest.index(end):]
PAGE.write_text(page, 'utf-8', newline='\n')

#!/usr/bin/env python3
"""Render the distribution test results for the README.

render-results.py IN OUT --commit SHA --run-url URL

IN holds one folder per matrix job (results-<name>/), each with steps.md (the
result table e2e.sh and app.sh write) and expect (supported/unsupported). OUT
receives results.svg (the table the README shows), results.md (the same with
versions) and results.json.
"""
import argparse
import datetime
import html
import json
import pathlib
import re

APPS = [('nginx', 'nginx'), ('apache', 'Apache'), ('openssl', 'OpenSSL'),
        ('curl', 'curl'), ('java', 'Java'), ('node', 'Node.js')]
NAMES = {
    'debian': 'Debian', 'ubuntu': 'Ubuntu', 'alma': 'AlmaLinux', 'rocky': 'Rocky Linux',
    'fedora': 'Fedora', 'oracle': 'Oracle Linux',
}
ORDER = ['debian', 'ubuntu', 'alma', 'rocky', 'ubi', 'fedora', 'oracle']
# code: symbol, cell colour, text colour, legend
CODES = {
    'P': ('✓', '#1a7f37', '#ffffff', 'patched, rolled back by hand and automatically'),
    'S': ('–', '#eaeef2', '#57606a', 'one version offered, nothing to patch'),
    'N': ('○', '#ddf4ff', '#0969da', 'no advisory for the installed version'),
    'F': ('✗', '#cf222e', '#ffffff', 'failed'),
    '?': ('?', '#fff8c5', '#7d4e00', 'no result (job did not finish)'),
}


def display(name):
    distro, _, version = name.partition('-')
    if distro == 'ubi':
        return f'RHEL (UBI {version})'
    return f'{NAMES.get(distro, distro)} {version}'.strip()


def sort_key(name):
    distro, _, version = name.partition('-')
    rank = ORDER.index(distro) if distro in ORDER else len(ORDER)
    return (rank, [int(x) if x.isdigit() else x for x in re.split(r'[.]', version)])


def parse(steps):
    rows = {}
    for line in steps.splitlines():
        m = re.match(r'^\| (.+?) \| (.*) \|$', line.strip())
        if m:
            rows[m.group(1)] = m.group(2)
    return rows


def code(text):
    if text is None:
        return '?'
    if text.startswith('passed'):
        return 'P'
    if text.startswith('skipped'):
        return 'S'
    if text.startswith('nothing to fix'):
        return 'N'
    return 'F'


def collect(indir):
    supported, unsupported = {}, {}
    for d in sorted(pathlib.Path(indir).glob('results-*')):
        name = d.name[len('results-'):]
        steps = (d / 'steps.md').read_text(encoding='utf-8') if (d / 'steps.md').exists() else ''
        expect = (d / 'expect').read_text().strip() if (d / 'expect').exists() else 'supported'
        rows = parse(steps)
        if expect == 'unsupported':
            ok = rows.get('doctor', '').startswith('passed') and rows.get('scan', '').startswith('passed')
            unsupported[name] = 'refused' if ok else 'failed'
            continue
        apps = {}
        for app, _ in APPS:
            text = rows.get(f'{app}: patch')
            if text is None and (rows.get(f'{app}: install') or '').startswith('FAILED'):
                text = 'FAILED (install)'
            apps[app] = {'code': code(text), 'detail': text or ''}
        supported[name] = apps
    return supported, unsupported


def svg(supported, unsupported, updated, commit):
    col0, col, row, pad = 150, 78, 28, 12
    names = sorted(supported, key=sort_key)
    width = pad * 2 + col0 + col * len(APPS)
    legend = [f'{CODES[c][0]} {CODES[c][3]}' for c in 'PSNF']
    extra = []
    if unsupported:
        refused = [display(n) for n in sorted(unsupported, key=sort_key) if unsupported[n] == 'refused']
        failed = [display(n) for n in sorted(unsupported, key=sort_key) if unsupported[n] != 'refused']
        if refused:
            extra.append('Refused as unsupported, as expected: ' + ', '.join(refused))
        if failed:
            extra.append('✗ Unsupported-OS check failed: ' + ', '.join(failed))
    foot = [f'Updated {updated} · commit {commit[:7]}'] + extra + legend
    height = pad * 2 + row * (len(names) + 1) + 8 + 18 * len(foot)
    out = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" '
           f'viewBox="0 0 {width} {height}" font-family="-apple-system,BlinkMacSystemFont,Segoe UI,Helvetica,Arial,sans-serif" font-size="13">',
           f'<rect width="{width}" height="{height}" rx="6" fill="#ffffff" stroke="#d0d7de"/>']
    y = pad
    out.append(f'<text x="{pad + 6}" y="{y + 18}" font-weight="600" fill="#24292f">Release</text>')
    for i, (_, label) in enumerate(APPS):
        x = pad + col0 + col * i + col / 2
        out.append(f'<text x="{x}" y="{y + 18}" font-weight="600" fill="#24292f" text-anchor="middle">{label}</text>')
    for n in names:
        y += row
        out.append(f'<line x1="{pad}" x2="{width - pad}" y1="{y}" y2="{y}" stroke="#d8dee4"/>')
        out.append(f'<text x="{pad + 6}" y="{y + 18}" fill="#24292f">{html.escape(display(n))}</text>')
        for i, (app, _) in enumerate(APPS):
            c = supported[n][app]['code']
            sym, bg, fg, _ = CODES[c]
            x = pad + col0 + col * i
            tip = html.escape(supported[n][app]['detail'] or CODES[c][3])
            out.append(f'<g><title>{tip}</title><rect x="{x + 4}" y="{y + 3}" width="{col - 8}" height="{row - 6}" rx="4" fill="{bg}"/>'
                       f'<text x="{x + col / 2}" y="{y + 18}" fill="{fg}" font-weight="600" text-anchor="middle">{sym}</text></g>')
    y += row + 8
    for line in foot:
        y += 18
        out.append(f'<text x="{pad + 6}" y="{y - 4}" font-size="12" fill="#57606a">{html.escape(line)}</text>')
    out.append('</svg>')
    return '\n'.join(out) + '\n'


def short(detail):
    """'passed: A → B, manual and automatic rollback' -> 'A → B'."""
    detail = re.sub(r'^passed: ', '', detail)
    detail = re.sub(r', manual and automatic rollback$', '', detail)
    detail = re.sub(r'^skipped \(only (.+) available\)$', r'only \1', detail)
    return detail


def markdown(supported, unsupported, updated, commit, run_url):
    lines = [f'# Distribution test results', '',
             f'Updated {updated}, commit `{commit[:7]}`, [test run]({run_url}).', '',
             '| Release | ' + ' | '.join(label for _, label in APPS) + ' |',
             '|---|' + '---|' * len(APPS)]
    for n in sorted(supported, key=sort_key):
        cells = []
        for app, _ in APPS:
            r = supported[n][app]
            cells.append(f"{CODES[r['code']][0]} {html.escape(short(r['detail']))}".strip())
        lines.append(f'| {display(n)} | ' + ' | '.join(cells) + ' |')
    if unsupported:
        lines += ['', 'Unsupported releases (must be refused): ' +
                  ', '.join(f'{display(n)} {"✓ refused" if v == "refused" else "✗ failed"}' for n, v in sorted(unsupported.items(), key=lambda kv: sort_key(kv[0])))]
    lines += ['', ' · '.join(f'{s} {legend}' for s, _, _, legend in (CODES[c] for c in 'PSNF?')), '']
    return '\n'.join(lines)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('indir')
    ap.add_argument('outdir')
    ap.add_argument('--commit', required=True)
    ap.add_argument('--run-url', required=True)
    a = ap.parse_args()
    supported, unsupported = collect(a.indir)
    if not supported and not unsupported:
        raise SystemExit('no results found')
    updated = datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%d %H:%M UTC')
    out = pathlib.Path(a.outdir)
    out.mkdir(parents=True, exist_ok=True)
    (out / 'results.svg').write_text(svg(supported, unsupported, updated, a.commit), encoding='utf-8')
    (out / 'results.md').write_text(markdown(supported, unsupported, updated, a.commit, a.run_url), encoding='utf-8')
    (out / 'results.json').write_text(json.dumps({
        'updated': updated, 'commit': a.commit, 'run_url': a.run_url,
        'apps': [app for app, _ in APPS], 'releases': supported, 'unsupported': unsupported,
    }, indent=1, ensure_ascii=False) + '\n', encoding='utf-8')


if __name__ == '__main__':
    main()

"""Small, closed XPath dialect for the *hosted diagnostic only*.

Never evaluate supplied XPath. A selector accepted here must denote the same
singleton table on the re-verified, single-run TOC. Unknown syntax fails closed.
No selector, arbitrary value, or hash of a private label goes into the receipt.
"""
import re

ACCEPT = ('EXACT', 'QUOTE_ONLY', 'LEXICAL', 'POSITIONAL')
# Scan a small, closed dialect, never arbitrary XPath. The positional export
# uses the *absolute* TOC table index, not the instance within a schema.
POSITION = re.compile(r'//trace-toc\[1\]/run\[1\]/data\[1\]/table\[([1-9][0-9]{0,2})\]')
PATH = re.compile(
    r"""/trace-toc/run\[@number[ \t]*=[ \t]*(['"])([0-9]{1,9})\1\]/data/table"""
    r"""\[@schema[ \t]*=[ \t]*(['"])([a-zA-Z0-9._-]+)\3\](?:\[([1-9][0-9]{0,2})\])?""")


def classify(x, item, toc):
    if x is None:
        return 'MISSING'
    if len(x) > 2048:
        return 'OVER_LIMIT'
    pos = POSITION.fullmatch(x)
    path = PATH.fullmatch(x)
    if not (pos or path):
        return 'OTHER'
    if (toc is None or toc.tag != 'trace-toc' or len(list(toc.iter('trace-toc'))) != 1
            or any('}' in el.tag or any('}' in a for a in el.attrib) for el in toc.iter())
            or len(list(toc.iter('run'))) != 1 or len(toc.findall('run')) != 1):
        return 'UNVERIFIED'
    run = toc.find('run')
    if len(run.findall('data')) != 1 or run.get('number') != item['run']:
        return 'UNVERIFIED'
    tables = run.findall('./data/table')
    eligible = [n for n, t in enumerate(tables, 1) if t.get('schema') == item['schema']]
    rank = item['instance']
    if (any(type(item[k]) is not int for k in ('toc_ordinal','instance','matching_tables'))
            or len(eligible) != item['matching_tables'] or not 1 <= rank <= len(eligible)
            or eligible[rank-1] != item['toc_ordinal']):
        return 'UNVERIFIED'
    planned = f'/trace-toc/run[@number="{item["run"]}"]/data/table[@schema="{item["schema"]}"]'
    if len(eligible)>1:
        planned += f'[{rank}]'
    if item['xpath'] != planned:
        return 'UNVERIFIED'
    if pos:
        return 'POSITIONAL' if int(pos[1]) == item['toc_ordinal'] else 'OTHER_RANK'
    _, rid, _, schema, position = path.groups()
    if rid != item['run']:
        return 'OTHER_RUN'
    if schema != item['schema']:
        return 'OTHER_SCHEMA'
    if not position and len(eligible) != 1:
        return 'NO_RANK'
    if (position and len(eligible)==1) or int(position or 1) != rank:
        return 'OTHER_RANK'
    if x == item['xpath']:
        return 'EXACT'
    if x.replace("'", '"') == item['xpath']:
        return 'QUOTE_ONLY'
    return 'LEXICAL'


def signature(x, item):
    """Diagnostics for rejected selectors; these hints never enter classify()."""
    if not x or len(x) > 2048:
        return dict(form='EMPTY' if not x else 'OVER_LIMIT')
    def attribute(name, expected):
        if '@'+name not in x:
            return 'OMITTED'
        pattern = r'''@%s\s*=\s*(['"])%s\1''' % (name, re.escape(expected))
        return 'PRESENT' if re.search(pattern, x, re.ASCII) else 'OTHER'
    suffix = re.search(r'\[([0-9]{1,9})\]$', x)
    if suffix:
        pos = int(suffix[1])
        rank = ('INSTANCE' if pos == item['instance'] else
                'ORDINAL' if pos == item['toc_ordinal'] else 'OTHER')
    else:
        rank = 'OMITTED'
    return dict(form=('DESCENDANT' if x.startswith('//trace-toc[') else
                      'ROOTED' if x.startswith('/trace-toc/') else
                      'RELATIVE' if x.startswith('trace-toc/') else
                      'TABLE' if 'table' in x else 'OTHER'),
                run=attribute('number', item['run']), schema=attribute('schema', item['schema']),
                suffix=rank, attributes=min(16, x.count('@')), brackets=min(16, x.count('[')),
                predicates=min(16, x.count('=')), whitespace=bool(re.search(r'\s', x)),
                entities=any(q in x for q in ('&quot;', '&apos;', '&#')))

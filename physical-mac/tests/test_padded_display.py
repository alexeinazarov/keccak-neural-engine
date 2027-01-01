"""Synthetic display variants, not a reconstruction of any private XML."""
import json
from pathlib import Path
import tempfile
import unittest
from xml.etree import ElementTree as ET
from test_message_refs import rows64
from test_marker_explain import TOKEN,PRIVATE,FOREIGN,host,diag,explain,verify_instances,xml_bind
from test_message12 import construct


class Padding(unittest.TestCase):
    def examine(self,change=None,fmt_type='os-log-metadata',width=13):
        rows=rows64()
        for i,r in enumerate(rows):
            r[11].set('fmt',f"v2 cap= {TOKEN}  call= {i//2}  mode=predict phase={'BE'[i%2]}")
            if width==13:ET.SubElement(r,'sentinel')
        if change:change(rows)
        with tempfile.TemporaryDirectory() as td:
            d=Path(td);toc,items=construct(d,rows,layout=str(width))
            p=d/items[1]['file'];tree=ET.parse(p)
            if fmt_type:ET.SubElement(tree.getroot().find('node/schema')[11],'engineering-type').text=fmt_type
            tree.write(p);items[1].update(sha256=host.sha(p),bytes=p.stat().st_size)
            verify_instances(toc,items)
            files=xml_bind(d,{'tables':items},require_selector_echo=True,hosted_toc=toc)
            t=explain.explain(d,items,TOKEN,toc,host.sha)['tables'][0]
            for x in (TOKEN,FOREIGN,PRIVATE):self.assertNotIn(x,json.dumps(t))
            return t,diag.screen(d,files,TOKEN)

    def test_padded_display_requires_exact_typed_data(self):
        t,old=self.examine()
        self.assertEqual(t['display_fmt']['state'],'EXACT_64_PADDED_DISPLAY_ONLY')
        self.assertEqual(t['row_flags']['TOKEN_HORIZONTAL_PADDING'],64)
        self.assertEqual(t['reference_decode']['row_flags']['ALL_FIVE_TEXT_BACKED'],64)
        self.assertEqual(t['reference_decode']['state'],'EXACT_64_TYPED_SCALARS_AGREE_ONLY')
        self.assertEqual(old['unexpected_markers'],0)
        self.assertFalse(diag.complete(old))

    def test_reject_substitution_and_mixed_representations(self):
        def show(fragment):
            def mutate(rows):
                c=rows[1][11]
                c.set('fmt',fragment(c.get('fmt')))
            return mutate
        def display_only(rows):
            x=rows[0][11][1];x.set('fmt',x.text);x.text=None
        def wrong_text(rows):
            rows[0][11][1].text=FOREIGN
        def wrong_number(rows):
            rows[0][11][3].text='1'
        def wrong_ref(rows):
            rows[1][11][1].set('ref','4')
        mutations=[display_only,wrong_text,wrong_number,wrong_ref,
                   show(lambda s:s+' EXTRA'),show(lambda s:s.replace('cap= ','cap=')),
                   show(lambda s:s.replace('cap= ','cap='+' '*9)),show(lambda s:s.replace('cap= ','cap=\u00a0')),
                   show(lambda s:s.replace('= 0 ','= 00 ')),show(lambda s:s.replace('= 0 ','= 1 ')),
                   show(lambda s:s.replace('mode=predict','mode=gpu')),show(lambda s:s.replace('phase=E','phase=B')),
                   show(lambda s:s.replace(TOKEN,FOREIGN)),show(lambda s:s+s),show(lambda s:s.replace('cap= ','cap=\n'))]
        for i,mutate in enumerate(mutations):
            with self.subTest(i=i):
                t,old=self.examine(mutate)
                self.assertNotEqual(t['reference_decode']['state'],'EXACT_64_TYPED_SCALARS_AGREE_ONLY')
                self.assertFalse(diag.complete(old))
        for kw in ({'width':12},{'fmt_type':None},{'fmt_type':'string'}):
            t,_=self.examine(**kw)
            self.assertNotEqual(t['reference_decode']['state'],'EXACT_64_TYPED_SCALARS_AGREE_ONLY')

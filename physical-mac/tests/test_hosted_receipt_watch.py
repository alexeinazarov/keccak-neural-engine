"""No clocks are slept, and no raw data is sampled by the recorder watcher."""
import sys
import unittest
from unittest.mock import patch, Mock
from pathlib import Path
import tempfile

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import hosted_receipt_watch as w


class ReceiptWatchTest(unittest.TestCase):
    def test_present_while_pending(self):
        with tempfile.TemporaryDirectory() as t:
            p=Path(t)/'UNPUBLISHABLE'
            clock=[0]; lines=[]
            def wait(n):
                clock[0]+=n*10**9
                if clock[0]==20*10**9:p.write_bytes(b'PRIVATE')
                return clock[0]>35*10**9
            a=w.ReceiptWatch(p,lines.append)
            class Inline:
                def __init__(self,**kw):self.run=kw['target']
                def start(self):self.run()
                def join(self,timeout):pass
                def is_alive(self):return False
            with patch.object(a.stop,'wait',side_effect=wait),patch.object(w,'monotonic_ns',side_effect=lambda:clock[0]),patch.object(w,'Thread',Inline):
                with self.assertRaises(TimeoutError),a:
                    raise TimeoutError('PRIVATE')
            self.assertTrue(a.stop.is_set())
            self.assertIn('SEEN_AT_20000_MS; return gap=20000 ms', lines[-1])
            self.assertNotIn('UNPUBLISHABLE',str(lines))
            self.assertNotIn('PRIVATE',str(lines))
            self.assertEqual(len(lines),3)

    def test_does_not_follow_links_or_imply_completion(self):
        with tempfile.TemporaryDirectory() as t:
            p=Path(t)/'receipt'
            lines=[]
            with w.ReceiptWatch(p,lines.append) as a:
                p.touch()
                self.assertEqual(a._state(),'EMPTY')
                target=Path(t)/'target'
                target.write_bytes(b'private')
                link=Path(t)/'link'
                link.symlink_to(target)
                self.assertEqual(w.ReceiptWatch(link,lines.append)._state(),'NOT_REGULAR')
            self.assertIn('after=EMPTY',lines[-1])
            self.assertIn('NOT_SEEN_WHILE_PENDING',lines[-1])
            self.assertFalse(a.thread.is_alive())
            with w.ReceiptWatch(target,lines.append):pass
            self.assertIn('UNCERTAIN_BASELINE',lines[-1])

    def test_unavailable_polling_never_replaces_primary(self):
        p=Mock()
        p.lstat.side_effect=OSError('PRIVATE')
        with patch.object(w,'Thread',side_effect=RuntimeError('PRIVATE')):
            with self.assertRaisesRegex(ValueError,'original'),w.ReceiptWatch(p,Mock(side_effect=OSError('PRIVATE'))):
                raise ValueError('original')

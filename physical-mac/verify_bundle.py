"""Read-only verification: exact inventory, SHA256, reject unsafe paths and symlinks."""
from pathlib import Path,PurePosixPath
import hashlib,re,sys

def verify(root):
    root=Path(root);expected={}
    for line in (root/'SHA256SUMS').read_text().splitlines():
        h,name=line.split('  ',1);p=PurePosixPath(name)
        if not re.fullmatch('[a-f0-9]{64}',h) or p.is_absolute() or '..' in p.parts or name in expected or name=='SHA256SUMS':raise ValueError('Unsafe manifest')
        expected[name]=h
    actual={}
    for f in root.rglob('*'):
        if f.is_symlink():raise ValueError('Symlink forbidden in bundle')
        if f.is_file() and f.relative_to(root).as_posix()!='SHA256SUMS':
            with f.open('rb') as h:actual[f.relative_to(root).as_posix()]=hashlib.file_digest(h,'sha256').hexdigest()
    if actual!=expected:raise ValueError('Bundle inventory or hash differs')
    return len(actual)
if __name__=='__main__':print('Verified',verify(sys.argv[1]),'bundle files')

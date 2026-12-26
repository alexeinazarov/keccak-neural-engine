from auditlib import *
from unittest.mock import patch
from types import SimpleNamespace
import preflight
def main():
    check();d={};sys.path[:0]=[str((src/p).resolve()) for p in ('physical-mac','physical-mac/runtime/mac','study','ci','experiments/ane-core')]
    import record,receipt as rules
    def trial(fn):
        try:fn()
        except (ValueError,TypeError,KeyError,AttributeError) as e:return 'rejected:'+type(e).__name__
        return 'accepted'
    preflight.inspect(data/'keccak-mac-kit.zip')
    with tempfile.TemporaryDirectory(dir=work) as where:
        root=Path(where);copy=local_kit(where)
        # Keep downloaded code non-executable. Test missing execute bit and the Mac guard.
        d['release_copy_missing_exec']=trial(lambda:preflight.inspect(data/'keccak-mac-kit.zip',copy))
        d['linux_guard']=trial(preflight.mac)
        schemas=['coreml-model','neural-activity','metal-application-command-buffer-submissions','os-signpost','cpu-counter','memory','other','invalid!']
        def fake(args,log,seconds):
            out=Path(args[-1])
            if '--toc' in args:out.write_text('<trace-toc><run number="1"><data>'+''.join(f'<table schema="{s}"/>' for s in schemas)+'</data></run></trace-toc>')
            else:
                p=args[-3]
                if 'metal-' in p:return dict(exit=None,reason='timeout')
                if 'neural' in p:out.write_text('<t/>')
                elif 'cpu-counter' in p:out.write_text('<t>')
                elif 'memory' in p:return dict(exit=0)
                else:out.write_text('<t><row><id/></row></t>')
            return dict(exit=0)
        with patch.object(record,'invoke',side_effect=fake):
            for case,seconds,free in [('mixed',180,4*1024**3),('time',0,4*1024**3),('disk',180,1)]:
                q=root/case;q.mkdir()
                with patch.object(record.shutil,'disk_usage',return_value=SimpleNamespace(free=free)):
                    z=record.census(q,q/'absent',seconds=seconds)
                    d[case]=dict(overall=z['status'],by_schema={t['schema']:t['status'] for t in z['tables']},absent=z.get('missing_families'))
        assert d['mixed']['by_schema']==dict(zip(schemas,['rows','empty','export_failed','rows','parse_failed','export_failed','outside_filter','unrecognized_schema']))
        assert d['time']['by_schema']['coreml-model']=='time_omitted' and d['disk']['by_schema']['coreml-model']=='disk_omitted'
        # exercise privacy filter with inert generated JSON, never actual machine identifiers
        for key in ['any','extra_identifier','device_name','ip_address','network','access_token']:
            d['sentinel_'+key]=trial(lambda:rules.decode_public(json.dumps({key:'REDACTION-TEST'}).encode()))
    put('diagnostics.json',d);print('Synthetic export census, release guard and inert exclusion checks passed')
if __name__=='__main__':main()

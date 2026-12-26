import sys,contextlib
from auditlib import *
from unittest.mock import patch
mode=sys.argv[1];source=(src if mode=='original' else work/'patched').resolve();sys.path.insert(0,str(source/'physical-mac'))
import launch
with tempfile.TemporaryDirectory(dir=work) as where:
 t=Path(where);d=local_kit(t);home=t/'home';home.mkdir();original_copy=shutil.copy2
 def sim(name):
  outdir=t/name; argv=['launch.py','--out',str(outdir),'--venv',str(t/'mock-venv'),'--profile','smoke','--trace-scope','none']
  def fake(cmd,log,env,*unused):return 1 if name=='failedgpu' and log.name=='gpu.log' else 0
  def copy(src,dst):
   if name=='interrupted' and dst.parent.name.startswith('01-'):raise OSError('inert test interruption')
   return original_copy(src,dst)
  with patch.object(launch,'ROOT',d),patch.object(launch,'invoke',side_effect=fake),patch.object(launch.shutil,'copy2',side_effect=copy),patch.object(sys,'argv',argv),patch.dict(os.environ,HOME=str(home)),contextlib.redirect_stdout(io.StringIO()),contextlib.redirect_stderr(io.StringIO()):rc=launch.main()
  r=get(outdir/'run.json');return {'case':name,'rc':rc,'rows':len(r['cells']),'error':r.get('error')}
 rows=[sim(x) for x in ('complete','interrupted','failedgpu')];print(mode,rows);put('dot-'+mode+'-launcher.json',rows)
 assert rows[0]['rc']==0
 assert rows[1]['rc']==rows[2]['rc']==(2 if mode=='patched' else 0)

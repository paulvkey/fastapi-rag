"""个人OAuth部署入口的命令链模拟；不运行现行OpenClaw或公司登录。"""
import json,os,subprocess,sys,tempfile,unittest
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
FAKE='''#!/usr/bin/env python3
import json,os,sys,shutil
from pathlib import Path
p=Path(os.environ['FAKE_OC_CONFIG']);a=sys.argv[1:];cfg=json.loads(p.read_text());calls=Path(os.environ['FAKE_OC_CALLS'])
with calls.open('a') as f:f.write(json.dumps(a)+'\\n')
def get(path):
 x=cfg
 try:
  for k in path.split('.'):x=x[k]
  return x
 except (KeyError,TypeError):return None
def put(path,v):
 x=cfg;parts=path.split('.')
 for k in parts[:-1]:x=x.setdefault(k,{})
 x[parts[-1]]=v
def save():p.write_text(json.dumps(cfg))
if a[0]=='--version':print('OpenClaw '+os.environ.get('FAKE_OC_VERSION','2026.12.3'))
elif a[:2]==['config','file']:print(p)
elif a[:2]==['config','get']:
 x=get(a[2])
 if x is None:print('Config path not found',file=sys.stderr);sys.exit(1)
 print(json.dumps(x))
elif a[:2]==['agents','add']:
 w=Path(a[a.index('--workspace')+1]);w.mkdir(mode=0o700);(w/'AGENTS.md').write_text('default');(w/'BOOTSTRAP.md').write_text('default bootstrap');put('agents.entries.'+a[2]+'.workspace',str(w));save()
elif a[:2]==['skills','install']:
 w=Path(get('agents.entries.'+a[a.index('--agent')+1]+'.workspace'));source=Path(a[2]);shutil.copytree(source,w/'skills'/source.name)
elif a[:2]==['config','set']:
 if '--dry-run' not in a:
  for op in json.loads(Path(a[a.index('--batch-file')+1]).read_text()):put(op['path'],op['value'])
  save()
elif a[:2]!=['config','validate']:sys.exit(2)
'''
class HTTPSetupTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.dir=Path(self.tmp.name);self.bin=self.dir/'bin';self.bin.mkdir();fake=self.bin/'openclaw';fake.write_text(FAKE);fake.chmod(0o755)
        self.cfg=self.dir/'openclaw.json';self.cfg.write_text(json.dumps({'gateway':{'mode':'local'}}));self.calls=self.dir/'calls.jsonl'
        self.env={**os.environ,'PATH':str(self.bin)+os.pathsep+os.environ['PATH'],'FAKE_OC_CONFIG':str(self.cfg),'FAKE_OC_CALLS':str(self.calls),'PYTHONDONTWRITEBYTECODE':'1'}
    def tearDown(self):self.tmp.cleanup()
    def run_setup(self,action='configure'):
        args=[sys.executable,str(ROOT/'mcp/setup-http.py'),action]
        if action!='check':args+=['--url','https://mcp.fixture/mcp','--public-origin','https://openclaw.fixture','--model','fixture/model']
        return subprocess.run(args,env=self.env,capture_output=True,text=True)
    def test_plan_is_read_only(self):
        before=self.cfg.read_bytes();r=self.run_setup('plan');self.assertEqual(r.returncode,0,r.stderr);self.assertEqual(self.cfg.read_bytes(),before);self.assertFalse((self.dir/'operator-managed').exists())
    def test_configure_repeat_and_check_preserve_personal_oauth_mode(self):
        r=self.run_setup();self.assertEqual(r.returncode,0,r.stderr);before=self.cfg.read_bytes();self.assertEqual(self.run_setup().returncode,0);self.assertEqual(self.cfg.read_bytes(),before);self.assertEqual(self.run_setup('check').returncode,0)
        s=json.loads(before)['mcp']['servers']['company_knowledge_v3'];self.assertEqual(s['oauth']['identity'],'per-requester');self.assertNotIn('headers',s);self.assertNotIn('token',json.dumps(s));self.assertTrue((self.dir/'workspace-knowledge-v3/skills/ragflow-search/SKILL.md').is_file())
    def test_skill_drift_is_not_overwritten(self):
        self.assertEqual(self.run_setup().returncode,0);skill=self.dir/'workspace-knowledge-v3/skills/ragflow-search/SKILL.md';skill.write_text('human edit');r=self.run_setup();self.assertNotEqual(r.returncode,0);self.assertEqual(skill.read_text(),'human edit')
    def test_unknown_agent_workspace_is_not_taken_over(self):
        (self.dir/'workspace-knowledge-v3').mkdir();self.assertNotEqual(self.run_setup().returncode,0);self.assertFalse((self.dir/'workspace-knowledge-v3/AGENTS.md').exists())
    def test_other_server_and_origin_configuration_are_preserved(self):
        c=json.loads(self.cfg.read_text());c['mcp']={'servers':{'unrelated':{'url':'https://other.fixture/mcp'}}};self.cfg.write_text(json.dumps(c));self.assertEqual(self.run_setup().returncode,0);self.assertEqual(json.loads(self.cfg.read_text())['mcp']['servers']['unrelated'],c['mcp']['servers']['unrelated'])
    def test_existing_different_public_origin_refuses_before_mutation(self):
        c=json.loads(self.cfg.read_text());c['gateway']['publicOrigin']='https://existing.fixture';self.cfg.write_text(json.dumps(c));before=self.cfg.read_bytes();self.assertNotEqual(self.run_setup().returncode,0);self.assertEqual(self.cfg.read_bytes(),before)
    def test_unsupported_version_not_bypassed(self):
        self.env['FAKE_OC_VERSION']='2020.1.1';self.assertNotEqual(self.run_setup().returncode,0);self.assertFalse((self.dir/'operator-managed').exists())
if __name__=='__main__':unittest.main()

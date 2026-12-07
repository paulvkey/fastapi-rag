import json,os,subprocess,tempfile,time,unittest
from unittest.mock import patch
from types import SimpleNamespace
from pathlib import Path
from authority import Context,Snapshot,VersionCache
from settings import load_settings,Settings
from gateway_admin import encrypt_key,decrypt_key,private_write
import gateway_admin
from test_support import *
ROOT=Path(__file__).resolve().parent
class DeploymentTests(unittest.TestCase):
    def test_checked_in_templates_validate_but_grant_nothing(self):
        for path in [ROOT/'settings-template.json',ROOT.parent/'config/local.empty.json',ROOT.parent/'config/enterprise.example.json']:
            cfg=load_settings(path);self.assertFalse(cfg.principals);self.assertFalse(cfg.catalog.documents)
    def test_encrypted_credentials_roundtrip_and_wrong_password(self):
        text=json.dumps(KEYS);blob=encrypt_key(text,'synthetic-password-for-tests');self.assertNotIn(KEYS['ragflow'].encode(),blob);self.assertEqual(decrypt_key(blob,'synthetic-password-for-tests'),text);self.assertRaises(Exception,decrypt_key,blob,'wrong')
    def test_private_atomic_write_rejects_symlink(self):
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/'config';private_write(path,b'first');self.assertEqual(path.stat().st_mode&0o777,0o600);private_write(path,b'second');self.assertEqual(path.read_bytes(),b'second');other=Path(d)/'link';other.symlink_to(path);self.assertRaises(ValueError,private_write,other,b'bad');self.assertEqual(path.read_bytes(),b'second')
    def test_shell_syntax_and_separate_schema3_install_scope(self):
        for p in [ROOT/'install.sh',ROOT/'gatewayctl.sh',ROOT.parent/'mcp/install-http.sh']:
            self.assertEqual(subprocess.run(['bash','-n',str(p)],capture_output=True).returncode,0,p.name)
        source=(ROOT/'install.sh').read_text();self.assertIn('127.0.0.1 --port 8093',source);self.assertIn('/opt/fastapi-rag',source);self.assertIn('.managed-v3',source);self.assertNotIn('/opt/knowledge-gateway',source);self.assertIn('--require-hashes',source)
    def test_no_passwords_in_config_and_cli_help_no_service_mutation(self):
        run=subprocess.run([os.sys.executable,str(ROOT/'gateway_admin.py'),'--help'],capture_output=True,text=True);self.assertEqual(run.returncode,0);self.assertIn('local-library',run.stdout);self.assertNotIn('introspection_client_secret',run.stdout)
    def test_duplicate_json_keys_are_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'s.json';p.write_text('{"schema":3,"schema":3}');self.assertRaises(ValueError,load_settings,p)
    def test_version_cache_is_bounded_and_hides_employee_in_keys(self):
        c=VersionCache('test-salt',max_entries=2);now=time.time()+30
        snap=Snapshot.model_validate({'person':person(),'catalog':local_settings()['catalog'],'stamp':{'subject':'v1','organization':'v1','policy':'v1','catalog':'v1','expires_at':now}})
        ctx=Context.model_validate({'identity':{k:person()[k] for k in ['employee_id','company_id','active']},'stamp':snap.stamp.model_dump()})
        key=c.key(ctx,'ragflow','internal-approved');self.assertNotIn(person()['employee_id'],str(key));c.put(key,snap,60);self.assertIsNotNone(c.get(key))
        for i in range(3):c.put((i,*key),snap,60)
        self.assertEqual(len(c.entries),2);self.assertIsNone(c.get(key))
    def test_l0_snapshot_not_cached_and_ttl_expires(self):
        clock=[0];c=VersionCache('salt',clock=lambda:clock[0]);snap=Snapshot.model_validate({'person':person(),'catalog':local_settings()['catalog'],'stamp':{'subject':'v1','organization':'v1','policy':'v1','catalog':'v1','expires_at':time.time()+30}})
        c.put(('key',),snap,1);clock[0]=2;self.assertIsNone(c.get(('key',)));snap.catalog.documents[f'company:ragflow:{RD}'].classification='L0';c.put(('key',),snap,1);self.assertIsNone(c.get(('key',)))
    def test_local_token_rotation_and_disable_preserve_hierarchy(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);config=root/'settings.json';save(config,local_settings());published=[]
            with patch.object(gateway_admin,'ETC',root),patch.object(gateway_admin,'SETTINGS',config),patch.object(gateway_admin,'require_tty'),patch.object(gateway_admin,'password_twice',return_value=OTHER_TOKEN),patch.object(gateway_admin,'publish_policy',side_effect=lambda s:published.append(Settings.model_validate(s))):
                gateway_admin.mutate(SimpleNamespace(action='local-token',principal='fixed-alias'));self.assertEqual(published[-1].principals['fixed-alias'].token_sha256,hashlib.sha256(OTHER_TOKEN.encode()).hexdigest());self.assertEqual(published[-1].catalog,Settings.model_validate(local_settings()).catalog)
                gateway_admin.mutate(SimpleNamespace(action='local-disable-principal',principal='fixed-alias'));self.assertFalse(published[-1].principals['fixed-alias'].active)
    def test_enterprise_policy_never_edited_by_local_mutators(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);config=root/'settings.json';save(config,enterprise_settings());before=config.read_bytes()
            with patch.object(gateway_admin,'ETC',root),patch.object(gateway_admin,'SETTINGS',config):self.assertRaises(ValueError,gateway_admin.mutate,SimpleNamespace(action='local-disable-principal',principal='fixed-alias'))
            self.assertEqual(config.read_bytes(),before)
    def test_cache_byte_budget_cannot_grow_to_256_large_snapshots(self):
        snap=Snapshot.model_validate({'person':person(),'catalog':local_settings()['catalog'],'stamp':{'subject':'v1','organization':'v1','policy':'v1','catalog':'v1','expires_at':time.time()+30}})
        size=len(snap.model_dump_json().encode());c=VersionCache('salt',max_bytes=size+2)
        c.put(('a',),snap,60);c.put(('b',),snap,60);self.assertEqual(len(c.entries),1);self.assertLessEqual(c.current_bytes,c.max_bytes);self.assertIsNone(c.get(('a',)))
        tiny=VersionCache('salt',max_bytes=1);tiny.put(('x',),snap,60);self.assertEqual(tiny.current_bytes,0)
    def test_cache_returns_deep_copies_not_cross_request_mutable_grants(self):
        snap=Snapshot.model_validate({'person':person(),'catalog':local_settings()['catalog'],'stamp':{'subject':'v1','organization':'v1','policy':'v1','catalog':'v1','expires_at':time.time()+30}})
        c=VersionCache('salt');c.put(('a',),snap,60);c.get(('a',)).person.groups.append('other-team');self.assertNotIn('other-team',c.get(('a',)).person.groups)
if __name__=='__main__':unittest.main()

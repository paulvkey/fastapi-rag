import copy,hashlib,json,tempfile,unittest
from pathlib import Path
import httpx
from fastapi.testclient import TestClient
from app import create_app
from settings import Settings,load_settings
from policy import allowed,RANK,effective_rank
from test_support import *

class PolicyTests(unittest.TestCase):
    def setUp(self):
        c=Settings.model_validate(local_settings());self.p=c.principals['fixed-alias'];self.b=c.catalog.libraries[f'company:ragflow:{RK}'];self.d=c.catalog.documents[f'company:ragflow:{RD}']
    def test_default_inherit_requires_library_grant(self):
        self.assertTrue(allowed(self.p,self.b,self.d,'internal-approved'));self.b.retrieve_allow.groups=[];self.assertFalse(allowed(self.p,self.b,self.d,'internal-approved'))
    def test_all_classification_combinations(self):
        for clearance,rank in RANK.items():
            for label,doc_rank in RANK.items():
                with self.subTest(clearance=clearance,label=label):
                    self.p.clearance=clearance;self.b.baseline_classification='L3';self.d.classification=label;self.b.l0_approved=self.d.l0_approved=True
                    self.assertEqual(allowed(self.p,self.b,self.d,'internal-approved'),rank<=doc_rank)
    def test_library_baseline_cannot_be_downgraded(self):
        self.b.baseline_classification='L1';self.d.classification='L3';self.assertEqual(effective_rank(self.d,self.b),1);self.assertFalse(allowed(self.p,self.b,self.d,'internal-approved'))
    def test_l0_needs_two_explicit_model_approvals(self):
        self.p.clearance='L0';self.d.classification='L0'
        self.assertFalse(allowed(self.p,self.b,self.d,'internal-approved'));self.b.l0_approved=True;self.assertFalse(allowed(self.p,self.b,self.d,'internal-approved'));self.d.l0_approved=True;self.assertTrue(allowed(self.p,self.b,self.d,'internal-approved'))
    def test_company_project_union_and_explicit_project_deny(self):
        self.d.project_ids=['second'];self.assertFalse(allowed(self.p,self.b,self.d,'internal-approved'));self.p.project_ids.append('second');self.assertTrue(allowed(self.p,self.b,self.d,'internal-approved'));self.p.denied_project_ids=['second'];self.assertFalse(allowed(self.p,self.b,self.d,'internal-approved'))
    def test_company_engine_and_physical_library_must_match(self):
        for field,value in [('company_id','other-company'),('engine','weknora'),('knowledge_base_id','other')]:
            with self.subTest(field=field):
                d=self.d.model_copy(update={field:value});self.assertFalse(allowed(self.p,self.b,d,'internal-approved'))
    def test_restricted_needs_extra_document_allow_and_deny_wins(self):
        self.d.acl_mode='restricted';self.assertFalse(allowed(self.p,self.b,self.d,'internal-approved'));self.d.allow.groups=['team'];self.assertTrue(allowed(self.p,self.b,self.d,'internal-approved'));self.d.deny.principals=[self.p.employee_id];self.assertFalse(allowed(self.p,self.b,self.d,'internal-approved'))
    def test_library_deny_overrides_document_allow(self):
        self.b.retrieve_deny.groups=['team'];self.d.allow.principals=[self.p.employee_id];self.assertFalse(allowed(self.p,self.b,self.d,'internal-approved'))
    def test_disabled_pending_model_route_and_org_are_not_grants(self):
        for model,field,value in [('p','active',False),('b','enabled',False),('d','enabled',False),('d','approval_state','pending'),('d','allowed_model_routes',[]),('b','allowed_model_routes',[])]:
            with self.subTest(model=model,field=field):
                p,b,d=copy.deepcopy((self.p,self.b,self.d));setattr({'p':p,'b':b,'d':d}[model],field,value);self.assertFalse(allowed(p,b,d,'internal-approved'))
        self.p.groups=[];self.p.org_path=['team'];self.assertFalse(allowed(self.p,self.b,self.d,'internal-approved'))
    def test_enterprise_cannot_use_local_allow_or_schema2(self):
        c=enterprise_settings();c['principals']=local_settings()['principals'];self.assertRaises(ValueError,Settings.model_validate,c)
        c=local_settings();c['schema']=2;self.assertRaises(ValueError,Settings.model_validate,c)
    def test_missing_doc_attribute_fails_closed(self):
        c=local_settings();del c['catalog']['documents'][f'company:ragflow:{RD}']['classification'];self.assertRaises(ValueError,Settings.model_validate,c)

class HTTPFixture(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.dir=Path(self.tmp.name);self.config=self.dir/'settings.json';self.keyfile=self.dir/'keys.json';self.keyfile.write_text(json.dumps(KEYS));self.cfg=local_settings();self.fake=FakeEnterprise();self.client=None
    def tearDown(self):
        if self.client:self.client.__exit__(None,None,None)
        self.tmp.cleanup()
    def start(self,enterprise=False):
        self.cfg=enterprise_settings() if enterprise else self.cfg;save(self.config,self.cfg);self.client=TestClient(create_app(self.config,self.keyfile,transport=httpx.MockTransport(self.fake)));self.client.__enter__();return self.client
    def search(self,engine='ragflow',**extra):return self.client.post('/v1/search',headers={'Authorization':'Bearer '+TOKEN},json={'engine':engine,'query':'fixture','limit':2,**extra})

class GatewayHTTPTests(HTTPFixture):
    def test_both_engines_scope_before_retrieval_and_no_employee_metadata(self):
        self.start()
        for engine in ['ragflow','weknora']:
            r=self.search(engine);self.assertEqual(r.status_code,200,r.text);self.assertEqual(set(r.json()),{'request_id','engine','status','evidence'});self.assertNotIn('employee-hidden-fixture',r.text)
    def test_missing_duplicate_and_wrong_bearer_rejected(self):
        self.start()
        for headers in [{},{'Authorization':'Bearer '+'Z'*48},[('Authorization','Bearer '+TOKEN),('Authorization','Bearer '+TOKEN)]]:
            r=self.client.post('/v1/search',headers=headers,json={'engine':'ragflow','query':'fixture'});self.assertEqual(r.status_code,401)
        self.assertEqual(self.fake.backend_calls,0)
    def test_body_identity_injection_not_echoed_and_headers_do_not_change_scope(self):
        self.start();r=self.search(user_id='employee-secret-injected');self.assertEqual(r.status_code,422);self.assertNotIn('employee-secret-injected',r.text)
        r=self.client.post('/v1/search',headers={'Authorization':'Bearer '+TOKEN,'X-User-ID':'other'},json={'engine':'ragflow','query':'fixture'});self.assertEqual(r.status_code,200)
    def test_identity_profile_endpoint_removed(self):
        self.start();self.assertEqual(self.client.get('/v1/me').status_code,404)
    def test_model_route_override_rejected(self):
        self.start();self.assertEqual(self.search(model_route='external-model').status_code,422);self.assertEqual(self.fake.backend_calls,0)
    def test_request_bound_and_strict_limit(self):
        self.start();self.assertEqual(self.search(query='x'*20000).status_code,413)
        for v in [True,0,11,1.5]:self.assertEqual(self.search(limit=v).status_code,422)
    def test_restricted_or_unapproved_never_calls_backend(self):
        self.cfg['catalog']['documents'][f'company:ragflow:{RD}']['approval_state']='pending';self.start();self.assertEqual(self.search().status_code,403);self.assertEqual(self.fake.backend_calls,0)
    def test_policy_change_in_flight_withholds_evidence(self):
        self.start()
        def change():self.cfg['principals']['fixed-alias']['active']=False;save(self.config,self.cfg)
        self.fake.on_backend=change;self.assertEqual(self.search().status_code,409)
    def test_config_failure_after_start_returns_503_without_details(self):
        self.start();self.config.write_text('{"secret":"should-not-echo"}');r=self.search();self.assertEqual(r.status_code,503);self.assertNotIn('should-not-echo',r.text)
    def test_unknown_chunk_document_or_library_rejects_entire_result(self):
        self.start()
        for field,value in [('document_id','f'*32),('dataset_id','c'*32)]:
            self.fake.backend_override={**chunk('ragflow'),field:value};self.assertEqual(self.search().status_code,502)
    def test_weknora_derived_results_refused(self):
        self.start();self.fake.backend_override={**chunk('weknora'),'chunk_type':'wiki'};self.assertEqual(self.search('weknora').status_code,502)
    def test_secret_reflection_is_withheld(self):
        self.start();self.fake.backend_override={**chunk('ragflow'),'content':KEYS['ragflow']};self.assertEqual(self.search().status_code,502)
    def test_positions_do_not_carry_arbitrary_metadata(self):
        self.start();self.fake.backend_override={**chunk('ragflow'),'positions':[{'employee_id':'employee-hidden-fixture'}]};r=self.search();self.assertEqual(r.status_code,200);self.assertEqual(r.json()['evidence'][0]['positions'],[]);self.assertNotIn('employee-hidden-fixture',r.text)
    def test_scope_over_200_is_not_silently_truncated(self):
        base=self.cfg['catalog']['documents'][f'company:ragflow:{RD}'];self.cfg['catalog']['documents']={f'company:ragflow:{i:032x}':{**base,'document_id':f'{i:032x}'} for i in range(201)};self.start();self.assertEqual(self.search().status_code,409);self.assertEqual(self.fake.backend_calls,0)
    def test_local_credentials_cannot_be_used_for_http_mcp(self):
        self.start();r=self.client.post('/v1/auth/check',headers={'Authorization':'Bearer '+TOKEN,'X-Knowledge-Transport':'http'});self.assertEqual(r.status_code,403)

class EnterpriseHTTPTests(HTTPFixture):
    def test_mcp_resource_configuration_must_match_expected_audience(self):
        self.start(True);h={'Authorization':'Bearer '+TOKEN,'X-Knowledge-Transport':'http','X-Knowledge-Resource':'https://other.fixture/mcp'}
        self.assertEqual(self.client.post('/v1/auth/check',headers=h).status_code,403)
        self.assertEqual(self.client.post('/v1/search',headers=h,json={'engine':'ragflow','query':'fixture'}).status_code,403);self.assertEqual(self.fake.backend_calls,0)
    def test_stdio_configuration_cannot_silently_use_enterprise_identity(self):
        self.start(True);r=self.client.post('/v1/search',headers={'Authorization':'Bearer '+TOKEN,'X-Knowledge-Transport':'stdio'},json={'engine':'ragflow','query':'fixture'});self.assertEqual(r.status_code,403);self.assertEqual(self.fake.backend_calls,0)
    def test_enterprise_pipeline_and_internal_id_never_in_response(self):
        self.start(True);r=self.search();self.assertEqual(r.status_code,200,r.text);self.assertNotIn('employee-hidden-fixture',r.text);self.assertNotIn('opaque-pairwise-subject',r.text);self.assertEqual(self.fake.validations,2)
    def test_warm_version_cache_still_validates_twice_and_no_query_cache(self):
        self.start(True);self.assertEqual(self.search().status_code,200);self.assertEqual(self.search().status_code,200);self.assertEqual(self.fake.snapshot_calls,1);self.assertEqual(self.fake.validations,4);self.assertEqual(self.fake.backend_calls,2)
    def test_l1_attributes_not_cached(self):
        self.fake.person['clearance']='L1';self.fake.catalog['documents'][f'company:ragflow:{RD}']['classification']='L1';self.start(True);self.assertEqual(self.search().status_code,200);self.assertEqual(self.search().status_code,200);self.assertEqual(self.fake.snapshot_calls,2)
    def test_authority_outage_never_returns_warm_cache(self):
        self.start(True);self.assertEqual(self.search().status_code,200);self.fake.fail=True;self.assertEqual(self.search().status_code,503);self.assertEqual(self.fake.backend_calls,1)
    def test_organization_or_policy_version_change_invalidates_scope(self):
        self.start(True);self.assertEqual(self.search().status_code,200);self.fake.version='v2';self.fake.person['groups']=[];self.assertEqual(self.search().status_code,403);self.assertEqual(self.fake.snapshot_calls,2);self.assertEqual(self.fake.backend_calls,1)
    def test_inflight_revocation_discards_whole_result(self):
        self.start(True);self.fake.invalidate=True;r=self.search();self.assertEqual(r.status_code,409);self.assertNotIn('fixture evidence',r.text)
    def test_revoked_oauth_token_after_retrieval_withholds_result(self):
        self.start(True);self.fake.changed_token=True;self.assertEqual(self.search().status_code,401)
    def test_wrong_audience_issuer_scope_and_expiration(self):
        self.start(True)
        for bad in [{'aud':'other-resource'},{'iss':'https://other.fixture'},{'scope':'profile'},{'exp':0},{'exp':True},{'active':1},{'nbf':time.time()+1000}]:
            with self.subTest(bad=bad):self.fake.claim_overrides=bad;self.assertEqual(self.search().status_code,403 if 'scope' in bad else 401)
        self.assertEqual(self.fake.backend_calls,0)
    def test_terminated_employee_denied_before_retrieval(self):
        self.start(True);self.fake.person['active']=False;self.assertEqual(self.search().status_code,403);self.assertEqual(self.fake.backend_calls,0)
    def test_changed_configuration_cannot_reuse_old_cached_grants(self):
        self.start(True);self.assertEqual(self.search().status_code,200);self.cfg['cache_ttl_seconds']=59;save(self.config,self.cfg);self.fake.person['groups']=[];self.assertEqual(self.search().status_code,403);self.assertEqual(self.fake.snapshot_calls,2)

if __name__=='__main__':unittest.main()

"""Bedrock 憑證與輸出邊界。 / Bedrock credential and output boundaries."""
import json
import pathlib
import sys
import tempfile
import types
import unittest
from unittest.mock import patch
import yaml
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]/'scripts'))
import review_provider as provider
import vibesec_provenance


class Bedrock(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.root = pathlib.Path(self.tmp.name)
        (self.root/'config/harness/roles').mkdir(parents=True)
        (self.root/'config/harness/roles/architecture.md').write_text('---\nprompt_version: architecture@2026-10-09.1\n---\nReview.')
        self.p = {'family':'anthropic','kind':'bedrock','aws_region':'us-east-1','api_key_env':'AWS_ACCESS_KEY_ID',
                  'model':'test-model','enabled':True,'allowed_data_classes':['internal'],'timeout_seconds':9}
        self._budget = {'max_calls_per_run': 400, 'max_calls_per_finding': 24}
        (self.root/'config/providers.yaml').write_text(yaml.safe_dump({'providers':{'bedrock':self.p}, 'rotation':{'budget':self._budget}}))
        self.env = {'AWS_ACCESS_KEY_ID':'synthetic-access','AWS_SECRET_ACCESS_KEY':'synthetic-secret','AWS_SESSION_TOKEN':'synthetic-token'}
        self.packet = {'output_contract':'finding-opinion', 'round':1}
        # 來源標記（#329）與簽章私鑰（#321）：本檔驗的是 Bedrock 憑證邊界；每次呼叫都封上有效標記並注入測試簽章私鑰
        self.prov_key = 'p' * 40
        import subprocess, vibesec_signing
        self.sign_key = self.root / 'test-signing-key'
        subprocess.run(['ssh-keygen', '-t', 'ed25519', '-N', '', '-f', str(self.sign_key), '-q'], check=True, timeout=30)
        self.sign_key.chmod(0o600)
        self.sign_env_key = vibesec_signing.SIGNING_KEY_ENV

    def call(self, classification='internal', env=None, kind='eval-fixture'):
        packet = vibesec_provenance.seal(self.packet, kind, self.prov_key.encode())
        env = {**(self.env if env is None else env), vibesec_provenance.PEPPER_ENV: self.prov_key,
               self.sign_env_key: str(self.sign_key), 'HOME': str(self.root)}
        return provider.call('bedrock','architecture',classification,packet,self.root,env)

    def test_no_network_for_disallowed_data_or_missing_secret(self):
        with patch.object(provider, '_bedrock') as backend:
            self.assertEqual(self.call('public', kind='review-packet')['state'], 'refused')
            self.assertEqual(self.call('confidential')['state'],'refused')
            self.assertEqual(self.call(env={'AWS_ACCESS_KEY_ID':'synthetic-access'})['state'],'missing')
            backend.assert_not_called()

    def test_packet_data_class_cannot_be_downgraded_by_cli_argument(self):
        with patch.object(provider, '_bedrock') as backend:
            self.packet['data_class'] = 'confidential'
            result = self.call('public')   # --data-class public，但審查包宣告 confidential
            self.assertEqual((result['state'], result['data_class']), ('refused', 'confidential'))
            self.packet['data_class'] = 'secret-ish'
            with self.assertRaises(ValueError):
                self.call('internal')
            backend.assert_not_called()

    def test_all_aws_credentials_are_redacted_in_results_and_rejections(self):
        reflected=' '.join(self.env.values())
        with patch.object(provider,'_bedrock',side_effect=[({'bad':reflected},'test',[]),
                         ({'verdict':'uncertain','rationale':reflected,'cited_evidence':[]},'test',[]) ]):
            result=self.call()
        self.assertEqual(result['state'],'ran')
        self.assertTrue(result['rejected_attempts'])
        for key in self.env.values():self.assertNotIn(key,json.dumps(result))

    def test_sdk_uses_explicit_identity_and_classifies_timeout(self):
        class SDKError(Exception):pass
        class SDKTimeout(SDKError):pass
        class ClientError(SDKError):pass
        exceptions=types.ModuleType('botocore.exceptions')
        for name,cls in [('BotoCoreError',SDKError),('ClientError',ClientError),('ConnectTimeoutError',SDKTimeout),('ReadTimeoutError',SDKTimeout)]:setattr(exceptions,name,cls)
        config=types.ModuleType('botocore.config');config.Config=lambda **kw:kw
        seen={}
        class Client:
            def converse(self,**kw):
                seen['request']=kw
                return {'output':{'message':{'content':[{'text':json.dumps({'verdict':'uncertain','rationale':'No evidence','cited_evidence':[]})}]}},'usage':{'inputTokens':3,'outputTokens':4}}
        class Session:
            def __init__(self,**kw):seen['identity']=kw
            def client(self,name,**kw):seen['config']=kw;return Client()
        boto=types.ModuleType('boto3');boto.Session=Session
        with patch.dict(sys.modules,{'boto3':boto,'botocore.config':config,'botocore.exceptions':exceptions}):
            result=self.call()
            self.assertEqual(result['state'],'ran')
            self.assertEqual(seen['identity']['aws_session_token'],self.env['AWS_SESSION_TOKEN'])
            self.assertEqual(seen['config']['config']['retries']['max_attempts'],0)
            self.assertNotIn('proxies',seen['config']['config'])   # 一般 provider 照環境變數走 proxy
            # #570：列在 rotation.sensitive_data_providers 的 provider 不經 proxy（proxies={}；botocore 只有 None 才讀環境變數）
            (self.root/'config/providers.yaml').write_text(yaml.safe_dump({'providers':{'bedrock':self.p},'rotation':{'sensitive_data_providers':['bedrock'],'budget':self._budget}}))
            self.assertEqual(self.call()['state'],'ran')
            self.assertEqual(seen['config']['config']['proxies'],{})
            (self.root/'config/providers.yaml').write_text(yaml.safe_dump({'providers':{'bedrock':self.p}, 'rotation':{'budget':self._budget}}))
            with patch.object(Client,'converse',side_effect=SDKTimeout()):
                self.assertEqual(self.call()['state'],'timeout')
            with patch.object(Client,'converse',return_value={'output':{'message':{'content':[{'text':'no JSON'}]}}}):
                self.assertEqual(self.call()['state'],'error')
            with patch.object(Client,'converse',return_value={'output':None}):
                self.assertEqual(self.call()['state'],'error')
            with patch.object(Client,'converse',return_value={'stopReason':'guardrail_intervened'}) as invoke:
                self.assertEqual(self.call()['state'],'error')
                self.assertEqual(invoke.call_count,1)

    def test_named_profile_is_used_only_when_explicit_keys_are_absent(self):
        exceptions=types.ModuleType('botocore.exceptions')
        for name in ('BotoCoreError','ClientError','ConnectTimeoutError','ReadTimeoutError'):setattr(exceptions,name,type(name,(Exception,),{}))
        config=types.ModuleType('botocore.config');config.Config=lambda **kw:kw
        seen=[];requests=[]
        class Client:
            def converse(self,**kw):
                requests.append(kw)
                return {'output':{'message':{'content':[{'text':json.dumps({'verdict':'uncertain','rationale':'r','cited_evidence':[]})}]}}}
        class Session:
            def __init__(self,**kw):seen.append(kw)
            def client(self,name,**kw):return Client()
        boto=types.ModuleType('boto3');boto.Session=Session
        profile_env={'AWS_PROFILE':'sso-profile'}
        with patch.dict(sys.modules,{'boto3':boto,'botocore.config':config,'botocore.exceptions':exceptions}):
            self.assertEqual(self.call(env=profile_env)['state'],'missing')   # 未設定 aws_profile_env → 不讀 AWS_PROFILE
            self.p['aws_profile_env']='AWS_PROFILE'
            (self.root/'config/providers.yaml').write_text(yaml.safe_dump({'providers':{'bedrock':self.p}, 'rotation':{'budget':self._budget}}))
            self.assertEqual(self.call(env=profile_env)['state'],'ran')
            self.assertEqual(seen[-1],{'profile_name':'sso-profile','region_name':'us-east-1'})
            self.assertEqual(self.call(env={**self.env,**profile_env})['state'],'ran')   # 明確金鑰優先
            self.assertEqual(seen[-1]['aws_access_key_id'],self.env['AWS_ACCESS_KEY_ID'])
            self.assertNotIn('profile_name',seen[-1])
            self.assertEqual(requests[-1]['inferenceConfig']['temperature'],0)
            self.p['temperature']=None   # temperature: null → 不送
            (self.root/'config/providers.yaml').write_text(yaml.safe_dump({'providers':{'bedrock':self.p}, 'rotation':{'budget':self._budget}}))
            self.assertEqual(self.call(env=profile_env)['state'],'ran')
            self.assertNotIn('temperature',requests[-1]['inferenceConfig'])
            with patch.object(Client,'converse',side_effect=RuntimeError('Bedrock: ValidationException')):
                self.assertEqual(self.call(env=profile_env)['note'],'Bedrock: ValidationException')   # 空 key 不得插入遮罩字元
        self.assertEqual(len(seen),4)

    def test_malformed_transport_response_is_recorded_as_error(self):
        self.p['kind']='openai_compatible'
        self.p['base_url']='https://model.example.invalid/v1'
        self._budget = {'max_calls_per_run': 400, 'max_calls_per_finding': 24}
        (self.root/'config/providers.yaml').write_text(yaml.safe_dump({'providers':{'bedrock':self.p}, 'rotation':{'budget':self._budget}}))
        for response in ({'choices':None}, {'choices':[None]}, {'choices':[{'message':None}]}, None):
            with self.subTest(response=response), patch.object(provider,'_post',return_value=response):
                result=self.call()
                self.assertEqual(result['state'],'error')
                self.assertIsNone(result['opinion'])

    def test_filter_or_truncation_does_not_trigger_format_retry(self):
        self.p.update(kind='openai_compatible',base_url='https://model.example.invalid/v1')
        self._budget = {'max_calls_per_run': 400, 'max_calls_per_finding': 24}
        (self.root/'config/providers.yaml').write_text(yaml.safe_dump({'providers':{'bedrock':self.p}, 'rotation':{'budget':self._budget}}))
        for finish in ('content_filter','content_filter: OTHER','length'):
            with patch.object(provider,'_post',return_value={'choices':[{'finish_reason':finish}]}) as post:
                result=self.call()
                self.assertEqual(result['state'],'error');self.assertIn(finish,result['note'])
                self.assertEqual(post.call_count,1)

    def test_invalid_json_is_not_stored_and_reflected_key_is_not_leaked(self):
        self.p.update(kind='openai_compatible',base_url='https://model.example.invalid/v1')
        self._budget = {'max_calls_per_run': 400, 'max_calls_per_finding': 24}
        (self.root/'config/providers.yaml').write_text(yaml.safe_dump({'providers':{'bedrock':self.p}, 'rotation':{'budget':self._budget}}))
        with patch.object(provider,'_post',return_value={'choices':[{'message':{'content':'invalid '+self.env['AWS_ACCESS_KEY_ID']}}]}):
            result=self.call()
        self.assertEqual(result['state'],'error')
        self.assertIsNone(result['rejected_attempts'][0]['response'])   # 無法解析的文字不保存（資料分級）
        self.assertNotIn(self.env['AWS_ACCESS_KEY_ID'],json.dumps(result))


if __name__=='__main__':unittest.main()

"""Registered dedicated tool and actual HTTPS form using disposable Chromium."""
import asyncio
from concurrent.futures import ThreadPoolExecutor
import contextvars
import base64
import json
from pathlib import Path
import re
from types import SimpleNamespace
from urllib.parse import urlsplit

import pytest
from playwright.sync_api import expect

from test_seed_backup import env, PHRASE, PASSWORD
from test_retained_login_browser import browser
from test_runtime_e2e import post
from secure_env_ingress.seed_tool import register_seed_tool
from secure_env_ingress import seed_backup as sb
from secure_env_ingress.delivery import Delivery


def registered(env,monkeypatch,*,owner='7',session='retained-login',delegated=False,secret_arg=False):
    runtime,settings,home,root,page,request,sup=env
    from gateway import session_context as sc
    from agent import delegation_context
    handlers={}
    ctx=SimpleNamespace(register_tool=lambda **kw:handlers.update({kw['name']:kw['handler']}))
    monkeypatch.setattr(runtime,'refresh',lambda settings:None,raising=False)
    monkeypatch.setattr(delegation_context,'is_delegated_child_context',lambda:delegated)
    deliveries=[]
    async def send(self,gateway,platform,chat,thread,text):
        deliveries.append(text)
        url=re.search(r'https://127\.0\.0\.1:\d+/e#[A-Za-z0-9_-]+',text).group()
        status,result=await asyncio.to_thread(post,settings,root,'/submit',dict(token=urlsplit(url).fragment,
            initData='',values=[PASSWORD,PASSWORD,'BACKUP']),timeout=8)
        assert status==200, result
        return {'success':True}
    monkeypatch.setattr(Delivery,'send_gateway',send)
    register_seed_tool(ctx,home,lambda _:settings,lambda _:runtime,lambda:object(),lambda:False)
    args=dict(request)
    if secret_arg:args['password']=PASSWORD
    tokens=sc.set_session_vars(platform='telegram',user_id=owner,chat_id='7',chat_type='dm',
        session_id=session,session_key='synthetic-backup',cron_session='')
    try:
        context=contextvars.copy_context()
        with ThreadPoolExecutor(max_workers=1) as pool:
            raw=pool.submit(context.run,lambda:asyncio.run(handlers['secure_seed_backup'](args,task_id=sup.task_id,session_id=sup.task_id))).result(timeout=30)
    finally:
        sc.clear_session_vars(tokens)
    return json.loads(raw),deliveries


def test_registered_tool_success_path_only(env,monkeypatch,caplog):
    result,deliveries=registered(env,monkeypatch)
    assert result['success'] and result['status']=='backed_up',result
    assert set(result)=={'success','status','path','account'}
    envelope=json.loads(Path(result['path']).read_bytes())
    assert json.loads(sb.restore_private(envelope,PASSWORD))['phrase']==PHRASE
    assert len(deliveries)==1
    assert PASSWORD not in json.dumps(result) and PHRASE not in json.dumps(result)
    assert PASSWORD not in deliveries[0] and PHRASE not in deliveries[0]
    assert PASSWORD not in caplog.text and PHRASE not in caplog.text


def test_full_plugin_additive_registration(env,monkeypatch):
    from generic_helpers import registered as plugin
    from gateway.run import _profile_runtime_scope
    from tools.registry import registry
    runtime,settings,home,*_=env
    with plugin(monkeypatch,home,settings=settings),_profile_runtime_scope(home,{}):
        entry=registry.get_entry('secure_seed_backup',scope=str(home))
        assert entry is not None
        params=entry.schema['parameters']
        assert params['additionalProperties'] is False
        assert set(params['required'])=={'parent','page_url','seed_selector','word_count','account'}
        assert not {'password','seed','code','js','endpoint','path'} & set(params['properties'])
        for name in ('secure_env_vault','secure_login_fill','secure_payment_fill','secure_operation'):
            assert registry.get_entry(name,scope=str(home)) is not None
        assert not (home/'seed-backups').exists()


@pytest.mark.parametrize('kwargs',[{'owner':'8'},{'session':'different'},{'delegated':True},{'secret_arg':True}])
def test_tool_refuses_unbound_owner_session_delegate_or_secret_args(env,monkeypatch,kwargs):
    result,deliveries=registered(env,monkeypatch,**kwargs)
    assert not result['success'] and not deliveries
    assert not (env[2]/'seed-backups').exists()


def test_https_frontend_download_contains_only_encrypted_artifact(env):
    runtime,settings,home,root,page,request,sup=env
    target=sb.capture(sup.task_id,request,lambda:None)
    page.context.route('https://127.0.0.1:*/**',lambda route:route.continue_())
    form=page.context.new_page()
    try:
        links=runtime.create_seed_backup(('telegram','7'),target)
        form.goto(links['url'])
        form.locator('#secret-0').wait_for()
        with form.expect_download(timeout=10000) as helper:
            form.locator('a[download="secure-env-seed-restore.html"]').click()
        helper_path=home/'restore.html'
        helper.value.save_as(helper_path)
        assert 'Recovery seed export' in form.locator('#intro').inner_text()
        assert request['page_url'] in form.locator('#operation-summary').inner_text()
        form.locator('#secret-0').fill(PASSWORD)
        form.locator('#secret-1').fill(PASSWORD)
        form.locator('#secret-2').fill('BACKUP')
        with form.expect_download(timeout=15000) as download:
            form.locator('#submit').click()
        payload=Path(download.value.path()).read_bytes()
        result=links['completion'].result(timeout=2)
        assert Path(result['path']).read_bytes()==payload
        assert json.loads(sb.restore_private(json.loads(payload),PASSWORD))['phrase']==PHRASE
        assert PASSWORD not in payload.decode() and PHRASE not in payload.decode()
        assert form.locator('a[download$=".senv-backup.json"]').inner_text()=='Download encrypted seed backup again'
        assert form.locator('#secret-0').input_value()==''
        assert form.locator('#secret-1').input_value()==''
        offline=page.context.browser.new_context()
        try:
            restored=offline.new_page()
            network=[]
            restored.on('request',lambda req:network.append(req.url))
            restored.goto(helper_path.as_uri())
            restored.locator('#file').set_input_files(result['path'])
            restored.locator('#password').fill('Wrong synthetic password')
            restored.locator('button[type=submit]').click()
            expect(restored.locator('#status')).to_contain_text('Unable to restore')
            assert restored.locator('#phrase').input_value()==''
            restored.locator('#password').fill(PASSWORD)
            restored.locator('button[type=submit]').click()
            expect(restored.locator('#status')).to_contain_text('Decrypted and authenticated locally')
            assert restored.locator('#phrase').input_value()==PHRASE
            assert not any(url.startswith(('https:','http:')) for url in network)
            restored.locator('#clear').click()
            assert restored.locator('#phrase').input_value()==''
        finally:
            offline.close()
    finally:
        form.close()
        target.lease.close()

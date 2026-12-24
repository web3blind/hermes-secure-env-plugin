"""Synthetic-only exact-parent capture, HTTPS approval and encrypted download."""
import base64
from dataclasses import replace
import json
from pathlib import Path
import time
from urllib.parse import urlsplit

import pytest

from test_retained_login_browser import browser
from test_runtime_e2e import make_runtime, post
from secure_env_ingress import seed_backup as sb

PHRASE='abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about'
PASSWORD='Synthetic backup password only! 2026'


@pytest.fixture
def env(browser,tmp_path,monkeypatch):
    runtime,settings,home,root=make_runtime(tmp_path,mini=False)
    monkeypatch.setenv('HERMES_HOME',str(home))
    url='https://a.test/export-recovery'
    browser.pages[url]='<textarea id=seed>'+PHRASE+'</textarea>'
    page=browser.context.new_page()
    page.goto(url)
    session=browser.context.new_cdp_session(page)
    parent=session.send('Target.getTargetInfo')['targetInfo']['targetId']
    session.detach()
    request=dict(parent=parent,page_url=url,seed_selector='#seed',word_count=12,account='fixture.near')
    try:
        yield runtime,settings,home,root,page,request,browser.sup
    finally:
        runtime.close()
        page.close()


def acquire(env,guard=lambda:None):
    *_,request,sup=env
    return sb.capture(sup.task_id,request,guard)


def test_https_approval_download_restore_replay_no_leak(env,caplog):
    runtime,settings,home,root,page,request,sup=env
    target=acquire(env)
    try:
        links=runtime.create_seed_backup(('telegram','7'),target)
        token=urlsplit(links['url']).fragment
        status,session=post(settings,root,'/session',dict(token=token,initData=''))
        assert status==200 and session['kind']=='seed_backup'
        assert request['page_url'] in session['summary'] and request['seed_selector'] in session['summary']
        # Consent issuance/discovery did not read or mutate the secret.
        assert not (home/'seed-backups').exists()
        status,result=post(settings,root,'/submit',dict(token=token,initData='',values=[PASSWORD,PASSWORD,'BACKUP']),timeout=8)
        assert status==200, result
        assert result['backed_up'] is True
        completion=links['completion'].result(timeout=1)
        assert set(completion)=={'status','path','account'} and completion['status']=='backed_up'
        path=Path(completion['path'])
        payload=base64.b64decode(result['download']['data'])
        assert path.read_bytes()==payload
        assert path.stat().st_mode&0o777==0o600
        assert path.parent.stat().st_mode&0o777==0o700
        envelope=json.loads(payload)
        restored=json.loads(sb.restore_private(envelope,PASSWORD))
        assert restored=={'phrase':PHRASE,'account':'fixture.near','page_url':request['page_url']}
        with pytest.raises(Exception):
            sb.restore_private(envelope,'wrong password, synthetic only')
        tampered=dict(envelope,aad=envelope['aad']+'x')
        with pytest.raises(Exception):
            sb.restore_private(tampered,PASSWORD)
        assert PHRASE not in payload.decode() and PASSWORD not in payload.decode()
        assert PHRASE not in json.dumps(completion) and PASSWORD not in json.dumps(completion)
        assert PHRASE not in caplog.text and PASSWORD not in caplog.text and token not in caplog.text
        assert page.locator('#seed').input_value()==PHRASE
        with pytest.raises(Exception):
            runtime.submit(token,'',[PASSWORD,PASSWORD,'BACKUP'])
        assert not (home/'vault').exists() and not (home/'.env').exists()
    finally:
        target.lease.close()


@pytest.mark.parametrize('change',['replacement','navigation','expiry','cancelled','human_lease'])
def test_retained_destination_refusal(env,change):
    target=acquire(env)
    runtime,settings,home,root,page,request,sup=env
    try:
        if change=='replacement':
            # Synthetic constant markup deliberately replaces the retained node.
            page.evaluate("document.querySelector('#seed').outerHTML='<textarea id=seed>'+"+json.dumps(PHRASE)+"+'</textarea>'")
        elif change=='navigation':
            page.goto('https://a.test/elsewhere')
        elif change=='expiry':
            target=replace(target,expires=time.monotonic()-1)
        elif change=='cancelled':
            target.parent_session.transport.scope_guard=lambda: (_ for _ in ()).throw(ValueError('cancelled'))
        else:
            # Invalidate the captured human lease epoch, not the current tab.
            target.parent_session.transport.lease_check=lambda: (_ for _ in ()).throw(ValueError('human lease changed'))
        with pytest.raises(Exception):
            sb.export_private(target,PASSWORD,home,lambda:None)
        assert not (home/'seed-backups').exists()
    finally:
        target.lease.close()


@pytest.mark.parametrize('values',[[PASSWORD,PASSWORD+'x','BACKUP'],[PASSWORD,PASSWORD,'no'],['short','short','BACKUP']])
def test_rejected_password_or_approval_consumes_without_export(env,values):
    runtime,settings,home,root,*_=env
    target=acquire(env)
    try:
        links=runtime.create_seed_backup(('telegram','7'),target)
        token=urlsplit(links['url']).fragment
        assert post(settings,root,'/submit',dict(token=token,initData='',values=values))[0]==400
        assert links['completion'].result()['status']=='rejected'
        assert not (home/'seed-backups').exists()
        assert post(settings,root,'/session',dict(token=token,initData=''))[0]==410
    finally:
        target.lease.close()


@pytest.mark.parametrize('change',['wrong_url','wrong_parent','body','wrong_count','secret_arg','query'])
def test_discovery_invalid_public_descriptor(env,change):
    runtime,settings,home,root,page,request,sup=env
    request=dict(request)
    if change=='wrong_url': request['page_url']='https://a.test/other'
    if change=='wrong_parent': request['parent']='NONEXISTENT'
    if change=='body': request['seed_selector']='body'
    if change=='wrong_count': request['word_count']=11
    if change=='secret_arg': request['password']=PASSWORD
    if change=='query': request['page_url']+='?token=public-not-secret'
    with pytest.raises(Exception):
        sb.capture(sup.task_id,request,lambda:None)
    assert not (home/'seed-backups').exists()


def test_symlink_and_permissions_refuse_private_file(env,tmp_path):
    _,_,home,*_=env
    elsewhere=tmp_path/'elsewhere'
    elsewhere.mkdir()
    (home/'seed-backups').symlink_to(elsewhere,target_is_directory=True)
    with pytest.raises(Exception):
        sb._save_private(home,b'encrypted synthetic only',lambda:None)
    assert list(elsewhere.iterdir())==[]
    (home/'seed-backups').unlink()
    (home/'seed-backups').mkdir(mode=0o755)
    with pytest.raises(Exception):
        sb._save_private(home,b'encrypted synthetic only',lambda:None)


def test_cancel_expiry_wrong_owner_before_secret_entry(env):
    runtime,settings,home,root,*_=env
    target=acquire(env)
    try:
        with pytest.raises(Exception):runtime.create_seed_backup(('telegram','8'),target)
        links=runtime.create_seed_backup(('telegram','7'),target)
        runtime.cancel_group(links['group_id'])
        assert links['completion'].result()['status']=='cancelled'
        with pytest.raises(Exception):
            runtime.session(urlsplit(links['url']).fragment,'')
    finally:
        target.lease.close()

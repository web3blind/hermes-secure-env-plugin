"""Revocation fences and explicit multi-word targets, all synthetic."""
from concurrent.futures import ThreadPoolExecutor
import json
import threading
from urllib.parse import urlsplit

import pytest

from test_seed_backup import env, PHRASE, PASSWORD
from test_retained_login_browser import browser
from secure_env_ingress import seed_backup as sb
from secure_env_ingress import runtime_seed


def test_public_before_send_revokes_encrypt_before_dispatch(env,monkeypatch):
    runtime,settings,home,root,page,request,sup=env
    revoked=threading.Event()
    def guard():
        if revoked.is_set():raise ValueError('revoked')
    target=sb.capture(sup.task_id,request,guard)
    original=target.parent_session.sup.call
    admissions=[]
    def call(method,params=None,*,session_id=None,timeout=None,before_send=None):
        if params and params.get('functionDeclaration')==sb.ENCRYPT_JS:
            # The protected request contains password only, never raw phrase.
            assert PHRASE not in json.dumps(params)
            revoked.set()
            admissions.append(before_send is not None)
        return original(method,params,session_id=session_id,timeout=timeout,before_send=before_send)
    monkeypatch.setattr(target.parent_session.sup,'call',call)
    try:
        with pytest.raises(Exception):sb.export_private(target,PASSWORD,home,guard)
        assert admissions==[True]
        assert not (home/'seed-backups').exists()
    finally:target.lease.close()


def test_concurrent_owner_cancellation_revokes_before_private_save(env,monkeypatch):
    runtime,settings,home,root,page,request,sup=env
    target=sb.capture(sup.task_id,request,lambda:None)
    started,proceed=threading.Event(),threading.Event()
    original=runtime_seed.export_private
    def blocked(*args,**kwargs):
        started.set()
        assert proceed.wait(8)
        return original(*args,**kwargs)
    monkeypatch.setattr(runtime_seed,'export_private',blocked)
    try:
        links=runtime.create_seed_backup(('telegram','7'),target)
        token=urlsplit(links['url']).fragment
        with ThreadPoolExecutor(max_workers=2) as pool:
            submission=pool.submit(runtime.submit,token,'',[PASSWORD,PASSWORD,'BACKUP'])
            assert started.wait(8)
            active=runtime._seed_active
            cancellation=pool.submit(runtime.cancel,('telegram','7'))
            assert active[2].wait(2)
            proceed.set()
            with pytest.raises(Exception):submission.result(timeout=8)
            cancellation.result(timeout=8)
        assert links['completion'].result()['status']!='backed_up'
        assert not (home/'seed-backups').exists()
    finally:
        proceed.set()
        target.lease.close()


def test_explicit_word_cells_in_dom_order_are_supported(env):
    runtime,settings,home,root,page,request,sup=env
    page.evaluate("words=>{document.body.replaceChildren(...words.map(w=>{const e=document.createElement('span');e.className='word';e.textContent=w;return e}))}",PHRASE.split())
    request=dict(request,seed_selector='.word')
    target=sb.capture(sup.task_id,request,lambda:None)
    try:
        outcome,_=sb.export_private(target,PASSWORD,home,lambda:None)
        from pathlib import Path
        assert json.loads(sb.restore_private(json.loads(Path(outcome['path']).read_bytes()),PASSWORD))['phrase']==PHRASE
    finally:target.lease.close()


def test_seed_wrong_word_count_never_writes(env):
    runtime,settings,home,root,page,request,sup=env
    request=dict(request,word_count=24)
    target=sb.capture(sup.task_id,request,lambda:None)
    try:
        with pytest.raises(Exception):sb.export_private(target,PASSWORD,home,lambda:None)
        assert not (home/'seed-backups').exists()
    finally:target.lease.close()

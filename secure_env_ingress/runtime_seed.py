"""Dedicated seed-backup HTTPS capability; never an operations consumer."""
import contextvars
from concurrent.futures import Future
import os
import threading
import time
from typing import Any

from .server import HTTPError, HTTPSFormServer
from .seed_backup import KEYS, SeedTarget, export_private
from .tls import create_server_ssl_context
from .vault_ingress import assert_profile_home


class SeedRuntime:
    def create_seed_backup(self: Any, owner, target):
        with self._lock:
            if self._closed or owner not in self.config.owners or owner[0]!='telegram' or not isinstance(target,SeedTarget):
                raise HTTPError(403,'denied')
            assert_profile_home(self.home)
            target.check()
            self._tls()
            self._leader.acquire()
            try:
                if self._server is None:
                    context=create_server_ssl_context(self.config.cert_path,self.config.key_path,
                        expected_ip=self.config.public_ip,trust_roots=self._trust_roots)
                    self._server=HTTPSFormServer((self.config.listen_host,self.config.listen_port),context,self)
                    self._server.start()
                browser,_=self._store.issue_pair(platform=owner[0],user_id=owner[1],hermes_home=self.home,
                    profile_name='seed_backup',allowed_keys=KEYS,target_id=(id(target),os.getuid()),
                    ttl_seconds=min(self.config.ttl_seconds,240))
                self._finish_completion('superseded')
                self._targets={browser.group_id:target}
                self._seed_context=(browser.group_id,contextvars.copy_context())
                self._seed_active=(browser.group_id,owner,threading.Event())
                completion=Future()
                self._completion=(browser.group_id,completion)
                if self._monitor is None or not self._monitor.is_alive():
                    self._stop.clear()
                    self._monitor=threading.Thread(target=self._watch,daemon=True,name='secure-env-expiry')
                    self._monitor.start()
                return {'url':f'{self._origin()}/e#{browser.token}','group_id':browser.group_id,
                    'completion':completion,'expires_at':min(browser.expires_at,target.expires)}
            except Exception:
                self._stop_listener()
                raise

    def _submit_seed_backup(self: Any, token, claim, target, values):
        consumed=self._store.consume(token,mode='browser',platform=claim.platform,user_id=claim.user_id,
            hermes_home=self.home,profile_name='seed_backup',allowed_keys=KEYS,target_id=(id(target),os.getuid()))
        if consumed is None:
            raise HTTPError(410,'invalid_session')
        self._targets.pop(claim.group_id,None)
        bound=getattr(self,'_seed_context',None)
        active=self._seed_active
        if (bound is None or bound[0]!=claim.group_id or claim.platform!='telegram'
                or active is None or active[0]!=claim.group_id
                or (claim.platform,claim.user_id) not in self.config.owners
                or not isinstance(values,list) or len(values)!=3 or any(not isinstance(v,str) for v in values)
                or values[0]!=values[1] or not 16<=len(values[0])<=1024 or values[2]!='BACKUP'):
            self._finish_completion('rejected',claim.group_id)
            raise HTTPError(400,'invalid_values')
        def execute():
            def guard():
                if self._closed or active[2].is_set() or time.monotonic()>=min(claim.expires_at,target.expires):
                    raise ValueError('request expired')
                assert_profile_home(self.home)
                target.parent_session.transport.check()
            original=target.parent_session.transport.scope_guard
            def dispatch_guard():
                original()
                if active[2].is_set() or time.monotonic()>=min(claim.expires_at,target.expires):
                    raise ValueError('request revoked')
            target.parent_session.transport.scope_guard=dispatch_guard
            try:
                return export_private(target,values[0],self.home,guard)
            finally:
                target.parent_session.transport.scope_guard=original
        try:
            outcome,response=bound[1].copy().run(execute)
            self._finish_completion(outcome.pop('status'),claim.group_id,**outcome)
            return response
        except Exception:
            self._finish_completion('rejected',claim.group_id)
            raise HTTPError(409,'backup_unconfirmed') from None

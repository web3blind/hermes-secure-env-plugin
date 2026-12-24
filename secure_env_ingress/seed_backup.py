"""Narrow retained seed export. Only ciphertext crosses the captured CDP wire."""
from dataclasses import dataclass
import base64
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import stat
import time
from urllib.parse import urlsplit

KEYS = ('Backup encryption password', 'Repeat backup encryption password', 'Type BACKUP to approve this exact export')
FORMAT = 'secure-env-seed-backup-v1'
ITERATIONS = 600000

# This code runs in our retained isolated world, never in browser_exec. Discovery
# retains elements without reading values; encryption is the first secret read.
RETAIN_JS = r'''function(selector,url,count){
 if(location.href!==url)throw Error('refused');
 const matches=document.querySelectorAll(selector);
 if(matches.length!==1 && matches.length!==count)throw Error('refused');
 const nodes=Array.from(matches);
 if(nodes.some(e=>['HTML','BODY','SCRIPT','IFRAME','FORM'].includes(e.tagName)))throw Error('refused');
 return {nodes,url,count,document,valid(){return location.href===this.url && this.document===document && this.nodes.every(e=>e.isConnected && e.ownerDocument===document)}};
}'''
ENCRYPT_JS = r'''async function(password,meta){
 if(!this.valid())throw Error('refused');
 const enc=new TextEncoder();
 const text=this.nodes.map(e=>('value' in e ? e.value : e.textContent)).join(' ').trim();
 if(text.length>512)throw Error('refused');
 const words=text.split(/\s+/);
 if(words.length!==this.count || words.some(w=>!(/^[a-z]{1,16}$/).test(w)))throw Error('refused');
 const phrase=words.join(' ');
 const salt=crypto.getRandomValues(new Uint8Array(16));
 const iv=crypto.getRandomValues(new Uint8Array(12));
 const material=await crypto.subtle.importKey('raw',enc.encode(password),'PBKDF2',false,['deriveKey']);
 const key=await crypto.subtle.deriveKey({name:'PBKDF2',salt,iterations:600000,hash:'SHA-256'},material,{name:'AES-GCM',length:256},false,['encrypt','decrypt']);
 const clear=enc.encode(JSON.stringify({phrase,account:meta.account,page_url:meta.page_url}));
 const cipher=await crypto.subtle.encrypt({name:'AES-GCM',iv,additionalData:enc.encode(meta.aad)},key,clear);
 const restored=await crypto.subtle.decrypt({name:'AES-GCM',iv,additionalData:enc.encode(meta.aad)},key,cipher);
 if(!this.valid() || new TextDecoder().decode(restored)!==new TextDecoder().decode(clear))throw Error('refused');
 const b64=a=>btoa(String.fromCharCode(...new Uint8Array(a)));
 const digest=await crypto.subtle.digest('SHA-256',clear);
 return {salt:b64(salt),iv:b64(iv),ciphertext:b64(cipher),digest:b64(digest)};
}'''


def validate_request(args):
    required = {'parent', 'page_url', 'seed_selector', 'word_count', 'account'}
    if not isinstance(args, dict) or set(args) != required:
        raise ValueError('invalid request')
    for key, maximum in (('parent',100),('page_url',512),('seed_selector',256),('account',128)):
        value = args[key]
        if not isinstance(value,str) or not 1 <= len(value) <= maximum or not value.isascii() or any(ord(c)<32 for c in value):
            raise ValueError('invalid request')
    from .vault_ingress import strict_origin
    from .exact_code import selector
    url = urlsplit(args['page_url'])
    strict_origin(url.scheme + '://' + url.netloc)
    if url.username or url.password or url.query or url.fragment:
        raise ValueError('page URL must not carry credentials, query or fragment')
    selector(args['seed_selector'])
    if type(args['word_count']) is not int or args['word_count'] not in (12,15,18,21,24):
        raise ValueError('invalid word count')
    if not re.fullmatch(r'[A-Za-z0-9_.:@-]{1,128}',args['account']):
        raise ValueError('invalid public account')
    return dict(args)


@dataclass(frozen=True)
class SeedTarget:
    request: dict
    parent_session: object
    lease: object
    obj: str
    expires: float

    def check(self):
        if time.monotonic() >= self.expires:
            raise ValueError('expired')
        self.parent_session.check()
        from .nested_code import _invoke
        if _invoke(self.parent_session.transport,self.parent_session.sid,self.obj,'function(){return this.valid()}').get('value') is not True:
            raise ValueError('destination changed')

    @property
    def summary(self):
        r=self.request
        return ('Export recovery seed from '+r['page_url']+'; exact parent '+r['parent']+
                '; selector '+r['seed_selector']+'; '+str(r['word_count'])+' words. Public account label: '+r['account']+
                ' (not ownership-verified). Encrypt and download; no transactions. Keep this password offline; it cannot be recovered.')


def capture(task, args, guard):
    from .code_targets import _supervisor, _call
    from .parent_session import ParentSession
    from . import nested_code as nc
    args = validate_request(args)
    guard()
    ps = ParentSession(_supervisor(task),args['parent'])
    lease = nc._Lease(ps.transport)
    lease.parent_session = ps
    ps.transport.scope_guard = guard
    try:
        sid = ps.sid
        root = _call(ps.transport,'Page.getFrameTree',{},sid)['result']['frameTree']['frame']['id']
        _, context = nc._context(ps.transport,sid,root,lease)
        document = lease.keep(sid,nc._eval(ps.transport,sid,context,'document')['objectId'])
        result = nc._invoke(ps.transport,sid,document,RETAIN_JS,(args['seed_selector'],args['page_url'],args['word_count']),False)
        obj = lease.keep(sid,result['objectId'])
        target = SeedTarget(args,ps,lease,obj,time.monotonic()+240)
        target.check()
        return target
    except BaseException:
        lease.close()
        raise


def _decode(value, length=None):
    if not isinstance(value,str) or len(value)>8192:
        raise ValueError('invalid backup')
    raw=base64.b64decode(value,validate=True)
    if length is not None and len(raw)!=length:
        raise ValueError('invalid backup')
    return raw


def restore_private(envelope, password):
    """Offline restoration primitive. Call only from protected code, never tools."""
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
    from cryptography.hazmat.primitives import hashes
    if (not isinstance(envelope,dict) or set(envelope)!={'format','iterations','aad','salt','iv','ciphertext'}
            or envelope['format']!=FORMAT or envelope['iterations']!=ITERATIONS
            or not isinstance(envelope['aad'],str) or len(envelope['aad'])>2048):
        raise ValueError('invalid backup')
    key=PBKDF2HMAC(algorithm=hashes.SHA256(),length=32,salt=_decode(envelope['salt'],16),iterations=ITERATIONS).derive(password.encode('utf-8'))
    return AESGCM(key).decrypt(_decode(envelope['iv'],12),_decode(envelope['ciphertext']),envelope['aad'].encode('utf-8'))


def _save_private(home, payload, guard):
    """Pin directory descriptors; no caller path, symlinks, overwrites or plaintext."""
    from .vault_ingress import assert_profile_home
    assert_profile_home(home)
    flags=os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW
    root=os.open(home,flags)
    directory=None
    name='seed-'+secrets.token_hex(16)+'.senv-backup.json'
    try:
        try:
            os.mkdir('seed-backups',0o700,dir_fd=root)
        except FileExistsError:
            pass
        directory=os.open('seed-backups',flags,dir_fd=root)
        info=os.fstat(directory)
        if info.st_uid!=os.getuid() or stat.S_IMODE(info.st_mode)!=0o700:
            raise ValueError('unsafe backup directory')
        guard()
        fd=os.open(name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=directory)
        try:
            with os.fdopen(fd,'wb') as stream:
                stream.write(payload)
                stream.flush()
                os.fsync(stream.fileno())
            guard()
            with os.fdopen(os.open(name,os.O_RDONLY|os.O_NOFOLLOW,dir_fd=directory),'rb') as stream:
                if stream.read()!=payload:
                    raise ValueError('backup readback failed')
            os.fsync(directory)
        except BaseException:
            os.unlink(name,dir_fd=directory)
            raise
        return str(Path(home)/'seed-backups'/name)
    finally:
        if directory is not None:
            os.close(directory)
        os.close(root)


def export_private(target, password, home, guard):
    """Human HTTPS callback only; metadata completion contains no ciphertext."""
    from .code_targets import _call
    from .nested_code import _result
    from .bound_cdp import dispatch_scope
    if not isinstance(password,str) or not 16<=len(password)<=1024:
        raise ValueError('invalid password')
    from .redaction_compat import register_context_secret
    register_context_secret(password, kind='secret')
    target.check()
    aad=json.dumps({'format':FORMAT,**target.request},sort_keys=True,separators=(',',':'))
    with dispatch_scope(target.expires):
        response=_call(target.parent_session.transport,'Runtime.callFunctionOn',{
            'objectId':target.obj,'functionDeclaration':ENCRYPT_JS,
            'arguments':[{'value':password},{'value':{'account':target.request['account'],'page_url':target.request['page_url'],'aad':aad}}],
            'awaitPromise':True,'returnByValue':True},target.parent_session.sid)
    result=_result(response).get('value')
    if not isinstance(result,dict) or set(result)!={'salt','iv','ciphertext','digest'}:
        raise ValueError('export unconfirmed')
    envelope={'format':FORMAT,'iterations':ITERATIONS,'aad':aad,**{k:result[k] for k in ('salt','iv','ciphertext')}}
    clear=restore_private(envelope,password)
    if not hmac.compare_digest(hashlib.sha256(clear).digest(),_decode(result['digest'],32)):
        raise ValueError('restore verification failed')
    restored=json.loads(clear)
    if (set(restored)!={'phrase','account','page_url'} or restored['account']!=target.request['account']
            or restored['page_url']!=target.request['page_url'] or len(restored['phrase'].split())!=target.request['word_count']):
        raise ValueError('restore verification failed')
    del clear, restored
    guard()
    target.check()
    payload=(json.dumps(envelope,sort_keys=True,indent=2)+'\n').encode('utf-8')
    path=_save_private(home,payload,guard)
    return {'status':'backed_up','path':path,'account':target.request['account']}, {'backed_up':True,'download':{'name':Path(path).name,'data':base64.b64encode(payload).decode('ascii')}}

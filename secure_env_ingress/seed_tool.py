"""Dedicated reviewed tool entry point; no secret-valued arguments."""
import asyncio
import json
from pathlib import Path
import threading
import time

from .seed_backup import capture, validate_request
from .vault_ingress import assert_profile_home
from .config import configured_owners
from .delivery import Delivery


def register_seed_tool(ctx, home, read_settings, runtime_for, gateway_getter, is_closed):
    async def tool(args, *, task_id=None, session_id=None, **_kwargs):
        from gateway import session_context as sc
        from agent.delegation_context import is_delegated_child_context
        from hermes_constants import get_hermes_home, profile_name_for_home
        from .bound_cdp import acquisition_scope
        cancelled=threading.Event()
        target=links=runtime=creation=acquisition=None
        variables=(sc._SESSION_PLATFORM,sc._CRON_SESSION,sc._SESSION_ID,sc._SESSION_KEY,
            sc._SESSION_USER_ID,sc._SESSION_CHAT_ID,sc._SESSION_THREAD_ID,sc._SESSION_CHAT_TYPE,sc._SESSION_PROFILE)
        def bound(v):
            value=v.get()
            return None if value is sc._UNSET else value
        frozen=tuple(bound(v) for v in variables)
        def guard():
            if (is_closed() or cancelled.is_set() or is_delegated_child_context()
                    or tuple(bound(v) for v in variables)!=frozen or Path(get_hermes_home())!=home):
                raise ValueError('session changed')
            assert_profile_home(home)
        try:
            args=validate_request(args)
            expected=profile_name_for_home(home) or 'default'
            settings=read_settings(home)
            if (is_closed() or is_delegated_child_context() or frozen[0]!='telegram' or frozen[1]!=''
                    or not task_id or frozen[2]!=task_id or session_id and session_id!=task_id
                    or not frozen[3] or not isinstance(frozen[4],str) or not frozen[4].isascii()
                    or not frozen[4].isdecimal() or ('telegram',frozen[4]) not in configured_owners(settings)
                    or not frozen[5] or not str(frozen[5]).lstrip('-').isdecimal()
                    or frozen[7] not in ('dm','group','forum')
                    or frozen[8] not in ((expected,'') if expected=='default' else (expected,))):
                raise ValueError('session refused')
            guard()
            gateway=gateway_getter()
            if gateway is None:
                raise ValueError('gateway unavailable')
            delivery=Delivery(settings.get('delivery','this_chat'),home)
            delivery.target('telegram',str(frozen[5]),str(frozen[6] or ''))
            def acquire():
                with acquisition_scope(cancelled):
                    return capture(task_id,args,guard)
            acquisition=asyncio.create_task(asyncio.to_thread(acquire))
            target=await asyncio.shield(acquisition)
            runtime=runtime_for(home)
            runtime.refresh(settings)
            creation=asyncio.create_task(asyncio.to_thread(runtime.create_seed_backup,('telegram',frozen[4]),target))
            links=await asyncio.shield(creation)
            guard()
            text=('One-time HTTPS encrypted seed backup: '+links['url']+'. '+target.summary+
                  ' Anyone with this bearer link can authorize export. Use only a private trusted chat. Enter a new strong backup password only on HTTPS, never in chat. Download the encrypted file before closing the form.')
            await asyncio.wait_for(delivery.send_gateway(gateway,'telegram',str(frozen[5]),str(frozen[6] or ''),text),
                timeout=min(18,max(0,links['expires_at']-time.monotonic())))
            try:
                outcome=await asyncio.wait_for(asyncio.shield(asyncio.wrap_future(links['completion'])),
                    timeout=max(0,links['expires_at']-time.monotonic()))
            except asyncio.TimeoutError:
                await asyncio.to_thread(runtime.cancel_group,links['group_id'])
                outcome=links['completion'].result()
            if outcome.get('status')=='backed_up':
                return json.dumps({'success':True,'status':'backed_up','path':outcome['path'],'account':outcome['account']})
            return json.dumps({'success':False,'status':outcome.get('status','rejected')})
        except asyncio.CancelledError:
            cancelled.set()
            raise
        except Exception:
            return json.dumps({'success':False,'status':'backup_unconfirmed'})
        finally:
            cancelled.set()
            if acquisition is not None and target is None:
                try:
                    target=await asyncio.shield(acquisition)
                except Exception:
                    pass
            if creation is not None and links is None:
                try:
                    links=await asyncio.shield(creation)
                except Exception:
                    pass
            if runtime and links and not links['completion'].done():
                await asyncio.shield(asyncio.to_thread(runtime.cancel_group,links['group_id']))
            if target is not None:
                await asyncio.shield(asyncio.to_thread(target.lease.close))

    ctx.register_tool(name='secure_seed_backup',toolset='browser',is_async=True,handler=tool,
        schema={'name':'secure_seed_backup','description':
            'Protected encrypted recovery-seed backup from an explicit existing parent and exact HTTPS page URL. No seed/password arguments or browser_exec extraction. Top-document retained selector only (one phrase element or declared word-count elements in DOM order); no reveal clicks, crawler, frame search or transactions. The owner approves on a one-use HTTPS form and enters a new encryption password there twice. Encrypts in an isolated world; privately restore-verifies and saves a 0600 encrypted artifact, with encrypted download on the HTTPS form. Only path/status/public declared account label return here. Does not verify BIP39 checksum or account ownership. Never retry unknown automatically.',
            'parameters':{'type':'object','additionalProperties':False,
                'required':['parent','page_url','seed_selector','word_count','account'],
                'properties':{
                    'parent':{'type':'string','maxLength':100},
                    'page_url':{'type':'string','maxLength':512,'description':'Exact HTTPS URL without query/fragment; no origin search'},
                    'seed_selector':{'type':'string','maxLength':256,'description':'Explicit narrow seed container or ordered word elements, never html/body/form'},
                    'word_count':{'type':'integer','enum':[12,15,18,21,24]},
                    'account':{'type':'string','maxLength':128,'description':'Public account label only; never a private key or seed'}}}})

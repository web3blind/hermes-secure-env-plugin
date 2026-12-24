"""Public, platform-independent Hermes gateway registration."""
import asyncio
import copy
import hashlib
import json
import time
import threading
from contextvars import ContextVar
from dataclasses import dataclass, field
from pathlib import Path

from .command import SAFE_USAGE, SAFE_ERROR, DIRECT_USAGE, BOOTSTRAP_GUIDANCE, parse_request
from .config import ConfigError, configured_owners, owner_identity
from .setup_handoff import SETUP_REQUEST, bootstrap_owner_ids, setup_paused
from .vault_ingress import capture_login_target, assert_profile_home
from .code_targets import CodeSelection
from .delivery import Delivery

SETTING_KEYS = ('public_ip', 'listen_host', 'listen_port', 'ttl_seconds',
                'allowed_telegram_user_ids', 'allowed_owners', 'profiles', 'cert_path',
                'key_path', 'tls_dir', 'safety_seconds', 'mini_app_enabled', 'delivery')
_CAPTURE = ContextVar('secure_env_gateway_command', default=None)

@dataclass
class Captured:
    home: Path
    args: str
    owner: tuple[str, str]
    session_key: str
    task: object = field(repr=False)
    used: bool = False
    lock: threading.Lock = field(default_factory=threading.Lock, repr=False)
    source_chat: str = ''
    source_thread: str = ''
    gateway: object = field(default=None, repr=False)

    def consume(self, args: str, home: Path) -> bool:
        with self.lock:
            if self.used or self.args != args or self.home != home or self.task is not asyncio.current_task():
                return False
            self.used = True
            return True

class _CodeChoice:
    """Own a thread result until atomic handler handoff or loop-free retirement."""
    def __init__(self, selection, batch):
        self.selection, self.batch = selection, batch
        self.lock = threading.Lock()
        self.finished = self.cancelled = False
        self.result = None

    def run(self, *args, **kwargs):
        # Never return the target through the cancellable asyncio wrapper.
        result = None
        try:
            result = self.selection.choose(*args, batch=self.batch, **kwargs)
        finally:
            with self.lock:
                self.finished = True
                cancelled = self.cancelled
                if not cancelled:
                    self.result = result
            if cancelled:
                self._retire(result)

    def take(self):
        with self.lock:
            result, self.result = self.result, None
            return result

    def cancel(self):
        with self.lock:
            if self.cancelled:
                return
            self.cancelled = True
            self.batch.set()
            if not self.finished:
                # The actual worker retires its result, even with no event loop.
                return
            result, self.result = self.result, None
        # Do not block the loop on CDP/cache locks or depend on its executor.
        threading.Thread(target=self._retire, args=(result,), daemon=True).start()

    def _retire(self, result):
        try:
            self.selection.cancel_batch(self.batch)
        finally:
            if result is not None and result[0] is not None:
                from .code_targets import release
                release(result[0])


class LazyRuntime:
    """Delay filesystem/TLS work until an authenticated command."""
    def __init__(self, settings, home, bot_token=''):
        self.settings, self.home = settings, home
        self._bot_token = bot_token
        self._runtime = None
        self._lock = threading.RLock()
        self._generation_lock = threading.Lock()
        self._owner_generations = {}
        self._closed = False

    def _get(self):
        with self._lock:
            if self._closed:
                raise RuntimeError('ingress stopped')
            if self._runtime is None:
                from .runtime import IngressRuntime
                self._runtime = IngressRuntime(self.settings, self.home, self._bot_token)
            return self._runtime

    def refresh(self, settings):
        with self._lock:
            if self.settings != settings:
                if self._runtime is not None:
                    self._runtime.close()
                self._runtime = None
                self.settings = settings

    def create(self, owner, name):
        return self._get().create(owner, name)

    def create_vault(self, owner, target, *, mode='login'):
        if mode == 'login':
            return self._get().create_vault(owner, target)
        return self._get().create_vault(owner, target, mode=mode)

    def create_operation(self, owner, target):
        return self._get().create_operation(owner, target)

    def create_seed_backup(self, owner, target):
        return self._get().create_seed_backup(owner, target)

    def cancel_group(self, group_id):
        with self._lock:
            if self._runtime is not None:
                self._runtime.cancel_group(group_id)

    def reserve(self, owner):
        with self._generation_lock:
            return self._owner_generations.get(owner, 0)

    def _is_current(self, owner, reservation):
        with self._generation_lock:
            return self._owner_generations.get(owner, 0) == reservation

    def create_reserved(self, owner, name, reservation, prepare):
        with self._lock:
            if not self._is_current(owner, reservation):
                raise RuntimeError('form request was cancelled')
            definition, settings = prepare()
            if not self._is_current(owner, reservation):
                raise RuntimeError('form request was cancelled')
            if settings is None:
                return definition, None
            self.refresh(settings)
            return definition, self.create(owner, name)

    def cancel(self, owner):
        with self._generation_lock:
            self._owner_generations[owner] = self._owner_generations.get(owner, 0) + 1
        with self._lock:
            if self._runtime is not None:
                self._runtime.cancel(owner)

    def status(self):
        return self._get().status()

    def close(self):
        with self._lock:
            self._closed = True
            if self._runtime is not None:
                self._runtime.close()
            self._bot_token = ''

def register(ctx):
    code_selection = CodeSelection()
    from .payment_fill import PaymentSelection
    payment_selection = PaymentSelection()
    payment_lock = threading.Lock()
    from hermes_constants import get_hermes_home, set_hermes_home_override, reset_hermes_home_override
    home = Path(get_hermes_home())
    closed = False
    runtimes = {}
    runtime_lock = threading.Lock()
    gateway_ref = None

    def runtime_for(selected_home):
        with runtime_lock:
            if closed:
                raise RuntimeError('ingress stopped')
            if selected_home not in runtimes:
                runtimes[selected_home] = LazyRuntime({}, selected_home)
            return runtimes[selected_home]

    def read_settings(selected_home, *, consumer_config=False):
        token = set_hermes_home_override(selected_home)
        try:
            from hermes_cli.plugins import load_config_readonly
            try:
                raw = load_config_readonly()
            except Exception:
                if not consumer_config:
                    raise
                # Consumer discovery alone is optional. No exception details or
                # config contents are safe to display; normal ingress still uses
                # its existing strict read/validation path when requested.
                return None
            raw = raw or {}
            try:
                entry = raw['plugins']['entries'][ctx.plugin_id]
            except (KeyError, TypeError):
                return {}
            source = entry.get('settings') if isinstance(entry, dict) else None
            if not isinstance(source, dict) and isinstance(entry, dict):
                source = entry.get('config')
            if not isinstance(source, dict):
                if consumer_config and isinstance(entry, dict) and ('settings' in entry or 'config' in entry):
                    return None
                return {}
            if consumer_config:
                return copy.deepcopy(source.get('consumers', {}))
            return {key: copy.deepcopy(source[key]) for key in SETTING_KEYS if key in source}
        finally:
            reset_hermes_home_override(token)

    def hook(*, event, gateway, **_kwargs):
        nonlocal gateway_ref
        _CAPTURE.set(None)
        if closed or getattr(event, 'internal', False):
            return None
        # Transport reference only; never an authorization grant. The tool
        # independently verifies its trusted session/owner/profile binding.
        if gateway is not None:
            import weakref
            try:
                gateway_ref = weakref.ref(gateway)
            except TypeError:
                gateway_ref = None
        if event.get_command() != 'senv':
            return None
        args = event.get_command_args().strip()
        source = getattr(event, 'source', None)
        platform = getattr(getattr(source, 'platform', None), 'value', None)
        identity = owner_identity(platform, getattr(source, 'user_id', None))
        if (identity is None or getattr(source, 'is_bot', True) or not getattr(source, 'chat_id', None)
                or getattr(source, 'profile_route_rejected', False) is True
                or getattr(source, 'chat_type', None) not in ('dm', 'group', 'thread', 'channel')):
            return None
        # The gateway has normalized source/profile but has NOT authorized it yet.
        # This is inert provenance, not a grant; the handler runs only after host auth.
        if not args or parse_request(args) is None:
            return None
        from gateway.session import build_session_key
        try:
            from gateway.session_identity import identity_of
        except ImportError:
            # Older hosts scope the entire routed handler through HERMES_HOME.
            # Validate a named source against that canonical active profile;
            # never reconstruct a profile path or borrow the default home.
            from hermes_cli.profiles import get_active_profile_name
            source_profile = getattr(source, 'profile', None)
            if source_profile and source_profile != get_active_profile_name():
                return None
            route = None
        else:
            route = identity_of(source)
            if route is None and getattr(source, 'profile', None):
                return None
        selected_home = Path(route.runtime_home) if route is not None else home
        # A plugin registered for one profile cannot serve another routed home.
        if selected_home != home or Path(get_hermes_home()) != home:
            return None
        _CAPTURE.set(Captured(selected_home, args, identity, build_session_key(source, profile=source.profile),
                              asyncio.current_task(), source_chat=str(source.chat_id),
                              source_thread=str(getattr(source, 'thread_id', '') or ''), gateway=gateway))
        return None

    async def command(raw_args):
        captured = _CAPTURE.get()
        _CAPTURE.set(None)  # Consume before any await; copied child tasks cannot replay it.
        if (closed or captured is None or Path(get_hermes_home()) != home
                or not captured.consume(raw_args, home)):
            return SAFE_ERROR
        owner = captured.owner
        selected_home = captured.home
        runtime = runtime_for(selected_home)
        try:
            settings = read_settings(selected_home)
            try:
                allowed = configured_owners(settings)
            except ConfigError:
                allowed = frozenset()
            bootstrap = (owner[0] == 'telegram' and owner[1].isascii() and owner[1].isdecimal()
                         and 'allowed_telegram_user_ids' not in settings
                         and 'allowed_owners' not in settings
                         and int(owner[1]) in bootstrap_owner_ids(selected_home))
            if owner not in allowed:
                if not bootstrap:
                    return SAFE_ERROR
                if raw_args != 'setup':
                    return BOOTSTRAP_GUIDANCE
            request = parse_request(raw_args)
            if request is None:
                return SAFE_USAGE
            if request.profile == 'setup':
                if setup_paused():
                    return 'Hermes is paused. Resume before installation assistance.'
                # Injection is permitted only by Hermes host policy, never by this plugin.
                try:
                    accepted = ctx.inject_message(SETUP_REQUEST, role='user', session_key=captured.session_key) is True
                except Exception:
                    accepted = False
                if accepted:
                    return 'Installation assistance was queued. No changes are confirmed. Never send values in chat.'
                return ('To request installation assistance, send this ordinary message to Hermes: '
                        + SETUP_REQUEST + ' Administrative changes still require approval.')
            if owner not in allowed:
                return SAFE_ERROR
            if request.profile == 'cancel':
                await asyncio.to_thread(runtime.cancel, owner)
                return 'The link has been cancelled.'
            if request.profile == 'status':
                def status():
                    with runtime._lock:
                        current = read_settings(selected_home)
                        if owner not in configured_owners(current):
                            return SAFE_ERROR
                        runtime.refresh(current)
                        return runtime.status()
                return await asyncio.to_thread(status)
            reservation = runtime.reserve(owner)
            def create():
                def prepare():
                    definition = None
                    if request.fields:
                        from .setup_config import define_named_profile
                        definition = define_named_profile(home=selected_home, owner=owner,
                                                          profile=request.profile, keys=request.fields)
                    current = read_settings(selected_home)
                    if owner not in configured_owners(current):
                        from .setup_config import UnauthorizedOwnerError
                        raise UnauthorizedOwnerError('owner is not authorized')
                    if not request.fields and request.profile not in current.get('profiles', {}):
                        return None, None
                    return definition, current
                return runtime.create_reserved(owner, request.profile, reservation, prepare)
            operation = asyncio.create_task(asyncio.to_thread(create))
            try:
                definition, links = await asyncio.shield(operation)
            except asyncio.CancelledError:
                try:
                    await asyncio.shield(operation)
                except Exception:
                    pass
                await asyncio.to_thread(runtime.cancel, owner)
                raise
            if links is None:
                return DIRECT_USAGE
            # The HTTPS fragment is a bearer credential. Send it exactly once through
            # the selected gateway transport; the command response is an ack only.
            message = (f"Fields: {', '.join(definition.keys)}. " if definition else '') + (
                'One-time HTTPS form (bearer link): ' + links['url'] +
                ' Do not forward; anyone in this conversation can open it. '
                'Enter values only on the page. Use /senv only in trusted chats.')
            delivery = Delivery(settings.get('delivery', 'this_chat'), selected_home)
            try:
                await asyncio.wait_for(delivery.send_gateway(captured.gateway, owner[0],
                    captured.source_chat, captured.source_thread, message), timeout=18)
            except asyncio.CancelledError:
                await asyncio.shield(asyncio.to_thread(runtime.cancel_group, links['group_id']))
                raise
            except Exception:
                await asyncio.to_thread(runtime.cancel_group, links['group_id'])
                return SAFE_ERROR
            destination = ('configured platform home' if delivery.mode == 'home'
                           else 'originating chat')
            return f'One-time form sent to the {destination}. Do not forward the link.'
        except asyncio.CancelledError:
            raise
        except Exception:
            return SAFE_ERROR

    async def vault_tool(args, *, task_id=None, session_id=None, **_kwargs):
        """Only trusted gateway context + dispatcher identity may issue a form."""
        links = None
        runtime = None
        target = None
        # Fixed labels only: never return exception text or contextual identifiers.
        reason = 'session_binding'
        binding_detail = 'request'
        try:
            if closed:
                binding_detail = 'plugin_inactive'
                raise ValueError('plugin inactive')
            from gateway import session_context as sc
            def bound(var):
                value = var.get()
                return None if value is sc._UNSET else value
            if (closed or not isinstance(args, dict) or
                    (not {'origin', 'label'}.issubset(args) or set(args) - {'origin', 'label', 'mode', 'selection', 'parent', 'field_selector', 'target_spec'}) or
                    args.get('mode', 'login') not in ('login', 'code', 'payment')):
                raise ValueError('invalid request')
            code_mode = args.get('mode', 'login') == 'code'
            payment_mode = args.get('mode', 'login') == 'payment'
            if 'parent' in args and (not code_mode or not isinstance(args['parent'], str) or not 1 <= len(args['parent']) <= 100):
                raise ValueError('invalid code parent')
            if 'target_spec' in args:
                from .exact_code import validate_spec
                if not code_mode or 'field_selector' in args:
                    raise ValueError('invalid target spec')
                validate_spec(args['target_spec'], args.get('parent'))
            if 'field_selector' in args:
                from .code_targets import validate_field_selector
                if not code_mode or args['field_selector'] is None:
                    raise ValueError('invalid selector mode')
                validate_field_selector(args['field_selector'], args.get('parent'))
            if 'selection' in args and (not code_mode or not isinstance(args['selection'], str) or len(args['selection']) > 100):
                raise ValueError('invalid selection')
            binding_detail = 'interactive_context'
            if bound(sc._SESSION_PLATFORM) != 'telegram' or bound(sc._CRON_SESSION) != '':
                raise ValueError('not an interactive Telegram turn')
            from agent.delegation_context import is_delegated_child_context
            binding_detail = 'delegation'
            if is_delegated_child_context():
                raise ValueError('delegated turn')
            sid = bound(sc._SESSION_ID)
            skey = bound(sc._SESSION_KEY)
            owner_text = bound(sc._SESSION_USER_ID)
            chat = bound(sc._SESSION_CHAT_ID)
            chat_type = bound(sc._SESSION_CHAT_TYPE)
            thread = bound(sc._SESSION_THREAD_ID)
            profile = bound(sc._SESSION_PROFILE)
            from hermes_constants import profile_name_for_home
            expected_profile = profile_name_for_home(home) or 'default'
            binding_detail = 'session_identity'
            if (not sid or not skey or not task_id or sid != task_id or
                    (session_id and session_id != sid)):
                raise ValueError('session mismatch')
            binding_detail = 'owner_identity'
            if (not owner_text or not owner_text.isdecimal() or
                    ('telegram', owner_text) not in configured_owners(read_settings(home))):
                raise ValueError('session mismatch')
            binding_detail = 'destination_identity'
            if (not chat or not str(chat).lstrip('-').isdecimal() or
                    chat_type not in ('dm', 'group', 'forum')):
                raise ValueError('session mismatch')
            binding_detail = 'profile_identity'
            if profile not in ((expected_profile, '') if expected_profile == 'default' else (expected_profile,)):
                raise ValueError('session mismatch')
            assert_profile_home(home)
            reason = 'browser_binding' if code_mode else 'storage_binding'
            if code_mode:
                if not args.get('parent'):
                    raise ValueError('explicit parent required')
                scope = (str(home), sid, skey, owner_text, str(chat), str(thread))
                batch = threading.Event()
                ownership = _CodeChoice(code_selection, batch)
                choice = asyncio.create_task(asyncio.to_thread(ownership.run, scope, args['origin'], args['label'], task_id, args.get('selection'), args.get('parent'), args.get('field_selector'), **({'target_spec': args['target_spec']} if 'target_spec' in args else {})))
                try:
                    await asyncio.shield(choice)
                    target, response = ownership.take()
                except asyncio.CancelledError:
                    ownership.cancel()
                    raise
                with runtime_lock:
                    if closed:
                        raise RuntimeError('ingress stopped')
                if response is not None:
                    return json.dumps(response)
            else:
                target = capture_login_target(args['origin'], args['label'], sid, skey)
            reason = 'gateway_delivery'
            gateway = gateway_ref() if gateway_ref is not None else None
            if gateway is None:
                raise ValueError('gateway unavailable')
            runtime = runtime_for(home)
            reason = 'runtime_preflight'
            current = read_settings(home)
            runtime.refresh(current)
            delivery = Delivery(current.get('delivery', 'this_chat'), home)
            # No model-supplied destination. The actual chat/thread come from bound gateway context.
            delivery.target('telegram', chat, thread)
            creation = asyncio.create_task(asyncio.to_thread(runtime.create_vault, ('telegram', owner_text), target,
                                                              **({'mode': args['mode']} if code_mode or payment_mode else {})))
            try:
                links = await asyncio.shield(creation)
                from .vault_ingress import assert_browser_target
                assert_profile_home(home)
                if code_mode:
                    await asyncio.to_thread(assert_browser_target, target)
                text = ('One-time HTTPS ' + ('verification code' if code_mode else 'payment card' if payment_mode else 'login') + ' form: ' + links['url'] + ' for ' + target.origin + '. Anyone who can read this message can use the link. '
                        'Do not use a public or untrusted chat. Do not forward it. ' +
                        ('Submitting fills the selected code field. Sites may auto-submit or authorize an operation, including 3-D Secure, on input. Verify your intent before entering a code.' if code_mode else 'Saving stores the card including CVC in encrypted Vault; it does not fill or authorize payment.' if payment_mode else 'Saving does not fill or sign in.'))
                async def send_vault():
                    # A scheduled coroutine can begin after unload; fence its start too.
                    with runtime_lock:
                        if closed:
                            raise RuntimeError('ingress stopped')
                    return await delivery.send_gateway(gateway, 'telegram', chat, thread, text)
                with runtime_lock:
                    if closed:
                        raise RuntimeError('ingress stopped')
                    delivery_task = asyncio.create_task(send_vault())
                try:
                    await asyncio.wait_for(asyncio.shield(delivery_task),
                                           timeout=min(18, max(0, links['expires_at'] - time.monotonic())))
                except asyncio.CancelledError:
                    delivery_task.cancel()
                    raise
                except Exception as delivery_error:
                    delivery_task.cancel()
                    await asyncio.shield(asyncio.to_thread(runtime.cancel_group, links['group_id']))
                    prior = links['completion'].result() if links['completion'].done() else {'status': 'send_failed'}
                    if prior['status'] != 'saved':
                        status = ('unknown' if prior['status'] in ('unknown', 'filled') else
                                  'expired' if isinstance(delivery_error, asyncio.TimeoutError)
                                  and time.monotonic() >= links['expires_at'] else 'send_failed')
                        return json.dumps({'success': False, 'status': status,
                            'saved': None if status == 'unknown' else False,
                            'filled': None if status == 'unknown' else False,
                            'error': 'Form delivery failed, expired or outcome is unknown.'})
                # The tool remains suspended until the real HTTPS submission commits (or
                # the capability expires). The Future holds metadata only, never form values.
                completion = links['completion']
                try:
                    outcome = await asyncio.wait_for(
                        asyncio.shield(asyncio.wrap_future(completion)),
                        timeout=max(0, links['expires_at'] - time.monotonic()))
                except asyncio.TimeoutError:
                    # A write holding the runtime lock may finish concurrently. Revoke
                    # this exact group first, then read its authoritative outcome.
                    await asyncio.shield(asyncio.to_thread(runtime.cancel_group, links['group_id']))
                    outcome = completion.result() if completion.done() else {'status': 'expired'}
                    if outcome['status'] == 'cancelled':
                        outcome = {'status': 'expired'}
                if outcome['status'] == 'saved':
                    return json.dumps({'success': True, 'status': 'saved', 'saved': True,
                        'filled': False, 'handle': outcome['handle'], 'origin': outcome['origin'],
                        'next': ('Recheck the exact merchant/provider origins, list native Vault and use secure_payment_fill for supported retained destinations with the exact selected parent. Ordinary parent-document fields use native classification; explicit custom formats use target_spec. Separate native human payment-fill confirmation remains mandatory. Stock native fill is not an exact-target fallback. Never retry a decline or unknown result; filling is not permission to click Pay and sites may act on input.' if payment_mode else 'Recheck the selected HTTPS page and destination origin, list native Vault for the public identifier, type only that identifier and call secure_login_fill(handle=..., parent=EXACT_SELECTED_PARENT, origin=EXACT_HTTPS_ORIGIN). For saved TOTP use secure_login_fill(mode="totp", ...) with the same exact destination binding. Saving did not fill or sign in. Never use native fill/enter_code as an exact-target fallback.')})
                if code_mode and outcome['status'] == 'filled':
                    return json.dumps({'success': True, 'status': 'filled', 'saved': False,
                        'filled': True, 'origin': outcome['origin'],
                        'next': 'Check the site. Submit its form if needed; some sites auto-submit when filled.'})
                return json.dumps({'success': False, 'status': outcome['status'],
                    'saved': None if outcome['status'] == 'unknown' else False,
                    'filled': None if code_mode and outcome['status'] == 'unknown' else False,
                    'error': ('Code fill was not confirmed; check the browser before retrying.' if code_mode else
                              'Vault storage was not confirmed. Recheck native browser_vault(action="list") (legacy: browser_vault_list) before retrying if status is unknown.')})
            except BaseException:
                # A cancelled to_thread worker can complete AFTER its coroutine is cancelled.
                # Wait for that exact issuance, then revoke it; never revoke a newer owner request.
                if links is None:
                    try:
                        links = await asyncio.shield(creation)
                    except Exception:
                        pass
                if links and links.get('group_id'):
                    await asyncio.shield(asyncio.to_thread(runtime.cancel_group, links['group_id']))
                raise
        except asyncio.CancelledError:
            raise
        except BaseException as binding_error:
            response = {'success': False, 'reason': reason,
                'error': 'Form unavailable. Check the active Telegram session, browser page, delivery and HTTPS setup.'}
            if reason == 'session_binding':
                response['detail'] = binding_detail
            if reason == 'browser_binding':
                from .code_targets import binding_failure_detail
                response['detail'] = binding_failure_detail(binding_error)
            return json.dumps(response)
        finally:
            if target is not None:
                from .code_targets import CodeTarget, release
                if isinstance(target, CodeTarget):
                    await asyncio.to_thread(release, target)

    async def operation_tool(args, *, task_id=None, session_id=None, **_kwargs):
        """No browser dependency; allowlist binding precedes capability issuance."""
        reason = 'session_binding'
        links = None
        runtime = None
        creation = None
        try:
            from gateway import session_context as sc
            from agent.delegation_context import is_delegated_child_context
            from hermes_constants import profile_name_for_home
            from .operations import bind
            from .runtime import OperationTarget
            def bound(var):
                value = var.get()
                return None if value is sc._UNSET else value
            if (closed or not isinstance(args, dict) or set(args) != {'operation', 'parameters'}
                    or bound(sc._SESSION_PLATFORM) != 'telegram' or bound(sc._CRON_SESSION) != ''
                    or is_delegated_child_context()):
                raise ValueError('invalid context')
            sid, skey = bound(sc._SESSION_ID), bound(sc._SESSION_KEY)
            owner_text = bound(sc._SESSION_USER_ID)
            chat, thread = bound(sc._SESSION_CHAT_ID), bound(sc._SESSION_THREAD_ID)
            profile = bound(sc._SESSION_PROFILE)
            expected = profile_name_for_home(home) or 'default'
            if (not sid or sid != task_id or (session_id and session_id != sid)
                    or not skey or not owner_text or not str(owner_text).isascii()
                    or not str(owner_text).isdecimal() or not chat
                    or not str(chat).lstrip('-').isdecimal()
                    or bound(sc._SESSION_CHAT_TYPE) not in ('dm', 'group', 'forum')
                    or profile not in ((expected, '') if expected == 'default' else (expected,))
                    or Path(get_hermes_home()) != home):
                raise ValueError('session mismatch')
            current = read_settings(home)
            owner = ('telegram', str(owner_text))
            if owner not in configured_owners(current):
                raise ValueError('owner not allowed')
            reason = 'consumer_binding'
            operation = args['operation']
            selected, frozen = bind(home, operation, args['parameters'])
            # Identity seals the operation, canonical parameters and originating
            # context. Only the installed consumer decides what target they mean.
            identity = hashlib.sha256(json.dumps([operation, frozen.decode('utf-8'),
                str(home), owner_text, sid, skey, str(chat), str(thread or '')],
                separators=(',', ':')).encode('utf-8')).digest()
            target = OperationTarget(operation, selected.summary, selected.execute,
                (int.from_bytes(identity, 'big'), 0), skey, str(chat), str(thread or ''))
            reason = 'gateway_delivery'
            gateway = gateway_ref() if gateway_ref is not None else None
            if gateway is None:
                raise ValueError('gateway unavailable')
            delivery = Delivery(current.get('delivery', 'this_chat'), home)
            delivery.target('telegram', str(chat), str(thread or ''))
            runtime = runtime_for(home)
            runtime.refresh(current)
            creation = asyncio.create_task(asyncio.to_thread(runtime.create_operation, owner, target))
            links = await asyncio.shield(creation)
            text = ('One-time HTTPS secret operation (bearer link): ' + links['url'] +
                    ' Operation: ' + operation + '. Review the frozen summary on the form before entering a secret. '
                    'Possession of this link permits execution; it does not verify who opened it. Do not forward.')
            delivery_task = asyncio.create_task(delivery.send_gateway(gateway, 'telegram', str(chat), str(thread or ''), text))
            try:
                await asyncio.wait_for(asyncio.shield(delivery_task),
                    timeout=min(18, max(0, links['expires_at'] - time.monotonic())))
            except BaseException:
                delivery_task.cancel()
                raise
            try:
                outcome = await asyncio.wait_for(asyncio.shield(asyncio.wrap_future(links['completion'])),
                    timeout=max(0, links['expires_at'] - time.monotonic()))
            except asyncio.TimeoutError:
                await asyncio.shield(asyncio.to_thread(runtime.cancel_group, links['group_id']))
                outcome = links['completion'].result() if links['completion'].done() else {'status': 'unknown'}
            status = outcome.get('status')
            if status not in ('completed', 'unknown', 'rejected', 'cancelled', 'superseded', 'expired'):
                status = 'unknown'
            return json.dumps({'success': status == 'completed', 'status': status})
        except asyncio.CancelledError:
            raise
        except BaseException:
            return json.dumps({'success': False, 'status': 'unknown' if links else reason})
        finally:
            if creation is not None and links is None:
                try:
                    links = await asyncio.shield(creation)
                except Exception:
                    pass
            if links and runtime and not links['completion'].done():
                await asyncio.shield(asyncio.to_thread(runtime.cancel_group, links['group_id']))

    async def payment_tool(args, *, task_id=None, session_id=None, **_kwargs):
        from gateway import session_context as sc
        from agent.delegation_context import is_delegated_child_context
        from hermes_constants import profile_name_for_home
        from .payment_fill import payment_backend, approved_fill, release
        cancelled = threading.Event()
        vault_binding = None
        from .vault_ingress import bind_vault_home, assert_vault_home
        def bound(var):
            value = var.get()
            return None if value is sc._UNSET else value
        def guard():
            expected = profile_name_for_home(home) or 'default'
            sid = bound(sc._SESSION_ID)
            owner = bound(sc._SESSION_USER_ID)
            if (closed or cancelled.is_set() or is_delegated_child_context()
                    or bound(sc._SESSION_PLATFORM) != 'telegram' or bound(sc._CRON_SESSION) != ''
                    or not sid or sid != task_id or (session_id and sid != session_id)
                    or not bound(sc._SESSION_KEY) or not isinstance(owner, str)
                    or not owner.isascii() or not owner.isdecimal()
                    or ('telegram', owner) not in configured_owners(read_settings(home))
                    or not bound(sc._SESSION_CHAT_ID)
                    or not str(bound(sc._SESSION_CHAT_ID)).lstrip('-').isdecimal()
                    or bound(sc._SESSION_CHAT_TYPE) not in ('dm', 'group', 'forum')
                    or bound(sc._SESSION_PROFILE) not in ((expected, '') if expected == 'default' else (expected,))):
                raise ValueError('session mismatch')
            assert_profile_home(home)
            if vault_binding is not None:
                assert_vault_home(vault_binding)
        try:
            guard()
            vault_binding = bind_vault_home(home)
            if (not isinstance(args, dict) or not {'handle', 'parent', 'origin'} <= set(args)
                    or set(args) - {'handle', 'parent', 'origin', 'selection', 'resume_existing', 'target_spec'}
                    or type(args.get('resume_existing', False)) is not bool
                    or any(not isinstance(v, str) or not 1 <= len(v) <= 200 for k, v in args.items() if k not in ('resume_existing', 'target_spec'))):
                raise ValueError('invalid request')
            if 'target_spec' in args:
                from .exact_card import validate_spec
                args = dict(args, target_spec=validate_spec(args['target_spec'], args['parent']))
                if args.get('resume_existing', False) or args.get('selection'):
                    raise ValueError('explicit card target cannot resume or select')
        except Exception:
            return json.dumps({'success': False, 'status': 'session_binding'})
        scope = (str(home), task_id, bound(sc._SESSION_KEY), bound(sc._SESSION_USER_ID),
                 str(bound(sc._SESSION_CHAT_ID)), str(bound(sc._SESSION_THREAD_ID)))
        def work():
            if not payment_lock.acquire(blocking=False):
                return {'success': False, 'status': 'payment_busy'}
            target = None
            stage = 'preflight'
            try:
                guard()
                payment_backend(args['handle'], args['origin'])
                stage = 'selection'
                target, response = payment_selection.choose(scope, task_id, args['parent'],
                    args['origin'], args['handle'], args.get('selection'), batch=cancelled,
                    **({'target_spec': args['target_spec']} if 'target_spec' in args else {}))
                if response is not None:
                    return response
                from .bound_cdp import acquisition_scope
                with acquisition_scope(cancelled):
                    return approved_fill(target, args['handle'], guard, resume_existing=True) if args.get('resume_existing', False) else approved_fill(target, args['handle'], guard)
            except Exception:
                return {'success': False, 'status': 'target_refused', 'stage': stage}
            finally:
                if target is not None:
                    release(target)
                if cancelled.is_set():
                    payment_selection.cancel_batch(cancelled)
                payment_lock.release()
        worker = asyncio.create_task(asyncio.to_thread(work))
        try:
            return json.dumps(await asyncio.shield(worker))
        except asyncio.CancelledError:
            cancelled.set()
            payment_selection.cancel_batch(cancelled)
            await asyncio.shield(worker)
            raise

    login_lock = threading.Lock()

    async def login_tool(args, *, task_id=None, session_id=None, **_kwargs):
        """Exact retained destination; storage and native fill remain independent."""
        from gateway import session_context as sc
        from agent.delegation_context import is_delegated_child_context
        from hermes_constants import profile_name_for_home
        from . import login_fill as lf
        from . import code_targets as ct
        from .vault_ingress import bind_vault_home, assert_vault_home
        from .bound_cdp import acquisition_scope
        cancelled = threading.Event()
        def bound(var):
            value = var.get()
            return None if value is sc._UNSET else value
        variables = (sc._SESSION_PLATFORM, sc._CRON_SESSION, sc._SESSION_ID,
                     sc._SESSION_KEY, sc._SESSION_USER_ID, sc._SESSION_CHAT_ID,
                     sc._SESSION_THREAD_ID, sc._SESSION_CHAT_TYPE, sc._SESSION_PROFILE)
        frozen = tuple(bound(v) for v in variables)
        expected = profile_name_for_home(home) or 'default'
        try:
            if (closed or is_delegated_child_context() or frozen[0] != 'telegram' or frozen[1] != ''
                    or not task_id or frozen[2] != task_id or (session_id and session_id != task_id)
                    or not frozen[3] or not isinstance(frozen[4], str) or not frozen[4].isascii()
                    or not frozen[4].isdecimal() or ('telegram', frozen[4]) not in configured_owners(read_settings(home))
                    or not frozen[5] or not str(frozen[5]).lstrip('-').isdecimal()
                    or frozen[7] not in ('dm', 'group', 'forum')
                    or frozen[8] not in ((expected, '') if expected == 'default' else (expected,))):
                raise ValueError('session mismatch')
            assert_profile_home(home)
            vault_binding = bind_vault_home(home)
            if (not isinstance(args, dict) or not {'handle', 'parent', 'origin'} <= set(args)
                    or set(args) - {'handle', 'parent', 'origin', 'mode', 'field_selector', 'frame'}
                    or args.get('mode', 'login') not in ('login', 'totp', 'confirmation')
                    or args.get('mode') == 'confirmation' and not args.get('field_selector')
                    or any(not isinstance(v, str) or not 1 <= len(v) <= 256 for v in args.values())
                    or len(args['parent']) > 100 or len(args.get('frame', 'top')) > 100
                    or args.get('mode', 'login') == 'totp' and 'frame' in args):
                raise ValueError('invalid request')
            from .vault_ingress import strict_origin
            strict_origin(args['origin'])
        except Exception:
            return json.dumps({'success': False, 'status': 'session_binding'})
        def guard():
            # Called on the public before_send fence too: no browser lookup,
            # recapture, disk configuration load, prompt or secret resolution.
            if (closed or cancelled.is_set() or is_delegated_child_context()
                    or tuple(bound(v) for v in variables) != frozen):
                raise ValueError('session changed')
            assert_profile_home(home)
            assert_vault_home(vault_binding)
        def work():
            if not login_lock.acquire(blocking=False):
                return {'success': False, 'status': 'login_busy'}
            target = None
            otp = args.get('mode', 'login') == 'totp'
            try:
                with acquisition_scope(cancelled):
                    guard()
                    lf.login_backend(args['handle'], args['origin'])
                    if otp:
                        candidates = ct.discover(args['origin'], 'Saved login TOTP', task_id,
                                                 args['parent'], args.get('field_selector'), saved_otp=True)
                        if len(candidates) != 1:
                            for candidate in candidates:
                                ct.release(candidate)
                            raise ValueError('ambiguous OTP target')
                        target = candidates[0]
                        target.supervisor.scope_guard = guard
                        return lf.fill_totp(target, args['handle'], guard)
                    target = lf.discover(task_id, args['parent'], args['origin'], guard,
                                         args.get('field_selector'), args.get('frame'),
                                         confirmation=args.get('mode') == 'confirmation')
                    return lf.fill_login(target, args['handle'], guard)
            except Exception:
                return {'success': False, 'status': 'target_refused'}
            finally:
                if target is not None:
                    if otp:
                        ct.release(target)
                    else:
                        target.lease.close()
                login_lock.release()
        worker = asyncio.create_task(asyncio.to_thread(work))
        try:
            return json.dumps(await asyncio.shield(worker))
        except asyncio.CancelledError:
            cancelled.set()
            await asyncio.shield(worker)
            raise

    ctx.register_tool(name='secure_login_fill', toolset='browser',
        schema={'name': 'secure_login_fill', 'description': 'Secure ENV exact-parent native Vault login/password or saved TOTP fill. Only opaque handle, exact existing parent page and HTTPS destination origin; tab creator is irrelevant. Hermes supplies the selected parent automatically, never asks the human for IDs. mode=login (default) selects the highest-scoring native current-password input, supporting password-only/username-first, bounded nested/OOPIF/open or closed Shadow documents. The public identifier is typed separately before admission. mode=confirmation is an explicit signup-password confirmation extension, requires field_selector and exactly one visible writable password input with confirm/repeat/retype-password semantics; it never makes new-password fields eligible in default login mode. mode=totp retains the original recognized OTP destination and checks saved-handle metadata origin before resolving the code. No passwords/codes in arguments, native fill/enter_code fallback, form submission, focus_page, origin-based sibling search or retry after unknown. Locked managers must first use the native supported unlock flow; unavailable prompts cannot be bypassed.',
                'parameters': {'type': 'object', 'additionalProperties': False,
                               'required': ['handle', 'parent', 'origin'], 'properties': {
                    'handle': {'type': 'string', 'description': 'Opaque native login handle from Vault listing, never secret bytes'},
                    'parent': {'type': 'string', 'description': 'Exact existing selected parent page target; supplied by the agent, not human'},
                    'origin': {'type': 'string', 'description': 'Exact HTTPS destination document origin matching native metadata'},
                    'mode': {'type': 'string', 'enum': ['login', 'totp', 'confirmation'], 'default': 'login'},
                    'field_selector': {'type': 'string', 'maxLength': 256, 'description': 'Discovery-only selector; required for mode=confirmation. Never fill-time authority'},
                    'frame': {'type': 'string', 'maxLength': 100, 'description': 'Login/confirmation only: original frame ID or top; no endpoint/JS input'}}}},
        handler=login_tool, is_async=True)

    from .exact_card import schema as exact_card_schema
    ctx.register_tool(name='secure_payment_fill', toolset='browser',
        schema={'name': 'secure_payment_fill', 'description': 'Secure ENV: protected card fill from an opaque saved native Vault handle, never card values in arguments. Requires exact existing task-selected parent, authorized human/session, original captured browser connection and exact HTTPS destination origin in the saved native allowed-origin list. Ordinary parent-document fields and retained direct child documents use native checkout inspection/classification and highest-score selected DOM stamps, not CSS, geometry, attribute/account/form history or foreground locks. Optional closed target_spec purpose=payment_card maps explicit role/selector/original-frame/fixed-format descriptors, including partial roles and declared textarea/plaintext adapters in bounded nested/Shadow/multi-frame destinations. Descriptors narrow discovery; no executable JS, custom formatter or secret arguments. Native protected human confirmation identifies card label AND merchant/provider origins before secret resolution. Multiple child candidates return opaque selections. Native manager handles require the supported native unlock surface first; no unlock bypass. No Pay click or form submission; sites may act on input. Never retry payment_declined or unknown automatically. resume_existing is only for no-spec targets, privately preserves matching fields after fresh native confirmation and refuses mismatches. Load secure-env-ingress:usage for declared formats.',
            'parameters': {'type': 'object', 'properties': {
                'handle': {'type': 'string', 'description': 'Opaque native payment handle from Vault listing, never card values'},
                'parent': {'type': 'string', 'description': 'Exact existing selected parent page target ID supplied by Hermes; supervisor default and tab creator are irrelevant; no global auto-pick'},
                'origin': {'type': 'string', 'description': 'Exact HTTPS destination document origin matching native Vault allowed origins'},
                'target_spec': exact_card_schema(),
                'resume_existing': {'type': 'boolean', 'default': False, 'description': 'Explicit opt-in to preserve existing fields only if all match the saved card internally after fresh native consent; mismatched/masked fields refuse before any write. No submit.'},
                'selection': {'type': 'string', 'description': 'Opaque selection returned for this task, parent, origin and handle; consumed within 120 seconds'}},
                'required': ['handle', 'parent', 'origin'], 'additionalProperties': False}},
        handler=payment_tool, is_async=True)

    from .operations import load_configured_consumers
    from .seed_tool import register_seed_tool
    register_seed_tool(ctx, home, read_settings, runtime_for,
                       lambda: gateway_ref() if gateway_ref is not None else None,
                       lambda: closed)
    load_configured_consumers(home, read_settings(home, consumer_config=True))
    ctx.register_tool(name='secure_operation', toolset='secure_env',
        schema={'name': 'secure_operation', 'description': 'Secure ENV: HTTPS secret entry for a pre-registered trusted one-shot operation. Not the browser login/password or verification-code form; browser secret entry does not require registering an operation for each website. Only public operation name and nonsensitive JSON parameters; NEVER send the secret in arguments or chat. HTTPS form displays a frozen summary before secret entry. The link is bearer authorization, not identity verification. Result is fixed status only.',
                'parameters': {'type': 'object', 'properties': {
                    'operation': {'type': 'string', 'description': 'Administrator-registered operation identifier'},
                    'parameters': {'type': 'object', 'description': 'Nonsensitive operation parameters, never a password'}},
                    'required': ['operation', 'parameters'], 'additionalProperties': False}},
        handler=operation_tool, is_async=True)
    from .exact_code import schema as exact_code_schema
    ctx.register_tool(name='secure_env_vault', toolset='browser',
        schema={'name': 'secure_env_vault', 'description': 'Secure ENV: Telegram HTTPS form for login, username, password, optional TOTP setup key, payment card storage, or verification code/passcode. Use mode=login (default) to SAVE credentials for an HTTPS origin in encrypted profile Vault; no open browser required, no automatic filling or sign-in. Later list native Vault metadata and fill the exact selected destination through secure_login_fill, never native stock fill as an exact-target fallback. Use mode=code to FILL a recognized code/passcode field in an attached browser, without Vault storage or explicit site-form submission. Required exact existing parent enables bounded iframe discovery under the selected page; input can auto-submit or authorize including 3-D Secure. Legacy field classification accepts 4-16 printable ASCII characters including punctuation, no whitespace. With exact task-selected parent, target_spec provides an additive retained single input/textarea/plaintext-only editor or explicit ordered/indexed group of up to 100 cells, with versioned exact-length validation and a separate protected human transient-code-purpose confirmation. No passwords, keys, card or recovery credentials; no executable JS or target attribute changes. A native secret prompt returning prompt_unavailable does NOT establish that this plugin is unavailable: use the matching mode here in an authorized Telegram session. Payment mode saves card fields including CVC in encrypted native Vault for an exact HTTPS origin; no browser required, no fill, no payment authorization. Later use secure_payment_fill for supported retained exact targets, preserving native human payment-fill confirmation. Stock native fill is a separate host feature, never an exact-target fallback. Never retry a decline. No mode needs a site-specific registered operation. Never put secrets in arguments or chat. Links grant access to chat readers. For workflow and failure diagnosis load the plugin usage skill.',
                'parameters': {'type': 'object', 'properties': {'origin': {'type': 'string', 'description': 'Exact HTTPS origin to store credentials for; for code mode, the exact code document origin (may differ from the parent). No path or trailing slash.'},
                    'label': {'type': 'string', 'description': 'Short public site label'},
                    'selection': {'type': 'string', 'description': 'Code mode only: opaque candidate returned by selection_required. Hermes chooses using its login context; repeat the exact parent if supplied; never ask the user to identify a tab.'},
                    'parent': {'type': 'string', 'description': 'Code mode only, required: exact existing selected parent supplied by Hermes for bounded discovery. Tab creator and supervisor default are irrelevant. Origin must be the actual code document HTTPS origin. Missing parent refuses before prompting. Input may auto-submit/authorize including 3-D Secure; development approval is not banking authorization.'},
                    'field_selector': {'type': 'string', 'minLength': 1, 'maxLength': 256, 'description': 'Code mode only; requires exact selected existing parent. CSS discovery-only hint for one permissible original input across matching-origin documents. Unknown fields require name=code, a form, numeric inputmode and maxlength 4–16. No password/payment/promo controls or fill-time selector lookup; bounded open/closed Shadow roots are retained through CDP; all protected HTTPS session/target guards remain. Repeat unchanged when selecting.'},
                    'target_spec': exact_code_schema(),
                    'mode': {'type': 'string', 'enum': ['login', 'code', 'payment'], 'description': 'login (default): save username/password and optional TOTP key without a browser. code: fill an attached verification-code/passcode field, no storage. payment: save a card including CVC, no browser, fill or payment authorization.'}}, 'required': ['origin', 'label'], 'additionalProperties': False}},
        handler=vault_tool, is_async=True)
    ctx.register_skill('setup', Path(__file__).parent / 'setup' / 'SKILL.md',
                       description='Install and diagnose secure-env-ingress; never handle secret values.')
    ctx.register_skill('usage', Path(__file__).parent / 'usage' / 'SKILL.md',
                       description='Use Secure ENV for Telegram login/password storage, retained exact-parent saved login/TOTP fill, payment card storage/protected fill, verification codes, .env or trusted operations; handle prompt_unavailable.')
    ctx.register_hook('pre_gateway_dispatch', hook)
    ctx.register_command('senv', command, description='Secure secret entry over HTTPS',
                         args_hint='<profile> [field1,field2]|setup|status|cancel')
    def close():
        nonlocal closed
        with runtime_lock:
            closed = True
            for runtime in runtimes.values():
                runtime.close()
        payment_selection.close()
        code_selection.close()
        from .operations import clear_consumers
        clear_consumers(home)
    ctx.on_unload(close)

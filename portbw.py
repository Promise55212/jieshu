#!/usr/bin/env python3
"""Independent per-port bandwidth shaping for locally served TCP and UDP."""

import argparse
import copy
from collections import deque
from contextlib import contextmanager
from decimal import Decimal, DecimalException
import fcntl
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time
import uuid


DIRS = ('up', 'down')
AUTO_DEFAULTS = dict(up=50_000_000, down=50_000_000, trigger=8000, after=60,
                     auto_up=20_000_000, auto_down=20_000_000, hold=120, cooldown=0)
HOOK = {'up': 'ingress', 'down': 'egress'}
FIELD = {'up': 'dst_port', 'down': 'src_port'}
MATCHES = ((120, 'ip', 'tcp'), (121, 'ip', 'udp'),
           (122, 'ipv6', 'tcp'), (123, 'ipv6', 'udp'))
STATE = Path(os.environ.get('PORTBW_STATE_DIR', '/var/lib/portbw-tbf')) / 'policies.json'
RUN = Path(os.environ.get('PORTBW_RUN_DIR', '/run/portbw-tbf'))
# Leave room for bursts before the physical interface's fq pacer.
LATENCY = 160000
QUEUE_SETTLE_SECONDS = 4
QUEUE_SETTLE_MAX_SECONDS = 9
MAX_TRANSITION_LATENCY = 400000
BOOT = Path('/proc/sys/kernel/random/boot_id').read_text().strip()


class Error(Exception):
    pass


class ShapeError(Error):
    pass


def command(*args):
    try:
        result = subprocess.run(args, text=True, capture_output=True, timeout=8,
                                env=dict(os.environ, LC_ALL='C'))
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise Error(f'{args[0]}: {exc}') from exc
    if result.returncode:
        raise Error(f'{" ".join(args)}: {result.stderr.strip() or result.returncode}')
    return result.stdout


def query(*args):
    return json.loads(command(*args))


def read(path, default):
    try:
        return json.loads(path.read_text())
    except FileNotFoundError:
        return default


def save(path, value, durable=False):
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(mode='w', dir=path.parent, delete=False) as f:
        tmp = Path(f.name)
        try:
            json.dump(value, f, separators=(',', ':'))
            f.flush()
            if durable:
                os.fsync(f.fileno())
            os.replace(tmp, path)
            if durable:
                fd = os.open(path.parent, os.O_DIRECTORY)
                try:
                    os.fsync(fd)
                finally:
                    os.close(fd)
        finally:
            tmp.unlink(missing_ok=True)


@contextmanager
def locked(name='lock', nonblocking=False):
    RUN.mkdir(mode=0o700, parents=True, exist_ok=True)
    with (RUN / name).open('a') as file:
        try:
            fcntl.flock(file, fcntl.LOCK_EX | (fcntl.LOCK_NB if nonblocking else 0))
        except BlockingIOError as exc:
            raise Error('已有 portbw 看门狗正在运行') from exc
        yield


def clock():
    return time.clock_gettime(time.CLOCK_BOOTTIME)


def ifb_name(port, direction):
    return f'pbwt{direction[0]}{port}'


def marker(port, direction):
    return f'portbw-tbf:1:{port}:{direction}'


def filter_handle(port):
    return 0x20000 + int(port)


def filter_cookie(port, direction, pref):
    # The kernel keeps the action cookie when an IFB disappears. That lets
    # repair distinguish our detached redirects from unrelated rules.
    return (b'pbwt' + int(port).to_bytes(2, 'big')
            + bytes((DIRS.index(direction), pref - MATCHES[0][0]))).hex()


def bucket(rate):
    # A large bucket at very low rates can overflow tc's transmit-time field.
    return max(2048, min(96 * 1024, rate // 8), (rate + 7999) // 8000)


def queue_capacity(rate):
    return bucket(rate) + (rate // 8) * LATENCY // 1_000_000


def links():
    return {row['ifname']: row for row in query('ip', '-d', '-j', 'link', 'show')}


def qdiscs():
    return query('tc', '-s', '-j', 'qdisc', 'show')


def roots(rows):
    return {row['dev']: row for row in rows if row.get('root')}


def matches_shape(root, rate, latency=LATENCY):
    if root.get('kind') != 'tbf' or root.get('handle') != '1:':
        return False
    opts = root.get('options', {})
    burst = bucket(rate)
    # tc reconstructs the burst size from scheduler ticks and rounds it down.
    return (opts.get('rate') == rate // 8
            and abs(opts.get('burst', -1) - burst) <= max(8, burst // 1000)
            and abs(opts.get('lat', -1) - latency) <= 100)


def overlaps_earlier_filter(row, port, direction):
    options = row['options']
    actions = options.get('actions', [])
    if row.get('kind') in ('flower', 'matchall') and not options.get('in_hw') and len(actions) == 1:
        action = actions[0]
        if (action.get('kind') == 'gact' and action.get('control_action') == {'type': 'continue'}
                and action.get('prob', {}).get('random_type') in (None, 'none')):
            return False
    keys = options.get('keys', {}) if row.get('kind') == 'flower' else {}
    field = FIELD[direction]
    match_port = keys.get(field)
    if field + '_mask' not in keys:
        if isinstance(match_port, int) and match_port != int(port):
            return False
        if isinstance(match_port, dict):
            first, last = match_port.get('start'), match_port.get('end')
            if (isinstance(first, int) and isinstance(last, int) and 0 <= first <= last <= 65535
                    and not first <= int(port) <= last):
                return False
    return any(row['pref'] <= pref and row.get('protocol') in (family, 'all')
               and keys.get('ip_proto') in (None, proto) for pref, family, proto in MATCHES)


class Kernel:
    def __init__(self, iface, prepare=False):
        self.iface = iface
        self.links = links()
        if iface not in self.links:
            raise Error(f'网卡不存在: {iface}')
        q = qdiscs()
        self.roots = roots(q)
        self.clsact = any(r.get('dev') == iface and r['kind'] == 'clsact' for r in q)
        if prepare and not self.clsact:
            command('tc', 'qdisc', 'add', 'dev', iface, 'clsact')
            self.clsact = True
        self.filters = {d: self.read_filters(d) if self.clsact else [] for d in DIRS}

    def read_filters(self, direction):
        return [r for r in query('tc', '-j', 'filter', 'show', 'dev', self.iface, HOOK[direction])
                if 'options' in r]

    def device(self, port, direction):
        name = ifb_name(port, direction)
        row = self.links.get(name)
        if row and (row.get('ifalias') != marker(port, direction)
                    or row.get('linkinfo', {}).get('info_kind') != 'ifb'):
            raise Error(f'设备名已被占用: {name}')
        return row

    def rules(self, port, direction, installing=False):
        existing = {}
        expected = {pref: (family, proto) for pref, family, proto in MATCHES}
        for row in self.filters[direction]:
            slot = row.get('pref')
            if row.get('chain', 0) != 0:
                continue
            opts = row['options']
            owned_slot = slot in expected and opts.get('handle') == filter_handle(port)
            if installing and not owned_slot and overlaps_earlier_filter(row, port, direction):
                raise Error(f'{self.iface} {HOOK[direction]} 优先级 {slot} 的 tc 规则可能挡住端口 {port} 限速')
            if slot not in expected:
                continue
            family, proto = expected[slot]
            if opts.get('handle') != filter_handle(port):
                if installing and (row.get('kind') != 'flower' or row.get('protocol') != family):
                    raise Error(f'{self.iface} {HOOK[direction]} 优先级 {slot} 被占用')
                continue
            keys = {'eth_type': 'ipv4' if family == 'ip' else 'ipv6',
                    'ip_proto': proto, FIELD[direction]: int(port)}
            actions = opts.get('actions', [])
            expected_action = {'kind': 'mirred', 'mirred_action': 'redirect',
                               'direction': 'egress', 'control_action': {'type': 'stolen'},
                               'cookie': filter_cookie(port, direction, slot)}
            dest = actions[0].get('to_dev') if actions else None
            name = ifb_name(port, direction)
            if (row.get('kind') != 'flower' or row.get('protocol') != family
                    or opts.get('keys') != keys or not opts.get('skip_hw') or len(actions) != 1
                    or any(actions[0].get(k) != v for k, v in expected_action.items())
                    or dest not in (name, '*') or slot in existing):
                raise Error(f'端口 {port} 的 {direction} 过滤规则冲突，未覆盖')
            existing[slot] = dest == name
        return existing

    def check_rate(self, rate):
        mtu = self.links[self.iface]['mtu']
        if rate and bucket(rate) < mtu + 64:
            raise ShapeError(f'{mbps(rate)} Mbps 的队列无法容纳 {self.iface} 的 MTU {mtu}')

    def configure(self, port, direction, rate, latency=LATENCY):
        name = ifb_name(port, direction)
        device = self.device(port, direction)
        existing = self.rules(port, direction, installing=bool(rate))
        args = ('dev', self.iface, HOOK[direction])
        handle = hex(filter_handle(port))
        if not rate:
            for pref, family, _ in MATCHES:
                if pref in existing:
                    command('tc', 'filter', 'del', *args, 'protocol', family,
                            'pref', str(pref), 'handle', handle, 'flower')
            if device:
                command('ip', 'link', 'del', 'dev', name)
            return
        if not self.clsact:
            raise Error(f'{self.iface} 缺少 clsact')
        self.check_rate(rate)
        if not device:
            command('ip', 'link', 'add', 'name', name, 'type', 'ifb')
            try:
                command('ip', 'link', 'set', 'dev', name, 'alias', marker(port, direction))
            except Error:
                command('ip', 'link', 'del', 'dev', name)
                raise
        mtu = self.links[self.iface]['mtu']
        if not device or 'UP' not in device.get('flags', []) or device.get('mtu') != mtu:
            command('ip', 'link', 'set', 'dev', name, 'mtu', str(mtu), 'up')
        root = self.roots.get(name, {})
        if not matches_shape(root, rate, latency):
            operation = 'change' if root.get('kind') == 'tbf' and root.get('handle') == '1:' else 'replace'
            command('tc', 'qdisc', operation, 'dev', name, 'root', 'handle', '1:', 'tbf',
                    'rate', f'{rate}bit', 'burst', str(bucket(rate)), 'latency', f'{latency}us')
            rows = query('tc', '-j', 'qdisc', 'show', 'dev', name, 'root')
            if not any(matches_shape(row, rate, latency) for row in rows if row.get('root')):
                raise ShapeError(f'{name} 的内核队列无法应用 {mbps(rate)} Mbps 和预期缓冲参数')
        for pref, family, proto in MATCHES:
            if not existing.get(pref, False):
                operation = 'replace' if pref in existing else 'add'
                command('tc', 'filter', operation, *args, 'protocol', family, 'pref', str(pref),
                        'handle', handle, 'flower', 'skip_hw', 'ip_proto', proto,
                        FIELD[direction], port, 'action', 'mirred', 'egress', 'redirect', 'dev', name,
                        'cookie', filter_cookie(port, direction, pref))

    def healthy(self, port, direction, rate, latency=LATENCY):
        device = self.device(port, direction)
        rules = self.rules(port, direction, installing=bool(rate))
        if not rate:
            return not device and not rules
        return (bool(device) and 'UP' in device.get('flags', [])
                and device.get('mtu') == self.links[self.iface]['mtu'] and len(rules) == len(MATCHES)
                and all(rules.values())
                and matches_shape(self.roots.get(ifb_name(port, direction), {}), rate, latency))


class Load:
    """Accumulate qualified seconds over a bounded moving window."""

    def __init__(self, seconds, gap=3.3):
        self.seconds = seconds
        self.span = seconds + min(6, seconds / 5)
        self.gap = gap
        self.samples = deque()
        self.last_active = None

    def add(self, start, end, active):
        if active:
            if self.last_active is not None and start - self.last_active > self.gap:
                self.samples.clear()
            self.samples.append((start, end))
            self.last_active = end
        elif self.last_active is not None and end - self.last_active > self.gap:
            self.samples.clear()
            self.last_active = None
        cutoff = end - self.span
        while self.samples and self.samples[0][1] <= cutoff:
            self.samples.popleft()
        return sum(b - max(a, cutoff) for a, b in self.samples)


class Saturation:
    """Measure average rate and queue pressure across the same time window."""

    def __init__(self, seconds):
        self.seconds = seconds
        self.samples = deque()
        self.bits = 0.0
        self.pressured = 0.0
        self.last_busy = None

    def add(self, start, end, wire, pressure, base):
        busy = pressure and wire >= base * .5
        if self.last_busy is not None and (start if busy else end) - self.last_busy > 3.3:
            self.samples.clear()
            self.bits = self.pressured = 0.0
            self.last_busy = None
        if busy:
            self.last_busy = end
        if self.last_busy is None:
            return 0, None, False
        elapsed = end - start
        self.samples.append((start, end, wire, busy))
        self.bits += elapsed * wire
        self.pressured += elapsed * busy
        cutoff = end - self.seconds
        while self.samples[0][1] <= cutoff:
            a, b, rate, had_pressure = self.samples.popleft()
            self.bits -= (b - a) * rate
            self.pressured -= (b - a) * had_pressure
        a, _, rate, had_pressure = self.samples[0]
        trim = max(0, cutoff - a)
        duration = end - max(a, cutoff)
        average = (self.bits - trim * rate) / duration
        ready = (a <= cutoff and busy and average >= base * .95
                 and self.pressured - trim * had_pressure >= self.seconds * .8)
        return duration, average, ready


def mode(policy, state):
    return state.get('phase', 'monitor') if policy.get('auto') else 'static'


def target(policy, direction, state):
    return (policy['auto']['limit'][direction] if mode(policy, state) == 'hold'
            else policy['base'][direction])


def shaping_latency(policy, direction, state):
    if mode(policy, state) != 'hold' or 'queue_settle_until' not in state:
        return LATENCY
    rate = policy['auto']['limit'][direction]
    previous_capacity = queue_capacity(policy['base'][direction])
    if previous_capacity <= queue_capacity(rate):
        return LATENCY
    latency = (previous_capacity - bucket(rate)) * 1_000_000 // (rate // 8)
    return min(latency, MAX_TRANSITION_LATENCY)


def runtime():
    r = read(RUN / 'status.json', {})
    return r.get('ports', {}) if r.get('boot') == BOOT else {}


def save_runtime(info):
    save(RUN / 'status.json', {'boot': BOOT, 'ports': info})


def status_for(info, port, policy):
    current = info.get(port, {})
    if current.get('revision') != policy['revision']:
        current = {'revision': policy['revision'], 'dirs': {d: {} for d in DIRS}}
        info[port] = current
    return current['dirs']


def finish_deletions(config, info, ports):
    if ports:
        for port in ports:
            del config['ports'][port]
            info.pop(port, None)
        save(STATE, config, durable=True)


class Watcher:
    def __init__(self):
        self.streams = {}
        self.next_audit = 0

    def run(self, config, info):
        now = clock()
        policies = config['ports']
        for port in set(info) - policies.keys():
            info.pop(port)
        current = roots(qdiscs())
        check_all = now >= self.next_audit
        if check_all:
            self.next_audit = now + 10
        kernel = None
        selected = set()
        deleted = []
        for port, policy in policies.items():
            statuses = status_for(info, port, policy)
            deleting = not any(policy['base'].values())
            for direction in DIRS:
                state = statuses[direction]
                rate = target(policy, direction, state)
                q = current.get(ifb_name(port, direction), {})
                key = (port, direction, policy['revision'], policy['base'][direction], state.get('sample_id'))
                selected.add(key)
                try:
                    settle = state.get('queue_settle_until')
                    if settle is not None and now >= settle and (
                            q.get('backlog', 0) <= queue_capacity(rate)
                            or now >= settle + QUEUE_SETTLE_MAX_SECONDS - QUEUE_SETTLE_SECONDS):
                        state.pop('queue_settle_until')
                        save_runtime(info)
                    latency = shaping_latency(policy, direction, state)
                    shape_ok = not rate or matches_shape(q, rate, latency)
                    if state.get('invalid_shape') == [rate, latency] and not shape_ok:
                        continue
                    if deleting or check_all or not shape_ok or 'invalid_shape' in state:
                        if kernel is None:
                            kernel = Kernel(config['iface'], prepare=bool(policies))
                        if not kernel.healthy(port, direction, rate, latency):
                            kernel.configure(port, direction, rate, latency)
                            self.streams.pop(key, None)
                            state['error'] = None
                            continue
                        state.pop('invalid_shape', None)
                        state['error'] = None
                    if deleting or state.get('error'):
                        continue
                    change = self.measure(policy, direction, state, key, q, now)
                    if change:
                        new_rate = target(policy, direction, state)
                        if new_rate < rate:
                            state['queue_settle_until'] = now + QUEUE_SETTLE_SECONDS
                        else:
                            state.pop('queue_settle_until', None)
                        rate = new_rate
                        latency = shaping_latency(policy, direction, state)
                        # Persist the transition before changing the rate. A restarted
                        # watchdog reconciles the pending rate against the same state.
                        save_runtime(info)
                        Kernel(config['iface']).configure(port, direction, rate, latency)
                        print(f'{port} {direction}: {change}', flush=True)
                except Error as exc:
                    if state.get('error') != str(exc):
                        print(f'{port} {direction}: {exc}', file=sys.stderr, flush=True)
                    state['error'] = str(exc)
                    if isinstance(exc, ShapeError):
                        state['invalid_shape'] = [rate, latency]
                    self.streams.pop(key, None)
            if deleting and all(not status.get('error') for status in statuses.values()):
                deleted.append(port)
        finish_deletions(config, info, deleted)
        self.streams = {k: v for k, v in self.streams.items() if k in selected}
        save_runtime(info)

    def measure(self, policy, direction, state, key, queue, now):
        settings = policy.get('auto')
        stream = self.streams.setdefault(key, {})
        before = stream.get('last')
        count = tuple(queue.get(name, 0) for name in ('bytes', 'overlimits', 'drops'))
        stream['last'] = (now, *count)
        mode_now = mode(policy, state)
        if before is None:
            valid = False
        else:
            start, *previous = before
            elapsed = now - start
            valid = 0.5 <= elapsed <= 2.5 and all(a >= b for a, b in zip(count, previous))
        wire = (count[0] - previous[0]) * 8 / elapsed if valid else 0
        pressure = (count[1] - previous[1]) / elapsed >= 3 if valid else False
        state.update(mbps=round(wire/1e6, 3) if valid else None, drops=count[2],
                     backlog=queue.get('backlog', 0), seconds=0)
        state.pop('window_mbps', None)
        if not settings:
            return None
        if mode_now == 'hold':
            reduced = settings['limit'][direction]
            if valid and (wire >= reduced * .85 or (wire >= reduced * .20 and pressure)):
                state['until'] = now + settings['hold']
            if now >= state['until']:
                cooldown = settings['cooldown']
                state.update(phase='cooldown' if cooldown else 'monitor', until=now+cooldown)
                stream.pop('load', None)
                return f'恢复基础速度 {mbps(policy["base"][direction])} Mbps'
            return None
        if mode_now == 'cooldown' and now < state['until']:
            return None
        if mode_now == 'cooldown':
            state.update(phase='monitor', until=None)
            return None
        if not valid:
            stream.pop('load', None)
            return None
        base = policy['base'][direction]
        trigger = settings['trigger_bp']
        load = stream.get('load')
        if trigger == 10000:
            if load is None:
                stream['load'] = load = Saturation(settings['after'])
            qualified, average, ready = load.add(start, now, wire, pressure, base)
            if average is not None:
                state['window_mbps'] = round(average / 1e6, 3)
        else:
            active = wire * 10000 >= base * trigger
            if load is None:
                stream['load'] = load = Load(settings['after'])
            qualified = load.add(start, now, active)
            ready = active and qualified >= settings['after']
        state['seconds'] = round(qualified, 2)
        if ready:
            state.update(phase='hold', until=now+settings['hold'], seconds=0)
            stream.pop('load', None)
            return f'自动降速 {mbps(settings["limit"][direction])} Mbps'
        return None


def rate_argument(text):
    try:
        rate = Decimal(text) * 1_000_000
    except DecimalException as exc:
        raise argparse.ArgumentTypeError('速度须为 Mbps 数字') from exc
    if (not rate.is_finite() or rate < 0 or rate > 100_000_000_000
            or rate % 8 or (rate and rate < 1000)):
        raise argparse.ArgumentTypeError('速度须为 0 或 0.001–100000 Mbps，且可换算为整数字节/秒')
    return int(rate)


def mbps(bits):
    return f'{Decimal(bits)/1_000_000:f}'.rstrip('0').rstrip('.') if bits % 1_000_000 else str(bits//1_000_000)


def port_argument(text):
    if not re.fullmatch(r'[0-9]{1,5}', text) or not 1 <= int(text) <= 65535:
        raise argparse.ArgumentTypeError('端口须为 1–65535')
    return str(int(text))


def time_argument(text):
    m = re.fullmatch(r'([0-9]{1,8})([smhd])', text)
    if not m:
        raise argparse.ArgumentTypeError('时间须带 s、m、h 或 d')
    seconds = int(m[1]) * {'s': 1, 'm': 60, 'h': 3600, 'd': 86400}[m[2]]
    if seconds > 30*86400:
        raise argparse.ArgumentTypeError('最长 30 天')
    return seconds


def percent_argument(text):
    try:
        value = Decimal(text)*100
    except DecimalException as exc:
        raise argparse.ArgumentTypeError('阈值须为百分数') from exc
    if not value.is_finite() or not 0 < value <= 10000 or value != int(value):
        raise argparse.ArgumentTypeError('阈值须大于 0 且不超过 100，最多两位小数')
    return int(value)


def settings():
    value = read(STATE, None)
    if value is None:
        raise Error('请先安装并选择网卡')
    if value.get('version') != 1:
        raise Error('不支持的状态文件版本')
    return value


def install(iface):
    old = read(STATE, None)
    if old:
        if iface and iface != old.get('iface'):
            raise Error(f'已绑定 {old.get("iface")}')
        if old.get('version') != 1:
            raise Error('不支持的状态文件版本')
        print(f'设备: {old["iface"]}')
        return
    if not iface:
        route = query('ip', '-j', 'route', 'show', 'default')
        if not route:
            route = query('ip', '-6', '-j', 'route', 'show', 'default')
        choices = {r['dev'] for r in route if r.get('dev')}
        if len(choices) != 1:
            raise Error('默认出口不唯一，请用 --iface 指定受管理网卡')
        iface = choices.pop()
    device = links().get(iface)
    if not device or iface == 'lo' or device.get('linkinfo', {}).get('info_kind') == 'ifb':
        raise Error(f'无法在 {iface} 上管理本机端口')
    save(STATE, {'version': 1, 'iface': iface, 'ports': {}}, durable=True)
    print(f'设备: {iface}')


def policy_data(base, auto=None):
    return {'revision': uuid.uuid4().hex, 'base': base, 'auto': auto}


def preflight_port(kernel, port, policy):
    for d in DIRS:
        kernel.device(port, d)
        kernel.check_rate(policy['base'][d])
        if policy.get('auto'):
            kernel.check_rate(policy['auto']['limit'][d])
        kernel.rules(port, d, installing=bool(policy['base'][d]))


def apply_port(config, port, policy, status=None):
    # Check both directions before changing any owned queue or filter.
    kernel = Kernel(config['iface'], prepare=any(policy['base'].values()))
    preflight_port(kernel, port, policy)
    status = status or {}
    for d in DIRS:
        state = status.get(d, {})
        kernel.configure(port, d, target(policy, d, state), shaping_latency(policy, d, state))


def edit_direction(config, port, direction, rate):
    old = config["ports"][port]
    auto = old.get("auto")
    new = copy.deepcopy(old)
    new["base"][direction] = rate
    if auto and not all(0 < auto["limit"][d] < new["base"][d] for d in DIRS):
        raise Error("自动模式要求基础速度大于降档速度，原策略未改变")
    if old == new:
        return
    if not any(new["base"].values()):
        return change_port(config, port, None)
    # Preserve the revision and the other stream, including its in-memory window.
    info = runtime()
    before = copy.deepcopy(info)
    states = status_for(info, port, old)
    state = states[direction]
    if state.get("error") or state.get("invalid_shape"):
        raise Error("请先修复异常限速队列")
    kernel = Kernel(config["iface"], prepare=True)
    preflight_port(kernel, port, new)
    original = state.copy()
    state.update(sample_id=uuid.uuid4().hex, seconds=0, mbps=None)
    state.pop("window_mbps", None)
    def apply(policy, snapshot):
        Kernel(config["iface"]).configure(port, direction, target(policy, direction, snapshot),
                                          shaping_latency(policy, direction, snapshot))
    try:
        apply(new, state)
        save_runtime(info)
        config["ports"][port] = new
        save(STATE, config, durable=True)
    except (Error, OSError, ValueError, subprocess.SubprocessError):
        config["ports"][port] = old
        try:
            save(STATE, config, durable=True)
        finally:
            try:
                save_runtime(before)
            finally:
                apply(old, original)
        raise
    print(f"{port} 已更新，保留原限速模式")


def change_port(config, port, new):
    ports = config['ports']
    old = ports.get(port)
    info = runtime()
    status = status_for(info, port, old) if old else {}
    if (old and new and old['base'] == new['base'] and old.get('auto') == new.get('auto')
            and any(new['base'].values())):
        apply_port(config, port, old, status)
        print(f'{port} 配置一致，保留当前计时')
        return
    empty = policy_data(dict.fromkeys(DIRS, 0))
    if new is None or not any(new['base'].values()):
        # Keep a zero-rate intent until the cleanup has succeeded.
        new = empty
    # A rejected rule must never become a stored policy or affect either direction.
    preflight_port(Kernel(config['iface']), port, new)
    ports[port] = new
    save(STATE, config, durable=True)
    try:
        apply_port(config, port, new)
    except Error as exc:
        if old:
            ports[port] = old
        else:
            ports[port] = empty
        save(STATE, config, durable=True)
        try:
            apply_port(config, port, old or empty, status)
            if not old:
                del ports[port]
                save(STATE, config, durable=True)
        except Error as rollback:
            print(f'回退待修复: {rollback}', file=sys.stderr)
        raise exc
    if new is empty:
        finish_deletions(config, info, [port])
    info.pop(port, None)
    save_runtime(info)
    print(f'{port} 已更新')


def require(ports, port):
    if port not in ports:
        raise Error(f'端口 {port} 未配置')
    return ports[port]


def inspect(config, port=None, as_json=False, audit=False):
    ports = config['ports']
    if port is not None:
        require(ports, port)
        ports = {port: ports[port]}
    info = runtime()
    kernel = Kernel(config['iface'])
    output = []
    for port, policy in sorted(ports.items(), key=lambda pair: int(pair[0])):
        states = status_for(info, port, policy)
        row = {'port': int(port), 'policy': policy, 'directions': {}}
        for d in DIRS:
            state = states[d]
            rate = target(policy, d, state)
            try:
                ok = kernel.healthy(port, d, rate, shaping_latency(policy, d, state))
            except Error as exc:
                ok = False
                state = dict(state, error=str(exc))
            row['directions'][d] = dict(state, phase=mode(policy, state), target=rate, healthy=ok)
        output.append(row)
    if as_json:
        print(json.dumps(output, ensure_ascii=False))
    else:
        if not output:
            print('暂无限速策略')
        for row in output:
            auto = row['policy'].get('auto')
            label = ('静态' if not auto else
                     f'自动 阈值={auto["trigger_bp"]/100:g}% 累计={auto["after"]}s')
            print(f'{row["port"]} {label}')
            for d, view in row['directions'].items():
                measured = view.get('mbps')
                average = view.get('window_mbps')
                phase = view['phase']
                status = 'OK' if view['healthy'] else '异常'
                remaining = max(0, view['until']-clock()) if view.get('until') is not None and phase in ('hold','cooldown') else 0
                progress = (f'  窗口={view.get("seconds", 0):g}s  均速={average:g} Mbps' if average is not None
                            else f'  满载={view.get("seconds", 0):g}s')
                print(f'  {d}: {mbps(view["target"])} Mbps  {phase}  内核={status}'
                      f'  采样={measured if measured is not None else "-"} Mbps'
                      f'{progress}  等待={remaining:.0f}s'
                      f'  丢包={view.get("drops", 0)}')
                if view.get('error'):
                    print(f'    {view["error"]}')
    return int(audit and any(not d['healthy'] for row in output for d in row['directions'].values()))


def parser():
    root = argparse.ArgumentParser(description='本机 TCP/UDP 按端口队列限速')
    cmds = root.add_subparsers(dest='cmd', required=True)
    cmds.add_parser('install').add_argument('--iface')
    static = cmds.add_parser('set')
    static.add_argument('port', type=port_argument)
    static.add_argument('up', type=rate_argument)
    static.add_argument('down', type=rate_argument)
    for d in DIRS:
        part = cmds.add_parser(d)
        part.add_argument('port', type=port_argument)
        part.add_argument('rate', type=rate_argument)
    cmds.add_parser('del', aliases=['delete']).add_argument('port', type=port_argument)
    owned = cmds.add_parser('delete-owned')
    owned.add_argument('port', type=port_argument)
    owned.add_argument('owner')
    show = cmds.add_parser('show')
    show.add_argument('port', type=port_argument)
    show.add_argument('--json', action='store_true')
    for name in ('list', 'report', 'audit', 'status'):
        cmds.add_parser(name).add_argument('--json', action='store_true')
    auto = cmds.add_parser('auto').add_subparsers(dest='auto_cmd', required=True)
    new = auto.add_parser('set')
    new.add_argument('port', type=port_argument)
    new.add_argument('--defaults', action='store_true', help='50/50 Mbps，80%%，60s，20/20 Mbps，保护120s，冷却0s')
    for d in ('up', 'down', 'auto-up', 'auto-down'):
        new.add_argument(f'--{d}', type=rate_argument)
    new.add_argument('--trigger', type=percent_argument)
    new.add_argument('--after', type=time_argument)
    new.add_argument('--hold', type=time_argument)
    new.add_argument('--cooldown', type=time_argument)
    auto.add_parser('off').add_argument('port', type=port_argument)
    view = auto.add_parser('status')
    view.add_argument('port', type=port_argument)
    view.add_argument('--json', action='store_true')
    for name in ('repair', 'watch', 'resident'):
        cmds.add_parser(name)
    return root


def run_watcher(single):
    watcher = Watcher()
    # Each process has its own sample windows. Sharing only the state-file
    # lock would allow duplicate watchers to alternate on one port.
    with locked('watcher.lock', nonblocking=True):
        while True:
            start = clock()
            try:
                with locked():
                    watcher.run(settings(), runtime())
            except Error as exc:
                if single:
                    raise
                print(exc, file=sys.stderr, flush=True)
                time.sleep(2)
            if single:
                return 0
            time.sleep(max(0, 1.035 - (clock()-start)))


def auto_parameters(args):
    if args.defaults:
        if any(getattr(args, k) is not None for k in AUTO_DEFAULTS):
            raise Error('--defaults 不能与自定义参数混用')
        vars(args).update(AUTO_DEFAULTS)
    else:
        if args.cooldown is None:
            args.cooldown = AUTO_DEFAULTS['cooldown']
        if any(getattr(args, k) is None for k in AUTO_DEFAULTS):
            raise Error('请指定 --defaults 或提供完整自定义参数（仅 --cooldown 可省略）')


def execute(args):
    if args.cmd == 'auto' and args.auto_cmd == 'set':
        auto_parameters(args)
    if args.cmd in ('watch', 'resident'):
        return run_watcher(args.cmd == 'watch')
    with locked():
        if args.cmd == 'install':
            install(args.iface)
            return 0
        config = settings()
        ports = config['ports']
        if args.cmd in ('show', 'list', 'report', 'audit', 'status') or (
                args.cmd == 'auto' and args.auto_cmd == 'status'):
            return inspect(config, getattr(args, 'port', None), args.json, args.cmd == 'audit')
        if args.cmd == 'repair':
            info = runtime()
            for port, policy in ports.items():
                apply_port(config, port, policy, status_for(info, port, policy))
            deleted = [port for port, policy in ports.items() if not any(policy['base'].values())]
            if deleted:
                finish_deletions(config, info, deleted)
                save_runtime(info)
            return 0
        port = args.port
        existing = ports.get(port)
        if existing is not None and ("owner" in existing and
                (not isinstance(existing["owner"], str) or not re.fullmatch("[0-9a-f]{32}", existing["owner"]))):
            raise Error("限速归属异常")
        expected = os.environ.get("JIESHU_EXPECT_POLICY")
        if expected is not None and json.loads(expected) != existing:
            raise Error("原限速策略已改变，请重新确认")
        if args.cmd == "delete-owned":
            previous = ports.get(port)
            if not previous or previous.get("owner") != args.owner:
                raise Error("限速策略的归属已改变")
            change_port(config, port, None)
            return 0
        previous = ports.get(port)
        owner = os.environ.get("JIESHU_RULE_OWNER")
        if owner and (not re.fullmatch(r"[0-9a-f]{32}", owner)
                      or (previous is not None and previous.get("owner") != owner)):
            raise Error("端口已有独立限速或其他节点的策略，请先处理")
        if args.cmd == 'set':
            new = policy_data({'up': args.up, 'down': args.down})
        elif args.cmd in DIRS:
            if previous:
                edit_direction(config, port, args.cmd, args.rate)
                return 0
            base = ports.get(port, {'base': dict.fromkeys(DIRS, 0)})['base'].copy()
            base[args.cmd] = args.rate
            new = policy_data(base)
        elif args.cmd in ('del', 'delete'):
            require(ports, port)
            new = None
        elif args.auto_cmd == 'off':
            new = policy_data(require(ports, port)['base'])
        else:
            base = {'up': args.up, 'down': args.down}
            limit = {'up': args.auto_up, 'down': args.auto_down}
            if any(not 0 < limit[d] < base[d] for d in DIRS) or not args.after or not args.hold:
                raise Error('自动模式要求双向 0 < 降档速度 < 基础速度，且持续和保护时间大于零')
            new = policy_data(base, {'limit': limit, 'trigger_bp': args.trigger, 'after': args.after,
                                     'hold': args.hold, 'cooldown': args.cooldown})
        if new is not None:
            owner = owner or (previous or {}).get("owner")
            if owner:
                if not re.fullmatch(r"[0-9a-f]{32}", owner):
                    raise Error("节点归属标识无效")
                new["owner"] = owner
        change_port(config, port, new)
        return 0


if __name__ == '__main__':
    try:
        sys.exit(execute(parser().parse_args()))
    except (Error, OSError, json.JSONDecodeError) as exc:
        print(f'portbw: {exc}', file=sys.stderr)
        sys.exit(1)
    except KeyboardInterrupt:
        sys.exit(130)

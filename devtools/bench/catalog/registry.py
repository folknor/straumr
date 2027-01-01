"""Compile family declarations into brokkr tables, Lua bindings and Rust entry points."""
import ast
import layout
import functools
import subprocess
from string import Template
import json
from pathlib import Path
import re
import tomllib

from rules import rules, encoded
from keys import SIGNATURES
from columns import UNITS, wire as wire_types

ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent
SRC = HERE.parent / 'src'
q = json.dumps
from peers import PEERS, SHARED, roles, extra

# Options with no default that remain optional after the script chooses work.
OPTIONAL = {
    'http-reply': 'bytes headers fields', 'http-compress': 'bytes type reply',
    'mlkem': 'set', 'sftp-idle': 'seconds hold', 'sftp-decode': 'packet offset feed',
    'roots-load': 'bundle scratch', 'web-verify': 'ocsp', 'signature': 'pem',
    'tls-idle': 'extra', 'tls-idle-peer': 'extra',
}
# A selection in a data tree is not itself a file argument.
SELECT = {
    'crl-verify': 'case', 'rsa-public-key': 'bits', 'x509-parse': 'case',
    'web-verify': 'staple', 'roots-load': 'source', 'signature': 'key', 'http-decode': 'coding',
}


def bindings(name, params, data):
    options = {}
    for k, spec in params.items():
        if k in ('mask', 'build', 'identity', 'client-identity', 'gib', 'file_mib'):
            continue
        if 'from' in spec:
            if SELECT.get(name) == k or (name == 'web-verify' and k in ('kind', 'names')):
                nodes = [data]
                for part in spec['from'].split('.')[1:]:
                    nodes = [child for node in nodes for child in
                             (node.values() if part.startswith('{') else [node[part]])]
                spec = dict(choices=sorted(set().union(*nodes)), selector=True)
            elif spec.get('default_only') or k in ('extra', 'body', 'plain', 'script'):
                if name == 'cert-issue' and k == 'plain':
                    k = 'key'
                spec = dict(path=True, source=k)
            else:
                continue
        if k == 'sftp_server':
            k, spec = 'sftp-server', dict(path=True, source='sftp_server')
        if k == 'beside_as':
            k, spec = 'beside-as', dict(spec, source=k)
        if k == 'rtt':
            k, spec = 'rtt-ms', dict(spec, min=0, source=k)
        if k == 'beside':
            spec = dict(spec, min=0)
        if k == 'target':
            spec = dict(spec, choices=[*spec['choices'], 'none'])
        if k == 'chunk' and name.startswith('sftp-'):
            spec = dict(spec, min=spec['min'] * 1024, max=spec['max'] * 1024, step=1024)
        options[k] = spec
    for bench, k in [('crl-verify', 'leaf'), ('web-verify', 'ocsp'), ('http-decode', 'encoded')]:
        if name == bench:
            options[k] = dict(path=True)
    if name.startswith('proxy-') or name in ('roots-load', 'sftp-files', 'sftp-transfer', 'sftp-list', 'sftp-ops', 'sftp-release'):
        options['scratch'] = dict(path=True)
    if name == 'sftp-decode':
        options['bytes'] = dict(integer='u64', min=1 << 30, max=(2**32-1) << 30, step=1 << 30)
    if name == 'sftp-session':
        options['rtt-ms'] = dict(integer='u32', min=0, max=0)
    if name in ('sftp-files', 'sftp-transfer'):
        names = 1 if name == 'sftp-transfer' else 256
        options['names'] = dict(integer='u32', min=names, max=names)
        if name == 'sftp-transfer':
            options['size'] = dict(integer='u64', min=1 << 20, max=params['file_mib']['max'] << 20, step=1 << 20)
            options['files'] = dict(integer='u64', min=1, max=(2**32-1) << 10)
    return options


OPS = {ast.Eq: '==', ast.NotEq: '!=', ast.Gt: '>', ast.Lt: '<', ast.GtE: '>=',
       ast.LtE: '<=', ast.Mod: '%', ast.Mult: '*', ast.Add: '+', ast.And: '&&', ast.Or: '||'}


def compile_rule(source, params, lua):
    names = {k.replace('-', '_'): k for k in params}

    def render(node):
        if isinstance(node, ast.Name):
            key = names[node.id]
            numeric = 'integer' in params[key]
            if lua:
                value = f'p[{q(key)}]'
                if numeric:
                    value = f'(tonumber({value}) or 0)'
            else:
                value = f'plan.{"number" if numeric else "word"}({q(key)})'
            return value, int if numeric else str
        if isinstance(node, ast.Constant):
            return q(node.value), type(node.value)
        if isinstance(node, ast.Call) and node.func.id == 'int':
            value, kind = render(node.args[0])
            assert kind is bool
            return (f'({value} and 1 or 0)' if lua else f'u128::from({value[1:-1]})'), int
        if isinstance(node, ast.BoolOp):
            items, kind, result = node.values, bool, bool
            op = node.op
        elif isinstance(node, ast.Compare):
            items, kind, result = [node.left, *node.comparators], None, bool
            op, = node.ops
        else:
            items, kind, result = [node.left, node.right], int, int
            op = node.op
        token = OPS[type(op)]
        if lua:
            token = {'!=': '~=', '&&': 'and', '||': 'or'}.get(token, token)
        values = []
        for item in items:
            value, actual = render(item)
            kind = kind or actual
            if kind != actual:
                raise ValueError(source)
            values.append(value)
        if not lua and token == '!=' and values[1] == '""':
            return f'(!{values[0]}.is_empty())', bool
        if (not lua and token == '!=' and values[1] == '0'
                and isinstance(node.left, ast.BinOp) and isinstance(node.left.op, ast.Mod)):
            dividend, _ = render(node.left.left)
            divisor, _ = render(node.left.right)
            return f'(!{dividend}.is_multiple_of({divisor}))', bool
        return '(' + (' ' + token + ' ').join(values) + ')', result

    expr, kind = render(ast.parse(source, mode='eval').body)
    assert kind is bool
    return expr[1:-1]


def predicates(name, params):
    if 'identity' in params and name != 'tls-negotiation':
        if 'tls' in params:
            yield 'tls == "no" and identity != "ecdsa-p256"', '--identity needs --tls yes'
        guard = 'tls == "yes" and ' if 'tls' in params else ''
        yield guard + 'identity == "mldsa65"', '--identity mldsa65 needs the private policy of tls-negotiation'
    if 'client-identity' in params:
        yield 'client_identity == "mldsa65"', '--client-identity mldsa65 needs a private policy'
    yield from rules.get(name, [])





def unit(key):
    if key.endswith('-ms') or key in ('interval', 'ping-interval', 'read-timeout'):
        return 'Millis'
    if key.endswith('-us'):
        return 'Micros'
    if key.endswith('-bytes') or key in ('bytes', 'size', 'chunk', 'frame', 'len', 'feed',
                                         'message', 'queue', 'total', 'peer-window', 'read'):
        return 'Bytes'
    if key in ('seconds', 'hold'):
        return 'Seconds'
    return 'Cores' if key == 'cores' else 'Count'


def rust_plan(name, options, checks, required, when=()):
    lines = [f'        {q(name)} => {{']
    for k, spec in options.items():
        optional = spec.get('optional', False) or k in OPTIONAL.get(name, '').split() or k == 'sftp-server'
        if 'integer' in spec:
            low = spec.get('min', 0)
            high = spec.get('max', 2**int(spec['integer'][1:])-1)
            domain = f'Domain::Integer({low}, {high}, Unit::{unit(k)})'
        elif 'choices' in spec:
            domain = f'Domain::Choice(&{q(spec["choices"])})'
        else:
            assert spec['path']
            domain = 'Domain::Path'
        lines.append(f'            plan.read({q(k)}, {domain}, {str(optional).lower()})?;')
        if 'step' in spec:
            lines.append(f'            if !plan.number({q(k)}).is_multiple_of({spec["step"]}) {{ return Err("--{k} has a fractional input unit".into()); }}')
    internal = []
    if name == 'proxy-settings':
        internal.extend(['helper-shell', 'helper-sleep'])
    lines.append('            args.only(&' + q(list(options) + internal) + ')?;')
    checks = sorted(checks, key=lambda rule: 'identity' in rule[0])
    identities = set()
    for expr, reason in checks:
        names = {node.id for node in ast.walk(ast.parse(expr)) if isinstance(node, ast.Name)}
        for key in ('identity', 'client-identity'):
            if key.replace('-', '_') in names and key not in identities:
                lines.append(f'            plan.identity({q(key)}, {q(key.replace("identity", "key"))})?;')
                identities.add(key)
        domains = dict(options, identity={}, **{'client-identity': {}})
        lines.append(f'            if {compile_rule(expr, domains, False)} {{ return Err({q(reason)}.into()); }}')
    for condition, fields in when:
        lines.append(f'            if {compile_rule(condition, options, False)} {{ plan.extra.extend({q(fields.split())}); }}')
    lines.extend([f'            &{q(required)}', '        }'])
    return '\n'.join(lines)


def lua_plan(name, params, options, checks, required, when):
    echo = []
    numeric = []
    labels = []
    for k, spec in options.items():
        if spec.get('path'):
            continue
        (numeric if 'integer' in spec else labels).append(k)
        if k in ('count', 'bytes', 'requests', 'messages') and k in required and name != 'sftp-decode' and not name.startswith(('proxy-', 'http-client', 'http-callers', 'http-cancel')):
            echo.append(k)
    if name == 'tls-handshake':
        echo.append('handshakes')
    if name == 'ws-messages':
        echo += [k for k in options if k != 'messages']
    units = ', '.join(f'[{q(k)}] = {q(UNITS[unit(k)])}' for k in numeric)
    lines = [f'plans[{q(name)}] = {{', f'    required = {{ {", ".join(map(q, required))} }},',
             f'    numeric = {{ {units} }}, labels = "{ " ".join(labels) }",',
             f'    echo = "{ " ".join(echo) }",',
             '    check = function(p, given)']
    for expr, reason in checks:
        lines.append(f'        if {compile_rule(expr, params, True)} then fail({q(reason)}) end')
    lines.append('    end,')
    if when:
        lines.append('    extra = function(p, require_field)')
        for condition, fields in when:
            lines.append(f'        if {compile_rule(condition, options, True)} then require_field("{fields}") end')
        lines.append('    end,')
    lines.append('    args = function(p, keys, a)')
    for k, spec in options.items():
        source = spec.get('source', k)
        val = f'p[{q(source)}]'
        if k == 'names' and name in ('sftp-transfer', 'sftp-files'):
            val = q(str(spec['min']))
        elif k == 'rtt-ms':
            val += ' or "0"'
        elif k == 'chunk' and name.startswith('sftp-'):
            val = f'tonumber({val}) * 1024'
        elif spec.get('selector'):
            val = f'keys[{q(k)}]'
        elif spec.get('path') and k != 'sftp-server':
            if k in ('scratch', 'pem', 'bundle', 'leaf', 'encoded', 'ocsp', 'extra', 'key') and (
                    k in ('scratch', 'pem', 'bundle', 'encoded', 'ocsp', 'extra') or
                    (name, k) in [('crl-verify', 'leaf'), ('cert-issue', 'key')]):
                continue
            val += '.file'
        lines.append(f'        a[{q(k)}] = a[{q(k)}] or {val}')
    allowed = ', '.join(f'[{q(k)}] = true' for k in options)
    lines.extend([f'        local allowed = {{ {allowed} }}',
                  '        for k in pairs(a) do if not allowed[k] then fail("undeclared --" .. k) end end'])
    for k in options:
        if k not in OPTIONAL.get(name, '').split() and k != 'sftp-server':
            lines.append(f'        if a[{q(k)}] == nil then fail("unresolved --{k}") end')
    lines.extend(['    end,', '}'])
    return '\n'.join(lines)


def sources():
    metrics = ['-- Generated by scripts/bench_inventory.py', 'return {']
    for origin, entries in tomllib.loads((HERE / 'metrics.toml').read_text()).items():
        for key, measure in entries.items():
            metrics.append(f'    {key} = {{ origin = "{origin}", unit = "{measure}" }},')
    yield ROOT / 'benches/lib/metrics.lua', '\n'.join(metrics + ['}', ''])
    yield SRC / 'process/roles.rs', roles()
    kinds = ['// Generated by scripts/bench_inventory.py', 'match name.as_str() {']
    schemes = ['-- Generated by scripts/bench_inventory.py', 'return {']
    for key, (kind, scheme) in SIGNATURES.items():
        kinds.append(f'    "{key}" => (Kind::{kind}, 0x{scheme:04x}),')
        schemes.append(f'    ["{key}"] = "x{scheme:04x}",')
    kinds.extend(['    _ => return Err(args.reject("unknown key")),', '}', ''])
    yield SRC / 'crypto/signature/keys.rs', '\n'.join(kinds)
    yield ROOT / 'benches/lib/schemes.lua', '\n'.join(schemes + ['}', ''])
    yield ROOT / 'benches/lib/sftp.lua', '-- Generated by scripts/bench_inventory.py\n' + (HERE / 'sftp.lua').read_text()
    layout.check_roads()
    yield ROOT / 'benches/lib/workers.lua', f'-- Generated by scripts/bench_inventory.py\nreturn {layout.CONNECT_WORKERS}\n'
    yield SRC / 'runtime/workers.rs', f'// Generated by scripts/bench_inventory.py\npub const CONNECT_WORKERS: u64 = {layout.CONNECT_WORKERS};\n'
    web = ['-- Generated by scripts/bench_inventory.py', 'return {']
    for manifest in sorted((HERE.parent / 'fixtures/pki').glob('web-*/manifest.json')):
        m = json.loads(manifest.read_text())
        web.append('    %s = { few = %d, many = %d, issuer = %s },' %
                   (m['kind'], m['names_few'], m['names_many'], q(m['issuer_key'])))
    yield ROOT / 'benches/lib/web.lua', '\n'.join(web + ['}', ''])
    groups, data, benches = {}, {}, {}
    fields = tomllib.loads((HERE / 'fields.toml').read_text())
    types = wire_types(fields)
    columns = ['-- Generated by scripts/bench_inventory.py', 'return {']
    for key, variants in sorted(types.items()):
        tags = ', '.join(f'{tag} = true' for tag in sorted(variants))
        columns.append(f'    ["{key}"] = {{ {tags} }},')
    yield ROOT / 'benches/lib/columns.lua', '\n'.join(columns + ['}', ''])
    units = ',\n    '.join(f'{key} => "{value}"' for key, value in UNITS.items())
    yield SRC / 'figure/units.rs', '// Generated by scripts/bench_inventory.py\nunits! {\n    ' + units + ',\n}\n'
    definitions = ['// Generated by scripts/bench_inventory.py']
    for symbol, definition in fields.items():
        key, origin, unit = definition.split()
        if unit == 'Label':
            kind, args = 'Label', ''
        else:
            kind, args = 'Metric', f', Unit::{unit}'
        definitions.append(f'pub const {symbol}: {kind} = {kind}("{key}", Origin::{origin}{args});')
    yield SRC / 'figure/field.rs', '\n'.join(definitions) + '\n'
    for path in sorted(HERE.glob('benches*.toml')):
        source = layout.expand(path.read_text())
        doc = tomllib.loads(source)
        groups.update(doc.get('bench_params', {}))
        for k, v in doc.get('data', {}).items():
            data.setdefault(k, {}).update(v)
        for name, recipe in doc.get('bench', {}).items():
            if name in benches:
                raise ValueError(f'duplicate {name}')
            benches[name] = recipe
        yield ROOT / 'brokkr.d' / path.name, '# Generated from devtools/bench/catalog by scripts/bench_inventory.py\n' + re.sub(r'^instrument\..*\n', '', source, flags=re.M)
    paths = sorted({path for f in (layout.identities, layout.pki) for section in f()
                    for path in re.findall('file = "devtools/bench/fixtures/(.*?)"', section)})
    inventory = ['// Generated by scripts/bench_inventory.py', 'pub const REQUIRED: &[&str] = &[']
    inventory.extend(f'    {q(path)},' for path in paths)
    digest = ', '.join(str(b) for b in bytes.fromhex(layout.ROADS['roads.json']))
    inventory.append('];\npub const ROADS: [u8; 32] = [ ' + digest)
    yield SRC / 'fixtures/layout.rs', '\n'.join(inventory + ['];', ''])
    if rules.keys() - benches.keys():
        raise ValueError('rules for an unknown bench')
    lua = ['-- Generated by scripts/bench_inventory.py', 'local plans = {}']
    rust = ['// Generated by scripts/bench_inventory.py', 'match name {']
    dispatch, public, conditions = {}, {}, {}
    needs = ['// Generated by scripts/bench_inventory.py', 'match name {']
    body = data['fixtures']['json']['roads']['file']
    if benches['http-compress']['params']['bytes']['max'] != (ROOT / body).stat().st_size:
        raise ValueError('http-compress byte limit differs from its fixture')
    for name, recipe in sorted(benches.items()):
        params = {}
        for group in recipe['uses']:
            params.update(groups[group])
        params.update(recipe.get('params', {}))
        instrument = recipe['instrument']
        isolation = instrument.get('isolation', 'none')
        platform = instrument.get('linux', False) or isolation in ('network', 'mount')
        runtime = instrument.get('runtime', 'none').title()
        features = recipe.get('features', [])
        check = ' && '.join(f'cfg!(feature = "{f}")' for f in features) or 'true'
        if name in ('p256-arithmetic','chacha20poly1305') or 'kernel_' in instrument['required']:
            check = 'cfg!(straumr_bench)'
        needs.append(f'    "{name}" => Needs {{ linux: {str(platform).lower()}, isolation: Isolation::{isolation.title()}, runtime: Policy::{runtime}, built: {check} }},')
        options = bindings(name, params, data)
        if name == 'signature' and SIGNATURES.keys() != set(options['key']['choices']):
            raise ValueError('signature key fixtures and scheme table differ')
        checks = list(predicates(name, params))
        required = instrument['required'].split()
        when = instrument.get('when', {}).items()
        for field in required + [k for _, keys in when for k in keys.split()]:
            if field not in types and not field.startswith('kernel_'):
                raise ValueError(f'{name}: untyped field {field}')
        lua.append(lua_plan(name, params, options, checks, required, when))
        # Old binaries have no knob columns. The measured build checks
        # its own declaration before emitting a frame.
        local = {'http-compress': ['knob_min_length'], 'server-idle': ['knob_tolerance_ms']}
        conditional = list(when)
        if name == 'sftp-list':
            conditional.append(('transport == "io"', 'knob_page'))
        rust.append(rust_plan(name, options, checks + encoded.get(name, []),
                              required + local.get(name, []), conditional))
        public[name], conditions[name] = options, checks
        dispatch[name] = instrument['run']
    for peer in PEERS:
        subset, wire = {}, []
        if peer in SHARED:
            parent, shared = SHARED[peer]
            subset = {k: public[parent][k] for k in shared.split()}
            wire = [(expr, why) for expr, why in conditions[parent] if all(
                node.id.replace('_', '-') in subset for node in ast.walk(ast.parse(expr))
                if isinstance(node, ast.Name))]
        subset.update(extra(peer, public))
        rust.append(rust_plan(peer, subset, wire, []))
    needs.extend(['    _ => return Ok(()),', '}', ''])
    yield SRC / 'runtime/needs.rs', '\n'.join(needs)
    lua.append((HERE / "omission.lua").read_text())
    boundaries = {key: q('bench-bootstrap ' + key.lower()) for key in ('BEGIN', 'END')}
    yield SRC / 'network/bootstrap.rs', f'''// Generated
#[cfg(target_os = "linux")]
pub(super) const BEGIN: &str = {boundaries["BEGIN"]};
pub(super) const END: &str = {boundaries["END"]};
'''
    lua.append(Template((HERE / 'binding.lua').read_text()).substitute(boundaries))
    yield ROOT / 'benches/lib/catalog.lua', '\n'.join(lua)
    rust.extend(['        _ => return Err(format!("unknown instrument {name}").into()),', '}', ''])
    yield SRC / 'plan/schema.rs', '\n'.join(rust)
    families = {}
    routes = []
    for entries, method, extra_args, result in [
        (dispatch, 'run', ', report: &mut crate::common::Report, setup: straumr_bench::window::Setup', 'straumr_bench::window::Completed'),
        (PEERS, 'peer', '', 'crate::common::Outcome'),
    ]:
        signature = f'pub(crate) fn {method}(name:&str,args:&mut crate::common::Args{extra_args})->{result}'
        call = 'args, report, setup' if extra_args else 'args'
        groups = {}
        for name, handler in entries.items():
            module, function = handler.split('::', 1)
            cfg = 'feature = "pac"' if name == 'proxy-pac' else 'unix' if name.startswith('tls-idle') else None
            groups.setdefault(module, []).append((name, function, cfg))
        routes.append(signature+' { match name {')
        for module, handlers in groups.items():
            family = families.setdefault(module, [])
            if module in ('server/load','server/idle','proxy'):
                routes.append('#[cfg(target_os="linux")]')
            # If every handler is conditional, the dispatcher and the route to
            # it only exist where at least one handler is available.
            conditions = sorted({cfg for _, _, cfg in handlers if cfg})
            conditional = all(cfg for _, _, cfg in handlers)
            if conditional:
                enabled = conditions[0] if len(conditions) == 1 else f'any({", ".join(conditions)})'
                family.append(f'#[cfg({enabled})]')
                routes.append(f'#[cfg({enabled})]')
            family.append(signature+' { match name {')
            for name, function, cfg in handlers:
                if cfg and not (conditional and len(conditions) == 1):
                    family.append(f'#[cfg({cfg})]')
                family.append(f'{q(name)} => super::{function}({call}),')
            family.append(' _ => Err(format!("unknown or unavailable command {name}").into()), }}')
            names = ' | '.join(q(name) for name, _, _ in handlers)
            routes.append(f'{names} => crate::{module.replace("/", "::")}::commands::{method}(name,{call}),')
        routes.append(' _ => Err(format!("unknown or unavailable command {name}").into()), }}')
    for module, arms in families.items():
        yield SRC / module / 'commands.rs', '\n'.join(['// Generated', *arms])

    yield SRC / 'dispatch.rs', '\n'.join(['// Generated', *routes])

    tests = ['-- Generated by scripts/bench_inventory.py', 'local names = {']
    tests.extend(f'    "{name}",' for name in sorted(benches))
    tests.extend(['}', '''for _, name in ipairs(names) do
    test(name .. " resolves its default instrument arguments", function()
        local before = name == "sftp-close" and { { exit = 0 } } or {}
        local r = run { bench = name, preflight_calls = before, calls = { { exit = 0, stderr = "" } } }
        assert(#r.calls == 1 and r.calls[1].argv[1] == name, tostring(r.reason))
        assert(r.outcome ~= "completed", "accepted an empty report")
    end)
end
'''])
    yield ROOT / 'benches/tests/catalog.lua', '\n'.join(tests)


def rust_module(name, source):
    """Place every generated item behind the owning module's privacy boundary."""
    body = source.split('\n', 1)[1]
    if name == 'field':
        return 'use super::{Label, Metric, Origin, Unit};\n' + body
    if name in ('roles', 'units'):
        return body
    if name == 'needs':
        body = body.replace('return Ok(())', 'return None')
        return '''use super::{Needs, Isolation, Policy};
pub(super) fn get(name: &str) -> Option<Needs> {
    Some(''' + body + ')}'
    if name == 'schema':
        return '''use super::{Plan, Domain, Args, Unit};
pub(super) fn read(name: &str, args: &Args, plan: &mut Plan<'_>) -> Result<&'static [&'static str], crate::common::Failure> {
    Ok(''' + body + ')}'
    if name == 'keys':
        return '''use super::{Kind, Args, CurveId, ParameterSet};
pub(super) fn resolve(args: &mut Args, name: &str) -> Result<(Kind, u16), crate::common::Failure> {
    Ok(''' + body.replace('name.as_str()', 'name') + ')}'
    return body


@functools.lru_cache(maxsize=64)
def formatted(source):
    return subprocess.run(['rustfmt', '--edition', '2024', '--emit', 'stdout'],
                          input=source, text=True, capture_output=True, check=True).stdout


RUST_HEADER = '// Generated by scripts/bench_inventory.py\n'


def projections():
    for path, source in sources():
        if path.suffix == '.rs':
            source = formatted(RUST_HEADER + rust_module(path.stem, source))
        yield path, source

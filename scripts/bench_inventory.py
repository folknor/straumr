"""Regenerate or verify the instrument catalogue and all its projections."""
from pathlib import Path
import sys
import tomllib

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'devtools/bench/catalog'))
from registry import RUST_HEADER, SRC, projections


def generated_module(path):
    with path.open(encoding='utf-8') as source:
        return source.readline() == RUST_HEADER


def errors(config, text=lambda path: path.read_text(encoding='utf-8')):
    files, scripts, generated = set(), set(), set()
    features = tomllib.loads((SRC.parent / "Cargo.toml").read_text())["features"]
    for path, expected in projections():
        generated.add(path)
        if not path.exists() or text(path) != expected:
            yield f'{path}: refresh with python3 -IB scripts/bench_inventory.py'
        if path.suffix != '.toml':
            continue
        files.add(str(path.relative_to(ROOT)))
        for name, recipe in tomllib.loads(expected).get('bench', {}).items():
            flags = [{"from_param": "build"}]
            if name.startswith("sftp-"):
                flags.extend(["--cfg", "straumr_sftp_peer"])
            if (recipe.get("target") != "straumr-bench" or recipe.get("profile") != "release"
                    or recipe.get("rustflags") != flags
                    or len(set(recipe.get("uses", [])) & {"build", "crypto_build"}) != 1
                    or set(recipe.get("features", [])) - features.keys()):
                yield f"{name}: wrong recipe or features"
            script = (path.parent / recipe['script_file']).resolve()
            if (script in scripts or script.stem != name or not script.is_file()
                    or f'require("catalog")("{name}")' not in text(script)
                    or any(f'contract.{method}(' not in text(script) for method in ('check', 'run', 'parse'))):
                yield f'{name}: script does not use its declaration'
            scripts.add(script)
    candidates = set((ROOT / 'brokkr.d').glob('benches*.toml'))
    for path in set(SRC.rglob('*.rs')) - generated:
        if generated_module(path):
            candidates.add(path)
    for path in sorted(candidates - generated):
        yield f'{path}: no longer projected by the catalog'
    if sorted(files | {'brokkr.d/libraries.toml'}) != sorted(config.get('include', [])):
        yield 'bench include list differs from family tables'
    found = {p for p in (ROOT / 'benches').glob('*/*.lua') if p.parent.name not in {'lib', 'tests'}}
    for path in sorted(found ^ scripts):
        yield f'{path}: script does not correspond to exactly one bench'


if __name__ == '__main__':
    for path, source in projections():
        if path.suffix == '.rs' and path.exists() and not generated_module(path):
            sys.exit(f'{path}: refusing to overwrite a handwritten module')
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(source, encoding='utf-8')

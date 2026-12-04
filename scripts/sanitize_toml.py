#!/usr/bin/env python3
"""Sanitize Cargo.toml files for publishing outside the workspace."""
import re
import sys
from pathlib import Path


# ── Depth-aware line skipping ─────────────────────────────────────────────────

def _strip_comment(line):
    """Return line with trailing # comments removed (string-aware)."""
    in_str = False
    for i, c in enumerate(line):
        if c == '"' and (i == 0 or line[i - 1] != '\\'):
            in_str = not in_str
        elif c == '#' and not in_str:
            return line[:i]
    return line


def _depth_delta(line):
    """Return (brace_delta, bracket_delta) for a line, ignoring comments."""
    s = _strip_comment(line)
    return (s.count('{') - s.count('}'), s.count('[') - s.count(']'))


def strip_dep_lines(text, should_strip, removed=None):
    """Remove dependency entries (single- or multi-line) where should_strip(name) is True.

    Uses brace/bracket depth tracking to correctly handle multi-line deps like:
        foo = { version = "1", features = [
          "a",
        ] }

    Also handles dot-notation deps like:
        foo.workspace = true

    If `removed` is a set, stripped dep names are added to it for downstream use.
    """
    lines = text.split('\n')
    result = []
    skip = False
    brace_depth = 0
    bracket_depth = 0
    for line in lines:
        if not skip:
            # Match inline table: name = { ... } or name = "..."
            name_m = re.match(r'^([a-zA-Z0-9_-]+)\s*=\s', line)
            # Match dot-notation: name.key = value
            if not name_m:
                name_m = re.match(r'^([a-zA-Z0-9_-]+)\.', line)
            if name_m and should_strip(name_m.group(1)):
                if removed is not None:
                    removed.add(name_m.group(1))
                bd, kd = _depth_delta(line)
                brace_depth = bd
                bracket_depth = kd
                if brace_depth <= 0 and bracket_depth <= 0:
                    continue
                skip = True
                continue
            result.append(line)
        else:
            bd, kd = _depth_delta(line)
            brace_depth += bd
            bracket_depth += kd
            if brace_depth <= 0 and bracket_depth <= 0:
                skip = False
            continue
    return '\n'.join(result)


def strip_orphaned_feature_entries(text, removed_deps):
    """Remove feature array entries that reference removed dependencies.

    Strips entries like:
        "dep-name?/feature"   (optional dep feature activation)
        "dep-name/feature"    (dep feature activation)
        "dep:dep-name"        (dep activation)

    from [features] arrays. This prevents orphaned references to deps that
    were removed from [dependencies] or [dev-dependencies].
    """
    for dep in sorted(removed_deps):
        escaped = re.escape(dep)
        # "dep?/feature" and "dep/feature" entries (with optional trailing comma)
        text = re.sub(rf'\s*"{escaped}\??/[^"]*",?\n', '\n', text)
        # "dep:dep" entries
        text = re.sub(rf'\s*"dep:{escaped}",?\n', '\n', text)
    return text


def strip_feature_blocks(text, block_names):
    """Remove multi-line feature block definitions for the given feature names.

    Uses bracket depth tracking to handle nested arrays.
    """
    names = set(block_names)
    lines = text.split('\n')
    result = []
    skip = False
    bracket_depth = 0
    for line in lines:
        if not skip:
            m = re.match(r'^([a-zA-Z0-9_-]+)\s*=\s*\[', line)
            if m and m.group(1) in names:
                _, kd = _depth_delta(line)
                bracket_depth = kd
                if bracket_depth <= 0:
                    continue
                skip = True
                continue
            result.append(line)
        else:
            _, kd = _depth_delta(line)
            bracket_depth += kd
            if bracket_depth <= 0:
                skip = False
            continue
    return '\n'.join(result)


def strip_feature_array_entries(text, entries_to_remove):
    """Remove specific entries from [features] arrays.

    entries_to_remove: set of unquoted entry strings (e.g. {'reth', 'rand/serde'})
    """
    lines = text.split('\n')
    result = []
    in_features = False
    for line in lines:
        # Detect [features] section
        if re.match(r'^\[features\]', line):
            in_features = True
            result.append(line)
            continue
        if in_features and re.match(r'^\[', line):
            in_features = False

        if in_features:
            modified = line
            for entry in entries_to_remove:
                escaped = re.escape(entry)
                # Remove "entry", or "entry" (with comma handling)
                modified = re.sub(rf'\s*"{escaped}"\s*,', '', modified)
                modified = re.sub(rf',\s*"{escaped}"', '', modified)
                modified = re.sub(rf'"{escaped}"', '', modified)
            # Clean up artifacts: empty array elements, double commas
            modified = re.sub(r',\s*\]', ']', modified)  # trailing comma before ]
            modified = re.sub(r'\[\s*,', '[', modified)   # leading comma after [
            modified = re.sub(r',\s*,', ',', modified)    # double commas
            # Skip lines that became empty array entries (just whitespace/tabs)
            if modified.strip() == '' and line.strip() != '':
                continue
            result.append(modified)
        else:
            result.append(line)
    return '\n'.join(result)


# ── Workspace parsing helpers ─────────────────────────────────────────────────

def parse_workspace_package(ws_toml_path):
    """Parse [workspace.package] metadata from a workspace Cargo.toml."""
    ws_text = Path(ws_toml_path).read_text(encoding='utf-8')
    meta = {}
    for key in (
        'version',
        'edition',
        'rust-version',
        'authors',
        'license',
        'homepage',
        'repository',
        'categories',
        'keywords',
    ):
        m = re.search(rf'^{re.escape(key)}\s*=\s*(.+)$', ws_text, re.MULTILINE)
        if m:
            meta[key] = m.group(1).strip()
    return meta


def unquote_toml_string(value):
    """Return the contents of a simple TOML string value."""
    if len(value) >= 2 and value[0] == '"' and value[-1] == '"':
        return value[1:-1]
    return value


def parse_workspace_deps(ws_toml_path):
    """Parse [workspace.dependencies] into structured data.

    Returns (ws_deps, ws_no_default, ws_path_deps, ws_pkg_version, ws_git_deps) where:
    - ws_deps: {name: version} for all deps with a version
    - ws_no_default: set of dep names with default-features = false
    - ws_path_deps: set of dep names that use path = "..."
    - ws_pkg_version: the workspace package version string
    - ws_git_deps: {name: {"git": url, ...}} for deps using git sources
    """
    ws_text = Path(ws_toml_path).read_text(encoding='utf-8')

    # Workspace package version
    ws_pkg_version = None
    m = re.search(
        r'^\[workspace\.package\]\s*\n(?:.*\n)*?version\s*=\s*"([^"]+)"',
        ws_text, re.MULTILINE,
    )
    if m:
        ws_pkg_version = m.group(1)

    # Extract [workspace.dependencies] section as individual dep blocks
    ws_deps = {}
    ws_no_default = set()
    ws_path_deps = set()
    ws_git_deps = {}

    # Match inline table deps: name = { ... } (possibly multi-line)
    # Use depth-aware extraction
    in_ws_deps = False
    lines = ws_text.split('\n')
    i = 0
    while i < len(lines):
        line = lines[i]
        if re.match(r'^\[workspace\.dependencies\]', line):
            in_ws_deps = True
            i += 1
            continue
        if in_ws_deps and re.match(r'^\[', line):
            break
        if not in_ws_deps:
            i += 1
            continue

        # Skip comments and blank lines
        stripped = line.strip()
        if not stripped or stripped.startswith('#'):
            i += 1
            continue

        # Try to match a dep start
        name_m = re.match(r'^([a-zA-Z0-9_-]+)\s*=\s*(.*)', line)
        if not name_m:
            i += 1
            continue

        name = name_m.group(1)
        rest = name_m.group(2).strip()

        # Simple string dep: name = "version"
        str_m = re.match(r'^"([^"]+)"', rest)
        if str_m:
            ws_deps[name] = str_m.group(1)
            i += 1
            continue

        # Inline table dep: collect full body across lines
        if rest.startswith('{'):
            body = rest
            bd, _ = _depth_delta(rest)
            while bd > 0 and i + 1 < len(lines):
                i += 1
                body += '\n' + lines[i]
                d, _ = _depth_delta(lines[i])
                bd += d

            # Extract version from body (version can appear anywhere)
            ver_m = re.search(r'version\s*=\s*"([^"]+)"', body)
            if ver_m:
                ws_deps[name] = ver_m.group(1)

            if 'default-features = false' in body:
                ws_no_default.add(name)

            if 'path = ' in body or 'path =' in body:
                ws_path_deps.add(name)
                # Path-only deps: read version from the crate's own Cargo.toml
                if name not in ws_deps:
                    path_m = re.search(r'path\s*=\s*"([^"]+)"', body)
                    if path_m:
                        crate_toml = Path(ws_toml_path).parent / path_m.group(1) / "Cargo.toml"
                        if crate_toml.exists():
                            crate_text = crate_toml.read_text(encoding='utf-8')
                            cv = re.search(r'^version\s*=\s*"([^"]+)"', crate_text, re.MULTILINE)
                            if cv:
                                ws_deps[name] = cv.group(1)
                    # Fall back to workspace version if crate uses version.workspace = true
                    if name not in ws_deps and ws_pkg_version:
                        ws_deps[name] = ws_pkg_version

            git_m = re.search(r'git\s*=\s*"([^"]+)"', body)
            if git_m and name not in ws_deps:
                git_info = {"git": git_m.group(1)}
                for key in ("branch", "rev", "tag"):
                    km = re.search(rf'{key}\s*=\s*"([^"]+)"', body)
                    if km:
                        git_info[key] = km.group(1)
                ws_git_deps[name] = git_info

        i += 1

    return ws_deps, ws_no_default, ws_path_deps, ws_pkg_version, ws_git_deps


# ── dot-notation dep matching ─────────────────────────────────────────────────

def _match_dot_dep(line):
    """Match lines like `name.workspace = true` or `name = { workspace = true }`."""
    m = re.match(r'^([a-zA-Z0-9_-]+)\.workspace\s*=\s*true', line)
    return m.group(1) if m else None


# ── Actions ───────────────────────────────────────────────────────────────────

def _is_dependency_table(name):
    """True for [dependencies], [dev-dependencies], [build-dependencies] and
    their [target.<cfg>.*] forms."""
    kinds = ('dependencies', 'dev-dependencies', 'build-dependencies')
    name = name.strip()
    return name in kinds or (
        name.startswith('target.') and any(name.endswith('.' + k) for k in kinds)
    )


def _scan_toml_line(line, open_quote, depth):
    """Return (open_quote, depth) after `line`: the delimiter of a multi-line
    string still open at its end, and the bracket/brace depth of a value still
    open. Strings and comments do not count towards the depth."""
    i, n = 0, len(line)
    while i < n:
        if open_quote is not None:
            if open_quote == '"""' and line[i] == '\\':
                i += 2
                continue
            if line.startswith(open_quote, i):
                i += 3
                open_quote = None
                continue
            i += 1
            continue
        c = line[i]
        if c == '#':
            break
        if line.startswith('"""', i) or line.startswith("'''", i):
            open_quote = line[i:i + 3]
            i += 3
            continue
        if c in '"\'':
            # Single-line string: skip to its closing quote.
            j = i + 1
            while j < n and line[j] != c:
                j += 2 if c == '"' and line[j] == '\\' else 1
            i = j + 1
            continue
        if c in '[{':
            depth += 1
        elif c in ']}':
            depth = max(depth - 1, 0)
        i += 1
    return open_quote, depth


def link_local_deps(text, paths):
    """Insert `path = "<dir>", ` before the version of each dependency named in
    `paths`, only on key lines directly inside dependency tables (never inside
    multi-line strings or values, or other tables)."""
    names = '|'.join(re.escape(n) for n in paths)
    dep_re = re.compile(rf'^({names})\s*=\s*\{{\s*(version\s*=)')
    header_re = re.compile(r'^\s*\[([^\[\]]+)\]\s*(#.*)?$')
    result = []
    in_deps = False
    open_quote, depth = None, 0
    for line in text.split('\n'):
        if open_quote is None and depth == 0:
            if line.lstrip().startswith('['):
                # A table header ([[array]] headers are never dependency tables).
                m = header_re.match(line)
                in_deps = bool(m) and _is_dependency_table(m.group(1))
                result.append(line)
                continue
            if in_deps:
                line = dep_re.sub(
                    lambda m: f'{m.group(1)} = {{ path = "{paths[m.group(1)]}", {m.group(2)}',
                    line,
                )
        open_quote, depth = _scan_toml_line(line, open_quote, depth)
        result.append(line)
    return '\n'.join(result)

def main():
    action = sys.argv[1]
    toml_path = sys.argv[2] if len(sys.argv) > 2 else None

    # Most actions operate on a target toml file; gen_workspace is the exception.
    text = Path(toml_path).read_text(encoding='utf-8') if toml_path and action not in ("gen_workspace", "get_version") else ""

    if action == "sanitize_base":
        ws_version = sys.argv[3]
        ws_toml_path = sys.argv[4] if len(sys.argv) > 4 else None

        if ws_toml_path:
            meta = parse_workspace_package(ws_toml_path)
        else:
            meta = {
                'edition': '"2024"',
                'rust-version': '"1.100.0"',
                'authors': '["Tempo Contributors"]',
                'license': '"MIT OR Apache-2.0"',
                'homepage': '"https://docs.tempo.xyz"',
                'repository': '"https://github.com/tempoxyz/tempo"',
                'categories': '["cryptography::cryptocurrencies"]',
                'keywords': '["blockchain", "ethereum", "evm", "payments", "tempo"]',
            }

        # Remove [lints] section
        text = re.sub(r'\n\[lints\]\nworkspace = true\n', '\n', text)
        # Resolve workspace package fields (order matters: longer keys first)
        for key in (
            'rust-version',
            'version',
            'edition',
            'authors',
            'license',
            'homepage',
            'repository',
            'categories',
            'keywords',
        ):
            if key == 'version':
                text = text.replace('version.workspace = true', f'version = "{ws_version}"')
            elif key in meta:
                text = text.replace(f'{key}.workspace = true', f'{key} = {meta[key]}')
        # Remove publish.workspace = true
        text = re.sub(r'publish\.workspace = true\n', '', text)

    elif action == "sanitize_hardfork":
        text = strip_feature_blocks(text, ['evm'])
        text = strip_dep_lines(text, lambda n: n == 'evm2')
        text = strip_orphaned_feature_entries(text, {'evm2'})

    elif action == "sanitize_primitives":
        # Remove reth-related feature definitions (multi-line) FIRST,
        # before dependency removal which would strip the opening line
        # (e.g. "reth-codec = [") and orphan the block body.
        text = strip_feature_blocks(text, ['reth', 'reth-codec', 'serde-bincode-compat', 'rpc', 'evm'])

        # Track removed deps so we can auto-strip orphaned feature entries
        removed = set()

        # Remove reth dependency lines (single- and multi-line)
        text = strip_dep_lines(text, lambda n: n.startswith('reth-'), removed)
        # Remove node-only dependencies
        text = strip_dep_lines(text, lambda n: n in ('modular-bitfield', 'evm2'), removed)
        # Remove deps only used by the stripped rpc feature
        text = strip_dep_lines(text, lambda n: n in ('alloy-rpc-types-eth', 'alloy-network'), removed)
        # Remove # Reth comment
        text = re.sub(r'^# Reth\n', '', text, flags=re.MULTILINE)

        # Auto-strip feature entries referencing removed deps
        text = strip_orphaned_feature_entries(text, removed)

        # Remove stripped feature names and dev-dep-only entries from feature arrays
        text = strip_feature_array_entries(text, {
            'reth', 'reth-codec', 'serde-bincode-compat', 'rpc', 'evm',
            'rand/serde', 'tracing-subscriber/serde',
        })

    elif action == "sanitize_alloy":
        # Track removed deps so we can auto-strip orphaned feature entries
        removed = set()

        # Remove reth dependency lines
        text = strip_dep_lines(text, lambda n: n.startswith('reth-'), removed)
        # Remove internal non-publishable deps (path-only workspace crates, except
        # the crates we're publishing: tempo-contracts and tempo-primitives)
        ws_toml_path = sys.argv[3]
        _, _, ws_path_deps, _, _ = parse_workspace_deps(ws_toml_path)
        publish_keep = {'tempo-hardfork', 'tempo-contracts', 'tempo-primitives', 'tempo-chainspec', 'tempo-alloy'}
        internal_deps = ws_path_deps - publish_keep
        text = strip_dep_lines(text, lambda n: n in internal_deps, removed)

        # Strip node-internal compatibility feature blocks
        text = strip_feature_blocks(text, ['reth'])

        # Auto-strip feature entries referencing removed deps
        text = strip_orphaned_feature_entries(text, removed)

        # Strip "rpc" from tempo-primitives features (rpc feature is stripped during publish)
        text = re.sub(r', "rpc"', '', text)
        text = re.sub(r'"rpc", ', '', text)

    elif action == "sanitize_chainspec":
        # Remove node-only feature blocks entirely
        text = strip_feature_blocks(text, ['reth', 'cli', 'evm'])

        # Track removed deps so we can auto-strip orphaned feature entries
        removed = set()

        # Remove deps only used by stripped reth-gated chainspec code.
        text = strip_dep_lines(text, lambda n: n.startswith('reth-'), removed)
        text = strip_dep_lines(
            text,
            lambda n: n in (
                'commonware-codec',
                'commonware-cryptography',
                'evm2',
                'eyre',
                'tempo-dkg-onchain-artifacts',
                'thiserror',
            ),
            removed,
        )
        # Remove # Reth comment
        text = re.sub(r'^# Reth\n', '', text, flags=re.MULTILINE)

        # Auto-strip feature entries referencing removed deps
        text = strip_orphaned_feature_entries(text, removed)

        # Remove node-only features from the default feature array
        text = strip_feature_array_entries(text, {'reth', 'cli', 'evm'})

        # The tempo_hardfork! macro generates #[cfg(feature = "reth")] blocks that remain in source.
        # Tell check-cfg that "reth" is an expected (but never enabled) feature to suppress warnings.
        if '[lints.rust]' not in text:
            text += '\n[lints.rust]\nunexpected_cfgs = { level = "allow", check-cfg = [\'cfg(feature, values("reth"))\'] }\n'

    elif action == "resolve_deps":
        ws_toml_path = sys.argv[3]
        ws_deps, ws_no_default, _, _, _ = parse_workspace_deps(ws_toml_path)

        def resolve_dep_line(line, name, body):
            """Resolve a single workspace dep to a concrete version."""
            version = ws_deps.get(name)
            if not version:
                print(
                    f"error: dep '{name}' has no version in workspace "
                    f"(git-only or missing) — cannot resolve for publish",
                    file=sys.stderr,
                )
                sys.exit(1)

            parts = [f'version = "{version}"']
            # Preserve default-features = false from either workspace or local spec
            if name in ws_no_default or 'default-features = false' in body:
                parts.append('default-features = false')
            features_match = re.search(r'features\s*=\s*\[[^\]]*\]', body)
            if features_match:
                parts.append(features_match.group(0))
            if 'optional = true' in body:
                parts.append('optional = true')
            if 'package = ' in body:
                pkg_match = re.search(r'package\s*=\s*"[^"]*"', body)
                if pkg_match:
                    parts.append(pkg_match.group(0))
            return f'{name} = {{ {", ".join(parts)} }}'

        # Resolve inline table deps: name = { workspace = true, ... }
        # Use depth-aware line-by-line processing
        lines = text.split('\n')
        result = []
        i = 0
        while i < len(lines):
            line = lines[i]
            name_m = re.match(r'^([a-zA-Z0-9_-]+)\s*=\s*(\{.*)', line)
            if name_m:
                name = name_m.group(1)
                rest = name_m.group(2)
                # Collect full body across lines if needed
                body = rest
                bd, _ = _depth_delta(rest)
                collected = [line]
                while bd > 0 and i + 1 < len(lines):
                    i += 1
                    collected.append(lines[i])
                    body += ' ' + lines[i]
                    d, _ = _depth_delta(lines[i])
                    bd += d

                if 'workspace = true' in body:
                    result.append(resolve_dep_line('\n'.join(collected), name, body))
                else:
                    result.extend(collected)
                i += 1
                continue

            # Handle simple: dep.workspace = true
            dot_name = _match_dot_dep(line)
            if dot_name:
                version = ws_deps.get(dot_name)
                if not version:
                    print(
                        f"error: dep '{dot_name}' has no version in workspace "
                        f"(git-only or missing) — cannot resolve for publish",
                        file=sys.stderr,
                    )
                    sys.exit(1)
                parts = [f'version = "{version}"']
                if dot_name in ws_no_default:
                    parts.append('default-features = false')
                result.append(f'{dot_name} = {{ {", ".join(parts)} }}')
                i += 1
                continue

            result.append(line)
            i += 1

        text = '\n'.join(result)

    elif action == "link_local":
        # Add a local path next to the version of each listed sibling dep, so
        # cargo (and tools that read cargo metadata) treat them as workspace
        # crates. cargo strips the path when packaging, so the published
        # manifest stays the same.
        #
        # Usage: sanitize_toml.py link_local <toml> name=path[,name=path...]
        paths = dict(item.split('=', 1) for item in sys.argv[3].split(','))
        text = link_local_deps(text, paths)

    elif action == "gen_workspace":
        # Generate a temporary workspace Cargo.toml with workspace deps,
        # filtering out reth-* and internal path-only deps dynamically.
        #
        # Usage: sanitize_toml.py gen_workspace <ws_toml> <out_toml> [crate1,crate2,...]
        ws_toml_path = sys.argv[2]
        out_path = sys.argv[3]
        publish_crates = set(sys.argv[4].split(',')) if len(sys.argv) > 4 else set()

        workspace_package = parse_workspace_package(ws_toml_path)
        ws_deps, ws_no_default, ws_path_deps, _, _ = parse_workspace_deps(ws_toml_path)

        # Read the [workspace.dependencies] section text
        ws_text = Path(ws_toml_path).read_text(encoding='utf-8')
        m = re.search(r'\[workspace\.dependencies\]\n((?:.*\n)*?)(?=\[|$)', ws_text)
        if not m:
            print("error: could not find [workspace.dependencies]", file=sys.stderr)
            sys.exit(1)

        deps_block = m.group(1)

        # Deps to strip: reth-*, all path deps (internal crates)
        strip_names = set()
        for name in ws_path_deps:
            strip_names.add(name)

        def should_strip(name):
            return name.startswith('reth-') or name in strip_names

        filtered = strip_dep_lines(deps_block, should_strip)

        # Build output
        existing = Path(out_path).read_text(encoding='utf-8')
        if workspace_package:
            existing += '\n[workspace.package]\n'
            for key in (
                'version',
                'edition',
                'rust-version',
                'authors',
                'license',
                'homepage',
                'repository',
                'categories',
                'keywords',
            ):
                if key in workspace_package:
                    existing += f'{key} = {workspace_package[key]}\n'
        existing += '\n[workspace.dependencies]\n'
        existing += filtered + '\n'
        for crate in sorted(publish_crates):
            dirname = crate.removeprefix('tempo-')
            parts = [f'path = "{dirname}"']
            if crate in ws_no_default:
                parts.append('default-features = false')
            existing += f'{crate} = {{ {", ".join(parts)} }}\n'

        Path(out_path).write_text(existing, encoding='utf-8')
        sys.exit(0)

    elif action == "get_version":
        ws_toml_path = sys.argv[2]
        meta = parse_workspace_package(ws_toml_path)
        version = meta.get('version')
        if not version:
            print("error: could not find workspace version", file=sys.stderr)
            sys.exit(1)
        print(unquote_toml_string(version))
        sys.exit(0)

    else:
        print(f"error: unknown action '{action}'", file=sys.stderr)
        sys.exit(1)

    # Clean up excessive blank lines
    text = re.sub(r'\n{3,}', '\n\n', text)

    Path(toml_path).write_text(text, encoding='utf-8')


if __name__ == '__main__':
    main()

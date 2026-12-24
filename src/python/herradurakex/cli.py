# src/python/herradurakex/cli.py — console-script entry point (TODO #191)
#
# Delegates to the canonical OpenSSL-style CLI in src/python/herradura_cli.py
# (bundled via src/python/herradurakex/_vendor/), so `pip install herradurakex` also
# provides the `herradurakex` command with the same genpkey/pkey/kex/enc/
# dec/sign/verify/dgst/encfile/decfile subcommands documented in
# README.md and docs/TUTORIAL.md.
import importlib.util
import os
import sys

_VENDOR_CLI_DIR = os.path.join(os.path.dirname(__file__), '_vendor')


def main():
    # herradura_cli.py does `import primitives` / `import codec` (siblings in
    # src/python/), so that directory must be on sys.path before it loads.
    if _VENDOR_CLI_DIR not in sys.path:
        sys.path.insert(0, _VENDOR_CLI_DIR)
    spec = importlib.util.spec_from_file_location(
        'herradura_cli_impl', os.path.join(_VENDOR_CLI_DIR, 'herradura_cli.py'))
    mod = importlib.util.module_from_spec(spec)
    # Registered BEFORE it runs, as `import` would: the CLI hands itself to the
    # interactive shell as sys.modules[__name__] (TODO #473; it raised KeyError).
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    mod.main()


if __name__ == '__main__':
    main()

# Contributing to wallet-guard

Contributions are welcome, especially new risk detectors, canonical token registries, RPC edge-case fixes, and offline test fixtures.

## Principles

1. **Standard library only:** Keep the core package free of third-party runtime dependencies.
2. **Read-only always:** Never introduce private key handling or transaction signing.
3. **Fail-loud reporting:** Any failed or truncated RPC lookup must record an entry in `failed_queries` and set `incomplete: true`.

## Local Development

```bash
python3 -m pip install --no-build-isolation --no-deps -e .
python3 -m unittest discover -s tests -v
```

Please include offline unit tests using mocked RPC callables for any bug fix or new detector.

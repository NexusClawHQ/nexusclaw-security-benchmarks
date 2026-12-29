# Contributing to nexusclaw-security-benchmarks

Thank you for contributing to `nexusclaw-security-benchmarks`.

## Core Engineering Principles

1. **Zero External Runtime Dependencies:** Keep runtime dependencies at zero across supported languages (Node.js built-ins, Python 3 stdlib, JDK 17 stdlib, ISO C11 + libc/libm, ISO C++20 STL, Objective-C ARC + Apple Foundation, PHP 8 stdlib, Swift 6.2 stdlib, Ruby stdlib, Perl 5 core).
2. **Objective Engineering Tone:** State clear applicability boundaries upfront. For 1-2 week prototypes or personal automations, lightweight platforms (Dify, Coze, n8n) are simpler and more appropriate than full enterprise governance pipelines.
3. **100% Synthetic Fixtures:** Never commit real customer names, real personal data, production SQL dumps, or real credentials. Use anonymized domain identifiers (`a leading custom furniture enterprise`, `a medical device manufacturer`, `ORG-*`, `CUST-*`).
4. **Strict Locale Isolation:** English documentation, CI workflows, and governance files must contain zero stray non-English characters.

## Local Verification

Run the standalone verification commands before opening a pull request:

```bash
bash scripts/run-all-benchmarks.sh
```

## Licensing

All contributions are licensed under the **Apache License 2.0** (`Apache-2.0`). By opening a pull request, you agree to license your contribution under Apache-2.0.

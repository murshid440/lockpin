# Contributing

Thanks for helping. Keep it simple:

1. Zero runtime dependencies is a feature. Please don't add any.
2. Static scan only — never execute a server, never open the network.
3. No secret values in the lockfile, ever. Names only.
4. Run the tests before opening a PR: `python -m unittest discover -s tests -v`
5. New behaviour needs a test. Bug fixes need a regression test.

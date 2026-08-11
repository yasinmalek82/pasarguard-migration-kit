# Contributing

1. Do not add real panel URLs, subscription tokens, UUIDs, databases or API keys to fixtures.
2. Keep the source database read-only.
3. Add a regression test for every migration behavior change.
4. Run:

```bash
python3 -m unittest discover -s tests -p 'test_*.py' -v
bash -n install.sh uninstall.sh wrappers/* scripts/*.sh
python3 -m compileall -q bin tests
```

5. Explain any production-state mutation and its rollback path in the pull request.

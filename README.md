# cyber-incidents

A public registry of reported security incidents, with sources: <https://cyber-incidents.github.io>

Each incident is one TOML file in [`incidents/`](incidents). `build.py` turns them into a static site, and GitHub Actions deploys it when a change is merged to `main`.

To add or correct an incident, see [CONTRIBUTING.md](CONTRIBUTING.md).

```
python build.py
python -m http.server -d _site
```

Needs Python 3.11 or later and nothing else.

## License

Code is under the [MIT license](LICENSE). The incident entries and the guide are under [CC BY 4.0](LICENSE-CONTENT); credit "cyber-incidents" with a link. Company names and logos belong to their owners and are not covered.

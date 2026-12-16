# Contributing

English | [한국어](docs/ko/contributing.md)

Bug reports, measurements from other environments, mappings for other SIEMs and fixes are welcome.

## Never post real data

Issues and pull requests are public. **Do not include real logs, real IPs, real host names, real domains or secrets** (API keys, passwords, ingest keys).

- Use the documentation IP ranges: `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`
- Use example domains such as `example.com`, `.example`, `.invalid`
- To show an alert, write a made-up one in the same shape, or clean a real one first (IPs, host and agent names, cookies, session ids, response bodies)

Security problems go through private reporting, not issues: see [SECURITY.md](SECURITY.md).

## Development setup

Python 3.10 or newer.

```bash
git clone https://github.com/dev-c2m/siem-with-llm.git
cd siem-with-llm
python -m pip install -e ".[dev]"
python -m pytest
```

The tests need no GPU or LLM server: they use a fake backend (`src/siem_with_llm/backends/fake.py`) that returns fixed probabilities. CI runs them on Python 3.10 and 3.13 and also builds and starts the Docker image.

## Code and commits

- Everything in the code is in English: comments, docstrings, error and log messages, CLI output, tests, and the config, mapping and question pack files in the repository
- Comments only where the code cannot say why
- Commit messages follow [Conventional Commits](https://www.conventionalcommits.org/en/v1.0.0/): `<type>[(scope)]: <description>`, for example `fix(api): check auth before reading the body`. Write them in English, imperative, lower case, no period at the end
- Add or change tests with the code, and keep `python -m pytest` passing
- One pull request per change

## Documentation

Every page exists in English and Korean (`docs/ko/`), and the two link to each other on the third line. When you change one, change the other too, or say in the pull request that the other language still needs it. `tests/test_docs.py` checks the links, the page pairs and that documented commands exist.

## Benchmark results

Results from other GPUs, models or LLM servers are welcome. Measure as described in [benchmarks](docs/benchmarks.md#how-to-measure) and add a row as described in [adding results](docs/benchmarks.md#adding-results-from-another-environment). Do not send results measured on real logs.

## Mappings and question packs

- **Mapping for another SIEM:** copy `mappings/generic.yaml` and follow [other SIEMs](docs/generic.md#mapping-files). Check it with `siem-with-llm mapping test` on made-up alerts and include one such alert in the pull request. List in `untrusted` every field an attacker can set
- **Question pack:** copy `question_packs/web.yaml`. Each question must be answerable with one word, Yes or No. When you change questions, raise `version` and attach `siem-with-llm eval` results on the datasets in `datasets/`. Missed TP (attacks judged `fp`) must stay 0
- **Datasets:** follow the rules in [datasets/README.md](datasets/README.md#rules)

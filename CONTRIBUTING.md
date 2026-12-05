# Contributing

Contributions welcome. Please follow these guidelines:

1. Fork the repo and create a feature branch
2. Write tests for new functionality
3. Run `make test` and `make lint` before submitting
4. Keep PRs focused on a single change
5. Use clear commit messages

## Development setup

```bash
git clone https://github.com/rumaiiis/supply-chain-analyzer.git
cd supply-chain-analyzer
pip install -r requirements-dev.txt
pip install -e .
make test
```

## Adding new analyzers

1. Create a new module in `src/supply_chain/analyzers/`
2. Follow the pattern in existing analyzers (take a `DependencyScore`, add `Finding` objects)
3. Register the analyzer in `scanner.py`
4. Add tests in `tests/`

## Adding new parsers

1. Create a new module in `src/supply_chain/parsers/`
2. Return `List[Tuple[str, Optional[str]]]` (name, version pairs)
3. Register the parser in `scanner.py`
4. Add tests with sample files

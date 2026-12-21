# Contributing to solidMailer

For a first contribution, try a documented setup step on a disposable VPS or improve a client configuration example. The [project roadmap](https://www.solidmailer.dev/roadmap/) and [open issues](https://github.com/solidmailer/solidmailer/issues) give context for larger changes.

## Report a problem

- For sensitive issues, use [private vulnerability reporting](https://github.com/solidmailer/solidmailer/security/advisories/new).
- For ordinary bugs, include the solidMailer version, distribution, CPU architecture, client version and the shortest steps that reproduce the problem.
- Describe the result you expected and the result you observed. Use example domains and synthetic messages. Remove private mail, credentials, personal addresses and recovery material.

## Submit a change

1. Fork the repository, branch from `main` and keep the change focused on one problem.
2. Follow [Build and test](README.md#build-and-test). For browser changes, see [browser development](docs/BROWSER.md).
3. Run `cargo fmt --all -- --check` and the relevant tests. Use an isolated PostgreSQL instance for integration tests. Keep SMTP tests local.
4. Update affected examples or documentation. Include a regression test when fixing a bug.
5. Open a pull request explaining the user-visible change, checks performed and any limitations. For UI changes, include a screenshot with sample data.

## Release notes

When preparing a release, include links to the [project](https://www.solidmailer.dev/), [installation guide](https://www.solidmailer.dev/install/), [documentation](https://www.solidmailer.dev/docs/) and [supporters](https://www.solidmailer.dev/supporters/). The release-links workflow fills in missing links when GitHub emits a release publication event. Include them in the draft when publishing from automation that suppresses new workflow runs.

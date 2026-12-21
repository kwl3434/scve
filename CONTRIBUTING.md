**English** · [한국어](CONTRIBUTING.ko.md) · [日本語](CONTRIBUTING.ja.md)

# Contributing to scve

Thank you for helping. scve installs packages and rolls them back on real servers, so changes are judged first by one question: can this leave a server worse off than before? Small, well-tested changes are the easiest to accept.

## Before you start

- **Security problems: do not open a public issue.** Report them privately through [GitHub's private vulnerability reporting](https://github.com/kwl3434/scve/security/advisories/new).
- **Bugs:** open an issue with the scve version (`scve version`), the distribution and release, the command you ran, what you expected and what happened. Attach output with `SCVE_LANG=en` and remove host names, addresses and keys.
- **Features and larger changes:** open an issue first and describe the problem before writing code. Patching, rollback, job signing, the agent and the server API change only after the design is agreed.
- **Small fixes** (typos, documentation, translations, a clear bug with a test): a pull request is enough.

## License of contributions

scve belongs to its author (kwl3434), who offers it under the [PolyForm Internal Use License 1.0.0](LICENSE) and under separate commercial licenses. Contributions are accepted only on the following terms. By submitting a contribution (code, documentation, translations or anything else) you agree that:

1. You wrote it yourself, or otherwise have the right to submit it under these terms, and it contains no code under another license.
2. You assign to the author all rights, title and interest in your contribution, including copyright, worldwide, perpetually and irrevocably, without compensation. You keep no rights in it.
3. Where the law does not allow such an assignment, you instead grant the author an exclusive, perpetual, worldwide, royalty-free and irrevocable license, with the right to sublicense, to use, modify and distribute your contribution for any purpose, including under commercial licenses.
4. As far as the law allows, you waive your moral rights in the contribution (such as attribution and integrity), or agree not to assert them against the author or anyone who receives scve from the author.
5. The author has no obligation to use your contribution, to credit you, or to pay you.
6. Contributing gives you no rights in scve beyond those the PolyForm Internal Use License gives everyone.

Mark your agreement by adding a `Signed-off-by: Your Name <email>` line to every commit (`git commit -s`). Pull requests without it are not merged. For larger contributions the author may also ask for a signed written agreement.

## Development setup

Requirements: Go (version in [`go.mod`](go.mod)) and, for the web manager, Node.js 22.

```sh
git clone https://github.com/kwl3434/scve.git
cd scve
go build -o scve ./cmd/scve     # the CLI, agent and server in one binary
go test ./...

cd web
npm ci
npm run typecheck
npm test
npm run dev                     # manager at http://127.0.0.1:5173, proxied to a running scve server
```

The built web manager is embedded in the binary. After changing `web/`, run `npm run build` so the binary picks it up.

Repository layout:

| Path | What it holds |
|---|---|
| `cmd/scve` | command-line entry points (`scan`, `fix`, `rollback`, `doctor`, `serve`, `agent`, ...) |
| `internal/inventory`, `internal/vulndb`, `internal/match`, `internal/risk` | reading installed packages, vulnerability data, matching, priorities |
| `internal/patch`, `internal/repo` | apt and dnf/yum backends, health checks, rollback journal |
| `internal/server`, `internal/store`, `internal/agent`, `internal/rollout`, `internal/jobsig` | manager server, storage, agent, staged rollouts, signed jobs |
| `internal/i18n`, `web/src/locales` | messages in English, Korean and Japanese |
| `web` | the web manager (React, TypeScript, Vite) |
| `packaging` | `.deb`/`.rpm` packages and the signed apt/yum repository |
| `test/distros` | tests on real Linux distributions in containers |

## Making a change

1. Fork the repository and create a branch from `main` for one change (`fix-rollback-exit-code`, not `my-changes`).
2. Write a test that fails without your change. Patching and rollback changes need a test for the failure path too: what happens when the install fails, a health check fails, or the process stops halfway.
3. Keep the change focused. Do not reformat unrelated code or update dependencies in the same pull request.
4. Run the checks below.
5. Open a pull request against `main`. Describe the problem, the change, and how you tested it (unit tests, a container, a real host and which distribution).

All changes reach `main` through pull requests, including the maintainer's own.

### Checks to run

```sh
gofmt -l .                      # must print nothing
go vet ./...
go test -count=1 ./...
GOOS=linux GOARCH=arm64 go build ./...
cd web && npm run typecheck && npm test
```

CI runs the same checks, builds the packages, and runs the [distribution tests](test/distros/README.md) on Debian, Ubuntu, AlmaLinux, Rocky Linux and RHEL UBI images in containers with systemd. Those tests install old package versions, patch them with scve and roll them back. If your change touches `internal/patch`, `internal/repo`, `internal/inventory` or `internal/match`, check their results in the pull request.

### Commit messages

Start the subject with the area, then say what changes in plain words:

```
Patch: keep the held packages held after a rollback
Match: module advisories apply only to the installed module stream
Web: show why a host has no plan
```

Explain *why* in the body when it is not obvious, and name the distribution and version when a fix comes from behavior seen on a real host.

## Rules that keep servers safe

Pull requests that break these are not merged, however useful the rest is:

- **Use the distribution's package manager.** scve installs only what apt or dnf/yum would install from the allowed repositories. No downloading binaries, no editing files that belong to packages.
- **Every change can be undone or is refused.** Record what is needed for rollback before changing anything. If a rollback cannot be guaranteed, stop and tell the user instead of guessing.
- **Fail closed.** When scve cannot tell whether something is safe (unknown versions, unreadable output, missing signatures), it refuses and explains why.
- **The server never runs arbitrary commands on hosts.** Agents accept only signed jobs of the known kinds, and only when patching is enabled on that host.
- **Stateful hosts are never rolled back automatically.**
- **No secrets in logs, errors or the repository.**

## Translations

Every message a user sees exists in English, Korean and Japanese:

- CLI and agent: `internal/i18n/locales/{en,ko,ja}.json`
- Web manager: `web/src/locales/{en,ko,ja}.json`

When you add or change a message, update all three files with the same keys and placeholders; the tests fail otherwise. If you cannot write one of the languages, put the English text there and say so in the pull request, and a native speaker will fix it. Improvements to existing translations are very welcome.

## Supporting a new distribution or package manager

Open an issue first. Expect to add: release detection, the OSV ecosystem name, version comparison tests, the backend (`internal/patch`), a row in the [distribution test matrix](.github/workflows/distros.yml), and a manual test of patch, manual rollback and automatic rollback on a real host of that distribution.

## Reviews

Only the maintainer can approve and merge pull requests into `main`, after the required checks pass. The maintainer reviews pull requests as time allows. Expect questions about failure cases; that is the normal review for code that changes servers. A pull request may be closed if it goes quiet for a long time; you can reopen it whenever you continue.

## Code of conduct

Be respectful and assume good intent. Harassment or personal attacks lead to removal from the project.

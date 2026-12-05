# Contributing to CalypsDoH

Thanks for being here. CalypsDoH is an encrypted DNS-over-HTTPS proxy with ad and tracker blocking, written in Go.

Small fixes, bug reports, and good questions are all welcome. You do not need to
ask permission to fix a typo or a clear bug.

## Before you start

- For anything bigger than a small fix (a new feature, a behavior change, a big
  refactor), please **open an issue first** so we can agree on the shape before
  you spend your time.
- Look through existing issues and pull requests in case someone is already on it.
- Be kind. This project follows the [Code of Conduct](CODE_OF_CONDUCT.md).
- Found a security problem? Please do not open a public issue. Follow
  [SECURITY.md](SECURITY.md) instead.

## Building and testing

```bash
go build -o calypsdoh .
go test ./...
go vet ./...
```

You need the Go version named in `go.mod`. Configuration is through environment variables, listed in the README. Please run it locally and send a real query through it if you change request handling.

## Code style

Run `gofmt` on your changes. Keep to the standard library plus the few dependencies already in `go.mod` unless there is a good reason, and add a test next to the code (`calypsdoh_test.go` shows the style) for behavior you add or fix.

## Sending a pull request

1. Fork the repository and make a branch from `main`.
2. Keep the change focused. One idea per pull request is much easier to review.
3. Run the checks above and say in the description what you ran.
4. Describe what changed and why, and link the issue if there is one.

I read every pull request. I may ask for changes, and I may sometimes say no to
something that is good but does not fit; I will always tell you why.

## License of your contributions

CalypsDoH is released into the public domain under the [Unlicense](LICENSE). By opening a pull request you
agree that your contribution is dedicated to the public domain under the same terms. There is no CLA
and no sign-off requirement.

## Reporting bugs

Open an issue and include:

- what you expected, and what happened instead
- the smallest steps that reproduce it
- version or commit, and your OS
- your relevant environment variables (leave out the log passphrase and identity tokens)
- the domain or query involved, if it is a blocking or resolving problem

Thank you for helping make CalypsDoH better.

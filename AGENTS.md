# ruxone agent instructions

- ruxone is the Linux kernel module. The userspace (libusb) driver is the separate fork `ruxone-us`; developer tools live in `ruxone-tools`. Do not add userspace driver code here.
- The module is Rust for protocol and state, with a small C shim for kernel interfaces that the kernel's Rust API lacks (`docs/architecture.md`, "Language"). Keep decisions and protocol state out of the shim.
- Treat xone, xow, xpad, xpadneo, `xbox_gip` and ruxone-us as references, not proof that the kernel module behaves the same on hardware. Record packet observations and hardware results separately from assumptions.
- Keep transport (USB, MT76 firmware and radio), GIP protocol and input presentation separate (see `docs/architecture.md`), so the GIP layer can be used without the receiver transport. Bounded parsing everywhere.
- Never load, unload, bind or unbind a module on a host whose controllers are in use or during automated tests on the host. Development loads happen only in a test VM with the receiver passed through.
- Keep Microsoft firmware, raw captures, MAC addresses and controller serials out of Git. Preserve upstream notices and record the source and licence of any ported code in `NOTICE.md`.
- Use Conventional Commits. Update `README.md` and `docs/compatibility.md` (runs without a real controller: `docs/tests-without-controllers.md`) whenever support or behaviour changes. The changelog is written from them: end each `feat`, `fix` and `perf` with the line `Hardware: unverified`, `Hardware: none` or `Hardware: tested ...` with what was really tried, and a fix to something unreleased with `Changelog: skip` (`CONTRIBUTING.md`, "Commit messages"). Never edit `CHANGELOG.md` or a version by hand. Do not claim hardware support from a successful build or code review.
- If this checkout sits in a project directory with its own `AGENTS.md` (`../AGENTS.md`), follow that file too.
- Markdown: one line per paragraph or list item, no line wrapping. Run `scripts/lint-md.sh --fix` after changing an `.md` file.

# Tuuwa consent gate

**The person in the photo holds authority over it — not platforms, not legal departments.**

Tuuwa is a small, local-first, open-source consent gate. Before an edit tool or AI
edit pipeline touches a photo of a person, it asks Tuuwa. If that person has not
signed consent for *that exact kind of edit*, the edit is held and never runs.

- Runs entirely on your own machine. No cloud, no accounts, no telemetry.
- Consent is a small signed record the subject creates: which edits, until when.
  Revoking is one command.
- Deny by default. Unknown, expired, revoked, tampered or unreadable means **HOLD**.

> Honest scope: Tuuwa is a **cooperative** gate for tools that choose to ask it.
> It is not DRM and cannot stop someone who copies a photo to another machine or
> uses a tool that never checks. See [SPEC.md](SPEC.md).

The name comes from Tuuwanasavi, "the centre place", a Hopi-framed term the project
founder uses for what everything stands on. The project makes no claim of cultural
authority over it.

Principles: ego removed · connection over power · rejuvenation over extraction.

## Status

Early prototype (v0.1). The design is in [SPEC.md](SPEC.md); the code arrives by pull request.

## License

MIT — see [LICENSE](LICENSE).

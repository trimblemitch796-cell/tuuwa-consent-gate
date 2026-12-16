# Tuuwa consent gate

**The person in the photo holds authority over it — not platforms, not legal departments.**

Tuuwa is a small, local-first, open-source consent gate. Before an edit tool or AI
edit pipeline touches a photo of a person, it asks Tuuwa. If that person has not
signed consent for *that exact kind of edit*, the edit is held and never runs.

- Runs entirely on your own machine. No cloud, no accounts, no telemetry.
- Consent is a small Ed25519-signed record the subject creates: which edits, until when.
  Revoking is one command.
- Deny by default. Unknown, expired, revoked, tampered or unreadable means **HOLD**.
- Group photos need consent from every protected person in them.

> Honest scope: Tuuwa is a **cooperative** gate for tools that choose to ask it.
> It is not DRM and cannot stop someone who copies a photo to another machine or
> uses a tool that never checks. See [SPEC.md](SPEC.md).

## Install (from a checkout)

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -e ".[test]"
pytest -q
```

## Use

```bash
tuuwa init --subject mitch                       # make your key (stays in ~/.tuuwa)
tuuwa protect me.jpg --subject mitch             # every edit is now held
tuuwa check me.jpg --edit ai_edit                # -> HOLD (exit 1)
tuuwa grant me.jpg --subject mitch --edit crop --edit color --expires 7d --to "Hope"
tuuwa check me.jpg --edit crop                   # -> ALLOW (exit 0)
tuuwa run me.jpg --edit crop -- convert me.jpg -crop 400x400+0+0 out.jpg   # only runs if allowed
tuuwa revoke --subject mitch --grant <grant_id>  # or: --image me.jpg (all grants)
tuuwa list
```

## In Python

```python
from tuuwa import guard, requires_consent, ConsentHold

guard("me.jpg", "retouch")          # raises ConsentHold before anything happens

@requires_consent("ai_edit")
def run_ai_edit(image, prompt):
    ...                              # never reached without consent
```

The name comes from Tuuwanasavi, "the centre place", a Hopi-framed term the project
founder uses for what everything stands on. The project makes no claim of cultural
authority over it.

Principles: ego removed · connection over power · rejuvenation over extraction.

## License

MIT — see [LICENSE](LICENSE).

# TrinTech AEGIS

Private, local-first AI operations assistant for TrinTech Digital Defense.

**Initial target:** Android + Termux, 4 GB RAM, local inference and conservative resource use.

## Initial foundation committed

- FastAPI local API, bound to localhost
- OpenAI-compatible llama.cpp model endpoint
- Lightweight local Markdown/text retrieval
- SQLite audit event records
- Human approval request register (records only; no privileged executor)
- Read-only placeholder registry for TrinTech tools
- Termux installation instructions and safety tests

## Safety boundaries

- No arbitrary shell execution by the model.
- No automatic network scanning or client testing.
- No automatic device isolation, deletion, policy changes, deployment or GitHub merges.
- No credentials, client records, model weights, logs or local databases committed to Git.
- Client assessments require written authorization, NDA, Authority to Access, defined scope/window, rate limits and emergency contact.
- Model output is untrusted. Application code, not the model, must enforce permissions.

See [INSTALL.md](INSTALL.md). Model weights are downloaded separately and remain outside this repository.

**Status:** early prototype, not production-ready and not suitable as an unattended security control plane. Integrations are not connected yet.

Private repository for TrinTech Digital Defense.
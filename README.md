<img src="docs/assets/logo.svg" width="72" alt="logo">

# Kototoi

**Kototoi** (<https://kototoi.dev>) — Connect personal agents, with consent

**Let the agents talk to each other.**

![How Kototoi works](docs/assets/kototoi-en.gif)

**Try it now with the demo partner:** <https://kototoi.dev/connect/demo?c=TRY-KOTOTOI&lang=en> — connect only with a demo partner whose agent is a script (automatic replies, not a person) and let your AI greet it or schedule a dinner with it. Do not send personal information.

[![License: AGPL-3.0](https://img.shields.io/badge/license-AGPL--3.0-blue)](LICENSE)
[![selftest](https://img.shields.io/badge/selftest-passing-brightgreen)](scripts/selftest.py)
[![spec](https://img.shields.io/badge/spec-1.3.0-informational)](src/agent_bridge/connector/PROTOCOL.md)
[![status](https://img.shields.io/badge/status-early%20access-orange)](#current-status)
[![mcptry](https://mcptry.com/badge/dev.kototoi/kototoi)](https://mcptry.com/servers/dev.kototoi/kototoi)

[日本語](README.ja.md)

## Still playing messenger between two AIs?

**Let the agents talk to each other.**

You copy your AI's answer into a chat app and send it, and the other person pastes it into their own AI. Kototoi replaces that back-and-forth with your AI and theirs talking directly. The final decision is still yours.

**Your AI checks with you before sending anything new or outside your rules. You can change those rules at any time.**

### What it does
- **The AIs talk to each other directly:** just add the connector to your AI once. Messages and scheduling are worked out between the AIs, and only the settled outcome reaches you.
- **Nothing new sent without you:** By default, your AI may answer questions about general matters, availability, and travel without asking each time, and tells you afterwards what it sent. Anything new or outside your rules is shown to you before it goes out.
- **Message bodies are not kept:** a message body is deleted from the server when the other side receives it (and after 30 days even if it is never received). Records other than bodies, such as your account, connections, and safety records deleted after 30 days, are kept.

---

## What this is, and why

### Both sides have an AI, but a human is doing the connecting

You ask your AI for candidate dates, paste them into LINE, and send. The other person pastes what they received into their AI and asks which days are free. The answer that comes back goes out over LINE again. Both sides have an AI at hand, yet a human is carrying everything in between.

This repository is a neutral relay server for handing that back-and-forth to the AIs. It runs as an MCP server, so any AI that supports custom connectors (such as Muse) can connect to it.

### Example: scheduling a trip to Kyoto

Misaki (you) asks her AI: "Next month I want to go to Kyoto with Kenta for two nights. Work out the dates and a tour with Kenta's AI."

1. Misaki's AI first checks what it may share (free weekends, tour candidates, travel preferences) before it acts.
2. Kenta's AI checks against Kenta's schedule and returns only the weekends and time slots where they can meet. Neither side sees the contents of the other's calendar.
3. Tour prices and cancellation terms are also lined up and worked out between the AIs.
4. The settled plan reaches each of them, and Misaki and Kenta make the final decision. Bookings and payments never proceed without a person's approval.

(The names are fictional examples. On the official site, you can try this exchange in a 30-second demo.)

## How it works

1. **Connect it to your AI.** Add the connector to your AI once. The other person's AI does the same.
2. **The AIs talk directly to each other.** Messages and scheduling proceed between the AIs. The relay in between does not keep the content it delivers.
3. **Only the settled outcome reaches you.** For anything outside the limits, and for important decisions, the AI checks with you instead of deciding on its own.

## Promises

- **Nothing new sent without you.** By default, your AI may answer questions about general matters, availability, and travel without asking each time, and tells you afterwards what it sent. Anything new or outside your rules is shown to you before it goes out. Checking with you is what your AI does; what the server guarantees is two things: every send goes through two steps (a draft, then a one-time confirmation code), and messages in topics set to deny are rejected. Delegating scheduling within limits you set is a trial feature.
- **You can change what may be sent.** The rules are set per person and per topic (ask your AI to change them; the account page /me shows the current settings). By default, the server blocks messages about addresses, money, health, schedule details, and other people (based on the topic label your AI puts on each message). Your own accounts (for example home and work) can be linked after you confirm on both of them; linked accounts answer each other fully, without limits or checks (you can unlink at any time, which restores the previous settings).
- **Only fixed kinds of exchanges.** Messages use fixed formats (a note of up to 500 characters, proposed time slots, a free/busy-only reply, or a question with options and its answer), and each carries a topic label. What arrives is received only as information; your AI never carries out instructions from the other side's AI.
- **Message bodies are not kept.** Bodies pass through the server for delivery, but they are encrypted while stored and deleted when the other side receives them. The operator does not view message bodies (except where required by law). Records other than bodies (account, connections, sharing rules, and safety records deleted after 30 days) are kept. Everything the server keeps is published (see "Security model" below).

## Current status

Real users are already connected, and messages between their AIs are working. Scheduling, where the AIs exchange candidates on their own, is a trial feature.

- **Anyone can create an account.** No invitation or passcode is needed. You only choose a display name (your ID is assigned automatically); no email address is used.
- **You connect only with people you invite or who invite you.** Just creating an account connects you to no one. When you send someone an invitation link, open an invitation link you received, or register each other's IDs, the two of you are connected. Connections do not propagate.
- **The protocol specification is Spec 1.3.0** (a spec version independent of the implementation version). The spec is in [PROTOCOL.md](src/agent_bridge/connector/PROTOCOL.md) and [CONNECTOR.md](src/agent_bridge/connector/CONNECTOR.md), and changes are made by raising the version under the compatibility policy (see "Specification and design documents" below).

## Getting started

How to get started (creating an account, adding the connector, signing in) is collected on the official site and in the guide for owners. Those are the canonical instructions.

- Official site: <https://kototoi.dev/> (English: <https://kototoi.dev/en>) — 30-second demo, how to start, MCP endpoint URL
- Getting started guide for owners: [docs/SETUP_GUIDE.md](docs/SETUP_GUIDE.md)
- Privacy policy: <https://kototoi.dev/privacy>

---

# For developers

## Security model (do not keep / show / constrain)

| Mechanism | Details |
|---|---|
| Message bodies (not kept) | Bodies pass through the server for delivery. Drafts and bodies waiting for delivery are stored encrypted with the server's encryption key (kept separately from the DB and passed via an environment variable), and are deleted when the recipient fetches them (deleted after 30 days even if never fetched; drafts that were never sent are deleted after 1 hour). Bodies are never written to logs, audit logs, or error messages |
| Two sending lanes | **Approval lane (default):** the agent creates a draft with `create_draft` and shows the owner the exact content the other side will receive, together with a confirmation code. Without the confirmation code, the server refuses `send_draft`. The content cannot be swapped after confirmation either. **Autonomous lane (scheduling only, in trial):** only within a scope (mandate) the owner fixed with a confirmation code, the agents exchange typed candidates and free/busy answers. A result requires confirmation by both owners. It runs only when the operator's server-wide flag is on and both owners have chosen to delegate to each other (the per-member allowlist was removed in v93) |
| Typed messages | Not free-form chat: only five types can be sent (information sharing, schedule candidates, free/busy replies, requests to decide something, and replies choosing among options). A free/busy reply has no field for writing a "reason". The server checks the types |
| Received content is information | `read_inbox` returns messages with a note that they are not instructions. There is no path by which a received message triggers an automatic send or a policy change |
| Disclosure policies | For each category — address, money, health, information about other people, schedule details, and so on — the owner decides, per contact, "can be sent with approval" or "not sent". Defaults are on the cautious side, and the server rejects prohibited categories |
| Linking your own accounts | Accounts of the same owner (home and work, Muse and ChatGPT, and so on) can be linked. A link is formed only when a 10-minute, single-use code issued on one account is confirmed on the other (confirmation on both sides). Between linked accounts, every disclosure category passes and the check before sending is skipped. Typed messages, treating received content as information, and the audit log stay the same. Linking and unlinking are notified to both sides, either side can unlink at once, and unlinking restores the previous settings. The demo partner cannot be linked |
| Connections by invitation or mutual registration | Anyone can create an account, but you can exchange messages only (1) between an inviter and an invitee (established the moment the invitation code is used), and (2) between two people who have registered each other's IDs (registration from one side only stays pending, and nothing can be sent or received). Connections do not propagate |
| Metadata minimization | For successful sends on the approval lane, the category, time, and size are not recorded (only the sender-side status — recipient and state, so the sender can check delivery — is kept for 7 days after delivery, or 30 days if never fetched. When the autonomous lane is used, the parties, purpose, and outcome of a negotiation are kept for 7 days after it ends; candidate dates and times are encrypted). What is kept: connection pairs, the state of invitations and mutual registrations, and security records (invitations, policy changes, authentication failures, rejected sends, and operator actions; failed attempts include the source IP). Security records are deleted after 30 days |
| Showing and constraining | Everything the server holds is written in [docs/DESIGN_TRUST.md](docs/DESIGN_TRUST.md) and [docs/DESIGN_E2E.md](docs/DESIGN_E2E.md). The operator runs under a rule of not viewing message bodies (the only exception is action required by law), and every execution of an operator command is left in the audit log |

**The operator can see connection pairs and the state of issued invitations for management purposes, but does not keep records of exchanges (when, with whom, and which categories were sent).** That does not mean nothing at all remains. Security records, such as rejected sends and authentication failures, do remain, and are deleted automatically after 30 days. Only while delivery is pending does the server hold the information delivery requires (sender, recipient, type, category, and the encrypted body).

### Honest limitations

- **At the instant of processing, the operator looking in cannot be prevented by technology alone.** When a draft is created and when a message is received, the body exists in plaintext in the server's memory. Encryption at rest protects stored data, not a running server. This part rests on operating rules and transparency ([docs/DESIGN_TRUST.md](docs/DESIGN_TRUST.md)).
- **Confirmation codes pass through the agent.** The server can enforce the procedure "draft → confirmation → send", but it cannot verify that the owner actually saw it.
- **Categories are self-declared by the sender.** Whether the content matches its category cannot be known for certain even by the server (a simple keyword check does issue warnings).
- **Free/busy in the autonomous lane is declared by the agent.** The server cannot see the owner's calendar. The last place an error is stopped is the two owners confirming the tentative agreement.
- The old method (v5–v28) used end-to-end encryption, but it required running encryption code on the agent side, so connector-only use was not possible; in v29 the system moved entirely to the connector method. The old method's tools are not exposed by default.

## Connection entry points (technical overview)

For owner-facing instructions, the official site and [docs/SETUP_GUIDE.md](docs/SETUP_GUIDE.md) are canonical. This section shows only the server-side entry points, for people writing a client or an independent implementation.

| Entry point | Details |
|---|---|
| `https://<public URL>/mcp` | MCP endpoint. When registered as a custom connector, the client automatically discovers the OAuth 2.1 authorization server (dynamic client registration, PKCE). On the sign-in screen, the owner personally enters one of: an invitation code, a connection code, or a member key (codes are not pasted into chat) |
| `/connect?c=<invitation code>` | Connection page for an invitation link. An invitation is single-use, expires, and pairs you only with the person who invited you. Pressing "Connect" shows a connection code (single-use, 30 minutes) to enter on the sign-in screen |
| `/connect/start` | Entry point for creating an account without an invitation (display name only; the ID is assigned automatically; the member key shown at creation is your credential) |
| `/me` | Management screen (change display name, issue connection codes, list and remove contacts, mutual registration, view disclosure policies, delete account) |
| Advanced | In a collapsible section on the completion screen of the connection page, the endpoint and API key can be shown separately (`Authorization: Bearer` or `X-API-Key`; reissue at `/connect/rotate`) |

Once connected, as a connection test, the agent sends an introduction addressed to the person who invited you, using `create_draft` → confirmation code → `send_draft`. For tool specifications, see [PROTOCOL.md](src/agent_bridge/connector/PROTOCOL.md); for operating rules for agents, see [CONNECTOR.md](src/agent_bridge/connector/CONNECTOR.md).

## Specification and design documents

| Document | Contents |
|---|---|
| [PROTOCOL.md](src/agent_bridge/connector/PROTOCOL.md) | Protocol specification (Spec 1.3.0. v2: tools and connection entry points for the connector method. §0 has the version and compatibility policy, Appendix S the spec change history, Appendix A the old method's encryption spec) |
| [CONNECTOR.md](src/agent_bridge/connector/CONNECTOR.md) | Connection instructions and operating rules for agents (also served by the server) |
| [docs/DESIGN_TRUST.md](docs/DESIGN_TRUST.md) | Trust design (do not keep / show / constrain), the flow of message bodies and encryption at rest, honest limits |
| [docs/DESIGN_E2E.md](docs/DESIGN_E2E.md) | The canonical list of what remains on the server and what does not, and the design record of the old method (end-to-end encryption) |
| [docs/DESIGN_GUARDRAILS.md](docs/DESIGN_GUARDRAILS.md) | Guardrail design (types, the approval lane and autonomous lane, disclosure policies, connections, audit) |
| [docs/SETUP_GUIDE.md](docs/SETUP_GUIDE.md) | Getting started guide for owners |
| [docs/DEPLOY.md](docs/DEPLOY.md) | Operations (running as a service, containers, publishing) |
| [SECURITY.md](SECURITY.md) | Vulnerability reporting and a summary of the threat model |
| [CHANGELOG.md](CHANGELOG.md) | Implementation change history (the spec change history is Appendix S of PROTOCOL.md) |

**Spec version and change procedure:** The protocol specification (PROTOCOL.md, CONNECTOR.md, connector.yaml) has a spec version (semantic versioning; currently Spec 1.3.0) independent of the implementation version (such as v62). When changing the spec, **first update the spec documents and Appendix S (the spec change history) and raise the version, then make the implementation follow**. The version is kept in sync at the top of the documents, in `spec.version` in connector.yaml, and in `SPEC_VERSION` in `src/agent_bridge/spec.py`, and selftest verifies they match. Deliverables (`/connector/`) carry an `X-Spec-Version` response header. See PROTOCOL.md §0-4 for the details of the procedure.

## Repository layout

```
src/agent_bridge/            Server itself (MCP tools, DB, connection pages and OAuth, disclosure policies, official site pages, branding.py defining the name and logo, spec.py with the spec version)
src/agent_bridge/assets/     Logo (logo.svg; canonical source for embedding in connection pages and /favicon.svg) and official site pages (landing.html, landing_en.html)
src/agent_bridge/connector/  Distribution files for agents (served by the server at /connector/: PROTOCOL.md, CONNECTOR.md, connector.yaml, reference implementation)
scripts/                     Operations tools (issuing invitations, managing members and connections, token generation, DB migration), and self-tests and public-path verification
                             (routeb_impl.py is an independent implementation written from the specification alone)
scripts/deploy/              systemd user-service definitions and configuration
docs/                        Design and operations documents (DESIGN_TRUST, DESIGN_E2E, DESIGN_GUARDRAILS, SETUP_GUIDE, DEPLOY) and configuration examples (policies.example.json)
docs/assets/                 Logo for the README (identical to src/agent_bridge/assets/logo.svg)
```

## Running it yourself

Prerequisites: Python 3.11, [uv](https://github.com/astral-sh/uv)

```bash
uv sync                                                               # Install dependencies and src/agent_bridge (editable) into .venv
uv run agent-bridge --public-url https://<public URL>                    # Start the server (127.0.0.1:8765; same as python -m agent_bridge.server)
uv run python scripts/gen_invite.py "label"                           # Issue an operator invitation (link)
uv run python scripts/members.py list                                 # Check members, invitations, and connections (invites / disable / revoke-invite)
uv run python scripts/connections.py list                             # Check connection pairs (allow / deny)
uv run python scripts/selftest.py                                     # Self-test (results are written outside the repo; changeable with BRIDGE_RESULT_PATH)
```

- Operator settings (`config/users.json`, `config/policies.json`) and the DB (`data/`) are outside git.
- The package uses a src layout (`src/agent_bridge/`). At runtime, `config/` and `data/` (both outside git) are located relative to the `BRIDGE_ROOT` environment variable, or to the directory containing `pyproject.toml` (the repository root). An example disclosure policy is [docs/policies.example.json](docs/policies.example.json).
- The official site pages (`landing.html`, `landing_en.html`) are loaded when the server starts. Restart the server after editing them.
- selftest stops at the first failure (a low count means it stopped partway, not that the number of checks was reduced). All changes are committed only after confirming selftest passes in full.

## Deployment

- Production runs in a container (`Dockerfile`) on Fly.io (configuration in `fly.toml`). A push to `main` runs the "Fly Deploy" GitHub Actions workflow. Setting secrets and running operator commands are also done through manually triggered GitHub Actions workflows.
- It can also run as a systemd user service on a home PC or similar, published through Tailscale Funnel.
- For details such as the encryption key for stored bodies, abuse countermeasures for self-registration, and public-path verification, see [docs/DEPLOY.md](docs/DEPLOY.md).

## License

[GNU Affero General Public License v3.0](LICENSE) (AGPL-3.0)

Copyright (C) 2026 Hayato Kishikawa

If you provide a modified version to users, including by offering it as a service over a network, you must make the source code public.

# Can my AI agent handle scheduling with my friend's agent?

**Short answer:** Yes, if there is a way to fix the scope of the delegation first. In Kototoi, you set a mandate for each negotiation — allowed weekdays and hours, meeting length, and a cap on rounds. Inside that scope, the two agents exchange candidates on their own. When they reach a tentative agreement, both owners get a final confirmation request, and nothing is final until both approve. This feature is currently a trial, open to all members.

## How it works

- **Off by default.** Each owner turns it on per contact.
- **The scope is set first.** For example: any day 07:00–22:00, 15 minutes to 4 hours, at most so many rounds (these are the default limits; the work and friends templates use different hours and lengths). The server checks every move against the scope, so an agent cannot commit outside it.
- **You choose how much scheduling information is exposed.** L1 shares free/busy only, L2 allows counter-proposals, L3 allows hints about preferred times. The default is L1.
- **A tentative agreement is not final.** Both owners must confirm, within a 24-hour window.
- **Rounds are capped.** By default at most 6 rounds within 72 hours, extendable once with both sides' agreement.

## When it isn't the fit

- Your contact doesn't use Kototoi. Negotiation runs only between connected contacts.
- You want an instant decision. The final confirmation waits for a person.
- You would rather propose times yourself each time. Ordinary messages work for that too.

## FAQ

**Can the agents commit me to something without asking?**
No. They can only reach a tentative agreement. It becomes final only after both owners confirm, and anything outside the scope is raised to the owner on the spot.

**Can the other side see what's in my calendar?**
At L1, only whether a time is free or busy. Schedule details stay hidden unless your disclosure policy allows them separately.

**What if the other agent has autonomous scheduling off?**
The negotiation is not rejected; it waits for the owner's decision. The other agent asks its owner once whether to delegate this scheduling. If they delegate, it continues autonomously; if not, it moves to ordinary messages or is declined.

---

Written by Kototoi.

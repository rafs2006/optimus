# What Optimus does to your posts

This page is for ordinary members of a server that runs Optimus. Moderators can
link or pin it. Nothing here needs a command or a login to understand.

Optimus is a bot that catches **scam images** — fake giveaways, fake Nitro or
Steam gifts, faked exchange screenshots, wallet-drainer QR codes — before they
work on somebody. Images are the only thing it acts on.

## What it looks at

- **Images you upload or link**, in messages and in edits, in any channel the
  bot can see. That is the whole scope.
- **Not your text.** Discord hands the bot the whole message so it can find the
  attachments and links in it, but no message content is stored, logged, or
  shown to a moderator. Nothing is kept of what you wrote.
- **Recent messages.** In simple mode, the bot keeps a five-minute list of
  server, user, channel, and message IDs in memory to delete messages that
  Discord's ban purge missed. This list is separate from [scan records](#your-data).
- **Not your DMs.** Optimus only sees channels inside the server.
- When the bot first joins a server it also takes a pass over recent history,
  because scam waves usually start before somebody installs a bot.

## What happens to an image

Each image is reduced to a short **fingerprint** — a few numbers that survive
cropping, recoloring, and re-compression — and compared against the list of scam
images this server's moderators have blocked. The bot saves the fingerprint
in a [scan record](#your-data), not the image itself. Optional evidence
storage is off by default. Turning it on alone does not save flagged images:
the operator would also have to modify the bot to store copies.

Three things can happen:

| Outcome | What you see |
| --- | --- |
| No match | Nothing. This is almost every image. |
| Close match to a known scam | Depending on how the server is configured, the message may be deleted and a moderator notified. |
| Suspicious but unknown | Nothing automatic. A moderator is asked to look at it. The bot will not delete, mute, or ban on a guess. |

That last row matters: an image the bot has never seen before is **never**
acted on by itself. It is sent to humans. The bot is deliberately biased toward
doing nothing when it is unsure.

## If you get caught by mistake

Contact the server's moderators directly. There is no self-service appeal
command: the bot cannot offer one that works, because the members most likely to
need it have already been removed from the server and can no longer run commands
in it.

A moderator can reverse any action the bot took, including an unban, and can add
the image to a whitelist so it is never flagged again.

## If you spot a scam

Two ways, both open to everyone:

- **Right-click the message → Apps → *Report scam to mods***.
- **`/report <message>`** — paste the message link, or just its ID if it is in
  the channel you are typing in. Use this one if your app hides the right-click
  *Apps* menu, which mobile often does.

Either way it goes to the moderators for a decision. Reporting something does
not delete it, mute anyone, or ban anyone — that is a human's call. Reporting
the same message twice does not pile up; you will also be told to slow down if
you report a lot in a short time.

Report the message, not the person. If an account you know starts posting
giveaway images out of nowhere, it has very likely been stolen rather than
turned evil — reporting it fast is how its owner gets it back.

## Your data

- **What is kept:** the bot records every image it checks, even when the
  result is clean. Each record includes the result, the image fingerprint
  when available, your user ID, and the server, channel, message, and
  attachment IDs. The bot deletes scan records on the server's retention
  schedule (30 days by default).
- **What the standard bot does not keep:** your message text or the images
  themselves.
- **There is no opt-out from scanning.** You are posting publicly in a server
  whose owners chose to run this bot, and an opt-out would just be a way to
  grant yourself immunity before posting a scam. Moderators have no command
  to exempt individual members.
- **To ask what is held about you, or to request erasure**, email
  [alexr@perplexity.ai](mailto:alexr@perplexity.ai) with your Discord
  username. See the [privacy policy](https://alexr-pplx.github.io/optimus/privacy)
  for the full details.
- If a server has a privacy policy from its host, it will say more about how
  they run the bot.

## Commands you can use

| Command | What it does |
| --- | --- |
| `/report <message>` | Send a message's image to the moderators. |
| `/help` | Short version of all of this, inside Discord. |

Everything else is restricted to moderators.

The server's host can choose to expose only some of these — most often
`/report` alone. If a command is not in your picker, it is not available here;
ask the moderators.

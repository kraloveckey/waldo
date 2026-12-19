# The Discord bot

A webhook can only post. The Waldo bot (ADR-071) also gives you:

- **buttons** under each finding: ✅ Done, 💤 Snooze, 🔇 Mute, then ↩️ Undo. These are the same actions as in Telegram;
- **slash commands**: `/menu`, `/status`, `/overdue`, `/cve`, `/find`, `/fleet`, `/exploits`, `/dashboard`, `/help`. Only the person who asks sees the answer;
- **replies**: a later PoC or an escalation is posted as a reply to the first message.

Only members with one role (`actions_role_id`) can use the buttons and commands. Everyone else gets a short refusal that only they see.

The bot needs no public URL. The service keeps one outgoing connection to the Discord gateway, `gateway.discord.gg`. If a DNS filter blocks that host, sending still works but buttons and commands do not. `waldo doctor` checks only `discord.com`.

The bot asks for no privileged intents and reads no messages in your server.

## 1. Create the application

1. Go to <https://discord.com/developers/applications> → **New Application** → name it `Waldo`.
2. **General Information** → App Icon: `assets/avatar.png`. Messages from the bot use this name and icon. The `username` and `avatar_url` fields in `channels.yaml` apply to webhooks only.
3. **Installation** → **Install Link**: `None`. A private bot cannot have Discord's default install
   link; with it set, turning Public Bot off fails with "Private application cannot have a default
   authorization link". You invite the bot with the URL from step 5 instead.
4. **Bot**:
   - Turn **Public Bot** off, so only you can add it to a server.
   - Leave all three **Privileged Gateway Intents** off.
   - **Reset Token** → copy the token into the env file as `DISCORD_BOT_TOKEN`.
   - The **Bot Permissions** grid on this page only calculates a number; nothing to tick there.
5. **OAuth2 → URL Generator**:
   - scopes: `bot`, `applications.commands`;
   - bot permissions: View Channels, Send Messages, Send Messages in Threads, Embed Links, Attach Files, Read Message History.

   Open the generated URL and choose your server.

## 2. Channel ids

Discord → User Settings → Advanced → **Developer Mode** on. Then right-click a channel → **Copy Channel ID**. Put each id in the env file:

```
DISCORD_BOT_TOKEN=...
DISCORD_CHANNEL_CRITICAL=...
DISCORD_CHANNEL_DIGEST=...
DISCORD_CHANNEL_RELEASES=...
DISCORD_CHANNEL_SECURITY_RELEASES=...
DISCORD_CHANNEL_EXPLOITS=...
DISCORD_CHANNEL_ENVIRONMENT=...
DISCORD_CHANNEL_LEAKS=...
```

The role for the buttons is the one you already mention for CRITICAL: `DISCORD_ROLE_SECOPS`. If the bot cannot see a private channel, add it to that channel or give its role View Channel there.

## 3. channels.yaml

For each Discord channel that should go through the bot:

```yaml
  - id: discord-critical
    type: discord
    bot_token: "${DISCORD_BOT_TOKEN}"
    channel_id: "${DISCORD_CHANNEL_CRITICAL}"
    actions_role_id: "${DISCORD_ROLE_SECOPS}"   # buttons and commands; leave out for none
    allowed_mentions: none
    role_mention_for: [CRITICAL]
    role_id: "${DISCORD_ROLE_SECOPS}"
```

If both a `webhook_url` and the bot are set, the bot is used. Delete the webhook in Discord once the bot works.

## 4. Turn it on

```
waldo config validate
waldo doctor
waldo discord commands --apply
waldo service restart
```

- `doctor` shows `bot waldo in #cve` for each bot channel.
- `discord commands --apply` registers the commands for your server; they appear at once.
- After the restart, type `/status` in the channel.

`waldo discord commands` without `--apply` shows what the server has now and changes nothing.

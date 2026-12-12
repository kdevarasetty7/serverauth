# ServerAuth

Register/login plugin for Paper and Spigot servers, with a title, action bar
countdown and sidebar login screen. Works for both **Java** and **Eaglercraft**
players.

## Features

- `/register <password> <password>`, `/login <password>`, `/changepassword <old> <new>`
- Big title + subtitle shown until the player logs in
- Action bar countdown ("You have 87 seconds to login.") and kick on timeout
- Sidebar scoreboard while waiting
- Optional waiting spot (`/nauth setloginspawn`); players return to where they were after login
- Players can't move, chat, run commands, interact, or take/deal damage until logged in
- Kick after too many wrong passwords
- Passwords hashed with PBKDF2-HMAC-SHA256 + random salt (never stored in plain text)
- Hashing runs off the main thread
- Every message, title and sidebar line is editable in `config.yml`

## Requirements

- Paper or Spigot 1.20.x, Java 17+
- For Eaglercraft players: [EaglercraftXServer](https://github.com/lax1dude/eaglercraftx-1.8)
  (or EaglerXBungee / EaglerXVelocity on a proxy)
- Offline mode (`online-mode=false`), since Eaglercraft players have no Mojang accounts
- ViaVersion + ViaBackwards on newer servers so 1.8-based Eaglercraft clients can join

> Not yet tested against every setup. Try it with both a Java and an Eaglercraft
> client before putting real players on it.

## Build

```
mvn package
```

Copy `target/ServerAuth-1.0.0.jar` into your server's `plugins/` folder and restart.

## Commands

| Command | Description | Permission |
|---|---|---|
| `/register <pw> <pw>` | Create an account | everyone |
| `/login <pw>` | Log in | everyone |
| `/changepassword <old> <new>` | Change your password | everyone |
| `/nauth unregister <player>` | Delete an account (lost password) | `serverauth.admin` |
| `/nauth setloginspawn` | Set the waiting spot | `serverauth.admin` |
| `/nauth reload` | Reload `config.yml` | `serverauth.admin` |

## Notes

- Accounts are stored in `plugins/ServerAuth/accounts.yml`.
- No auto-login by IP: Eaglercraft players can share a proxy IP, which would be unsafe.
- Anyone can join with any username in offline mode, so don't trust a player (especially staff) until they've logged in.

## License

MIT

# Visitor Stats Server v1.0 (Python)

I made this so you can run a visitor counter from a simple Python program, with a private panel for the details. It uses only the Python standard library. Visits are kept in a local SQLite file.

By Anthony W. Ford, Jr. (Tony Ford) & AI Team

## What it does

- A small badge you can add to your pages that shows the total visit count
- A private owner panel with page views, unique visitors, browsers, systems, and more
- Optional country hints from a local `data/ip-country.csv` file you provide (nothing is looked up online)
- Old records are deleted automatically after a number of days you choose

## How to install and use it

You need Python 3.

```bash
python3 visitor_stats_server.py
```

That starts it on this computer only, at [http://127.0.0.1:8090/](http://127.0.0.1:8090/). Press Ctrl+C to stop.

Useful options:

```bash
python3 visitor_stats_server.py --host 127.0.0.1 --port 8090
python3 visitor_stats_server.py --data /path/to/data-folder
```

A `data` folder is created next to the program unless you pass `--data`.

To set the owner password, make `data/admin-password.txt` with only the password (at least 8 characters), then reload the page. The program hashes it and removes the plain text file.

Add the badge to a page with one line, using the address you use to reach this program:

```html
<script src="http://YOUR-ADDRESS/?js=1" defer></script>
```

If your pages are on a different website than this program, add that website to `allowed_origins` in `data/settings.txt`. If scripts are turned off, you can use a tiny picture instead:

```html
<img src="http://YOUR-ADDRESS/?px=1&p=/page" width="1" height="1" alt="">
```

Open [http://127.0.0.1:8090/?panel=1](http://127.0.0.1:8090/?panel=1) and sign in to see the private details.

## Privacy notes

- Internet addresses are masked and never stored.
- No names or emails are saved. Nothing is ever sent to another website.
- Do Not Track is honored by default. If a visitor has that turned on, nothing about them is recorded.
- A random cookie can be used so repeat visits can be told apart. It holds no name or email. You can turn the cookie off in `data/settings.txt`.
- The owner password is stored as a hash, not as plain text. Do not upload your `data` folder to GitHub.


## Credit and license

By Anthony W. Ford, Jr. (Tony Ford) & AI Team

This is free to use, but it is not open source. Anyone, including businesses, may use and share it free. You may not modify it for redistribution, make money or profit of any kind from it, or share it in or with paid content. It comes as-is with no promises, and I am not responsible for how people use or misuse it. The full terms are in the LICENSE file.

If you have an opinion or an idea for a future update, please open a GitHub Issue on this repository. I like hearing what would make it better.


# Leak scan

Checks every push and pull request for secrets and personal data: added lines, file
names, commit messages, author fields, branch and tag names, and pull request titles
and descriptions. It never prints what it found, only where. Comments, reviews and
issues are not scanned.

It runs *after* the push. The local check below runs *before* it.

## Word list

Names, domains and the like come from a private list, one entry per line. It is stored
as the Actions secret `LEAK_WORDS` and must never be committed.

- Upper and lower case don't matter. `Müller` also finds `Mueller` and `Muller`.
- `Alice Example` also finds `alice.example`, `alice_example` and `aliceexample`.
- `example.org` also finds `www.example.org`.
- Phone numbers match however they are spaced. List `+99…` and `0…` separately.
- Entries match whole words. `*alice*` also matches inside longer words.
- Entries need at least 3 characters.

Without the secret the check fails, except for pull requests from forks and from
Dependabot. GitHub gives those no secrets, so they are scanned with the general patterns
only. The merge to `main` is then scanned with the full list.

## False alarms

Put `leakscan:allow` on the line. That works for the general patterns, not for the word
list. A match that the same file already held before the change is not reported again.

## Check before pushing

Save the list as `~/.config/leakscan/words.txt`, then run this once in the clone:

```
git config core.hooksPath .github/leakscan/hooks
```

`brew install gitleaks` adds the check for tokens and keys, which GitHub always runs.

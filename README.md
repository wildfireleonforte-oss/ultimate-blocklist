# Ultimate Blocklist

Eine zusammengeführte und von Duplikaten bereinigte DNS-Blockliste gegen Werbung, Tracking, Malware, Phishing, Betrug und Krypto-Mining.

- **Einträge:** 1.825.407 Domains (Subdomains werden mitblockiert)
- **Format:** Adblock-Syntax (`||domain^`) für AdGuard Home und Pi-hole ab Version 6
- **Stand:** 02.01.2027 (wird täglich automatisch aktualisiert)

## Einbinden

```text
https://raw.githubusercontent.com/wildfireleonforte-oss/ultimate-blocklist/main/Ultimate_Blocklist.txt
```

## Hinweise

- Die Liste ist sehr groß und braucht entsprechend viel Arbeitsspeicher.
- Sie ist streng und kann einzelne Apps oder Webseiten stören. Betroffene Domains bitte im eigenen DNS-Blocker freigeben.
- Fehltreffer lassen sich über [allowlist.txt](allowlist.txt) dauerhaft ausnehmen.
- Mutmaßliche Fehltreffer wurden entfernt, weitere sind möglich.
- IP-Adressen und Regeln mit Platzhaltern aus den Quelllisten sind nicht enthalten.
- Nutzung ohne Gewähr.

## Quellen

Die Arbeit steckt in diesen Projekten. Vielen Dank an alle Beteiligten!

| Liste | Projekt |
|---|---|
| HaGeZi Multi ULTIMATE, Threat Intelligence Feeds, Fake, Pop-Up Ads | https://gitlab.com/hagezi/mirror |
| OISD Big | https://oisd.nl |
| AdGuard DNS filter | https://github.com/AdguardTeam/AdguardSDNSFilter |
| 1Hosts Lite | https://github.com/badmojr/1Hosts |
| StevenBlack hosts | https://github.com/StevenBlack/hosts |
| Phishing Army | https://phishing.army |
| Phishing.Database | https://github.com/Phishing-Database/Phishing.Database |
| URLhaus filter | https://gitlab.com/malware-filter/urlhaus-filter |
| Dandelion Sprout's Anti-Malware List | https://github.com/DandelionSprout/adfilt |
| NoCoin | https://github.com/hoshsadiq/adblock-nocoin-list |

## Lizenz

[GPL-3.0](LICENSE). Für die Inhalte der Quelllisten gelten zusätzlich die Bedingungen der jeweiligen Projekte.

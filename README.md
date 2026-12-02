# Reverzní analýza a monitorování síťové komunikace C2 Linuxového malwaru (Mirai)

Semestrální projekt do předmětu **Základy bezpečnosti v komunikacích (ZBK)** na **FEI VŠB–TU Ostrava**.

- 🌐 **Webová dokumentace (GitHub Pages):** [https://deavers.github.io/zbk-mirai-c2-analysis/](https://deavers.github.io/zbk-mirai-c2-analysis/)
- 🎞️ **Prezentace (HTML):** [https://deavers.github.io/zbk-mirai-c2-analysis/presentation.html](https://deavers.github.io/zbk-mirai-c2-analysis/presentation.html)
- 🧪 **Návod na reprodukci od nuly:** [`lab_reproduction_guide.md`](./lab_reproduction_guide.md)

---

## Základní informace

| Položka | Hodnota |
|---|---|
| **Autor** | Shynggys Sairankhan |
| **Předmět** | Základy bezpečnosti v komunikacích (ZBK) |
| **Vyučující** | Ing. Filip Řezáč, Ph.D. |
| **Datum** | 2. prosince 2026 |
| **Analyzovaný vzorek** | Rodina Mirai (`ELF 64-bit LSB, x86-64`, statically linked, stripped, 994 kB) |
| **SHA-256** | `f599eb757c966e510f84b6901c78876b020262f9c7512290bb32c3662cef044c` |

---

## Přehled a hlavní výsledky

Projekt propojuje statickou reverzní analýzu reálného vzorku malwaru rodiny Mirai (MalwareBazaar, 30. 11. 2026) s dynamickým zachycením jeho síťového provozu v izolovaném testbedu a návrhem síťové detekce:

1. **Izolovaný testbed (`QEMU/KVM` + `Alpine Linux`):** virtuální most `virbr-mal` (`192.168.100.0/24`) bez směrování ven, zóna `firewalld` s politikou `DROP`, lokální `iptables` DNAT pro zachycení DNS a obnova čistého stavu přes snapshot `clean_base`.
2. **Statická analýza (`readelf`, `Ghidra`):** lokalizace `main` (`0x4018b0`) ve `stripped` binárce přes vstupní bod `0x4021f0`, identifikace anti-debuggingu (`TracerPid`), maskování procesu jako jaderné vlákno `{kworker/0:1}`, samo-odstranění (`/tmp/bot`) a perzistence (`cron.d`, `systemd`).
3. **Kryptoanalýza konfigurace (`obfuscate` na `0x40b560`):** 32bitový XOR klíč `0x6D53D2C2` (`.data: 0x4ef0f4`) se vlivem asociativity XOR redukuje na jediný bajt `0x2E` (`0xC2 ^ 0xD2 ^ 0x53 ^ 0x6D`), což umožňuje staticky dešifrovat všechny C2 domény bez spuštění vzorku.
4. **Rekonstrukce C2 protokolu (`resolve_cnc_addr`, `attack_parse`):** cílový port `TCP 34994` (`0xb288`), 19bajtový registrační handshake (`00 00 00 01` + 8B autentizační token `c9 93 fb a4 bf 08 42 b3` + `06` + `"x86_64"`) a binární formát DDoS příkazů.
5. **Dynamická analýza (`Wireshark` — `dump.pcap`):** zachyceny přímé UDP DNS dotazy (obcházející `/etc/resolv.conf`) na `223.5.5.5` a `119.29.29.29` pro všechny 4 dešifrované C2 domény a následný záložní TCP `[SYN]` pokus o spojení na `115.11.111.11:22`.
6. **Obrana (`Suricata NIDS`):** návrh L7 signatury pro 12bajtový prefix handshake (`sid:20261201`, odolný i při rotaci DDNS domén) a DNS pravidel pro konkrétní C2 domény (`sid:20261202`, `sid:20261203`).

---

## Extrahované indikátory kompromitace (IOC)

| Typ | Hodnota | Poznámka |
|---|---|---|
| **C2 doména (`0x01`)** | `mx7stat.duckdns[.]org` | Dešifrováno XOR `0x2E` i zachyceno v DNS |
| **C2 doména (`0x05`)** | `djii345fkkier.ccwu[.]cc` | Zachyceno v `dump.pcap` (DNS přes `223.5.5.5` / `119.29.29.29`) |
| **C2 doména (`0x06`)** | `dfweiiidf.cc[.]cd` | Zachyceno v `dump.pcap` |
| **C2 doména (`0x07`)** | `yougegpt.eu[.]org` | Zachyceno v `dump.pcap` |
| **Záložní TCP cíl** | `115.11.111.11:22` | Zachycen TCP `[SYN]` po odmítnutí DNS |
| **C2 port (staticky)** | `TCP 34994` (`0xb288`) | Rekonstruováno v `resolve_cnc_addr` (`0x40ac40`) |
| **Handshake prefix** | `00 00 00 01 c9 93 fb a4 bf 08 42 b3` | 12B invariantní podpis pro Suricata NIDS |

---

## Struktura repozitáře

- [`index.html`](./index.html) — kompletní interaktivní webová dokumentace projektu (včetně vysvětlení u všech snímků, živého XOR dekodéru a simulátoru Suricata)
- [`presentation.html`](./presentation.html) — webová prezentace projektu k obhajobě
- [`lab_reproduction_guide.md`](./lab_reproduction_guide.md) — podrobný návod krok za krokem pro zopakování celé analýzy od nuly
- [`dump.pcap`](./dump.pcap) — zachycený síťový provoz z izolovaného rozhraní `virbr-mal` (otevřete ve Wiresharku s filtrem `dns or tcp.port == 34994 or tcp.port == 22`)
- [`screenshots/`](./screenshots/) — důkazní snímky z `readelf`, Ghidry, Alpine Linuxu (`ps aux`) a Wiresharku
- [`mirai_pass_infected.zip`](./mirai_pass_infected.zip) — zaheslovaný archiv se zkoumaným vzorkem (**heslo: `infected`**) určený výhradně pro izolovaný sandbox

---

## Rychlé ověření `.pcap` ve Wiresharku / Suricatě

```bash
# Zobrazení relevantních paketů v terminálu (tshark)
tshark -r dump.pcap -Y "dns or tcp.port == 34994 or tcp.port == 22"
```

---

## Bezpečnostní upozornění

Veškerá analýza byla provedena výhradně pro studijní a obranné účely v hermeticky izolovaném virtuálním prostředí (`QEMU/KVM`). Archiv `mirai_pass_infected.zip` je zaheslovaný (`infected`) — nikdy jej nerozbalujte ani nespouštějte na produkčním nebo hostitelském systému.

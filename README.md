# Reverzní analýza a monitorování síťové komunikace C2 Linuxového malwaru (Mirai)

Semestrální projekt do předmětu **Základy bezpečnosti v komunikacích (ZBK)** na **FEI VŠB–TU Ostrava**.

🌐 **Webová dokumentace (GitHub Pages):** [https://deavers.github.io/zbk-mirai-c2-analysis/](https://deavers.github.io/zbk-mirai-c2-analysis/)

---

## Základní informace

- **Autor:** Shynggys Sairankhan
- **Předmět:** Základy bezpečnosti v komunikacích (ZBK)
- **Vyučující:** Ing. Filip Řezáč, Ph.D.
- **Datum:** 2. prosince 2026
- **Analyzovaný vzorek (SHA-256):** `f599eb757c966e510f84b6901c78876b020262f9c7512290bb32c3662cef044c` (MalwareBazaar, rodina Mirai, ELF 64-bit x86-64)

## Přehled projektu

Projekt propojuje statickou reverzní analýzu reálného vzorku Linuxového malwaru rodiny Mirai s dynamickým pozorováním jeho síťové komunikace v izolovaném testbedu a návrhem síťové detekce:

1. **Izolovaný testbed (QEMU/KVM + Alpine Linux):** virtuální most `virbr-mal` bez směrování ven, politika `DROP` ve `firewalld`, lokální `iptables` DNAT a obnova přes snapshot `clean_base`.
2. **Statická analýza (readelf, Ghidra):** nalezení `main` (`0x4018b0`) ve `stripped` binárce, anti-debugging (`TracerPid`), maskování procesu (`kworker/0:1`), perzistence (`cron.d`, `systemd`) a analýza XOR obfuskace (`0x6D53D2C2` → efektivní 1bajtový klíč `0x2E`).
3. **Rekonstrukce C2 protokolu:** port `TCP 34994` (`0xb288`), 19bajtový registrační handshake (hlavička + 8B token + architektura) a binární formát útočných příkazů (`attack_parse`).
4. **Dynamická analýza (Wireshark):** zachycení přímých UDP DNS dotazů na všechny 4 C2 domény (`223.5.5.5`, `119.29.29.29`) a záložního TCP pokusu o spojení na `115.11.111.11:22`.
5. **Obrana (Suricata NIDS):** návrh detekčních pravidel pro 12bajtový prefix handshake i konkrétní C2 domény (IOC).

## Struktura repozitáře

- `index.html` — kompletní webová dokumentace projektu
- `lab_reproduction_guide.md` — podrobný návod na reprodukci izolovaného testbedu a analýzy
- `screenshots/` — snímky obrazovky z `readelf`, Ghidry, Alpine Linuxu a Wiresharku

## Upozornění

Veškerá analýza byla provedena výhradně pro studijní a obranné účely v hermeticky izolovaném virtuálním prostředí. Repozitář neobsahuje žádný spustitelný škodlivý kód.

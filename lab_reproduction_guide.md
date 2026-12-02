# Návod na reprodukci cvičení: Statická a dynamická analýza C2 komunikace Linuxového malwaru (Mirai)

Tento dokument popisuje kompletní postup vybudování izolovaného virtualizovaného testbedu a provedení statické i dynamické analýzy ELF vzorku rodiny Mirai od nuly (platforma Linux / QEMU-KVM / Ghidra / Wireshark / Suricata).

---

## 1. Požadavky na prostředí (Hostitel)

* **OS:** Linux s podporou hardwarové virtualizace KVM (např. EndeavourOS, Arch, Ubuntu, Fedora).
* **Balíčky na hostiteli:**
  * `qemu-desktop`, `libvirt`, `virt-manager`, `dnsmasq`, `iptables-nft` / `firewalld`
  * `ghidra` (statická analýza a dekompilace)
  * `wireshark-qt` (zachycení a analýza síťového provozu)
  * `binutils` (`readelf`, `strings`), `python3`, `upx`
* **Instalační ISO pro oběť:** `alpine-virt-3.24.x-x86_64.iso` (~65 MB).

---

## 2. Vytvoření hermeticky izolované virtuální sítě (`virbr-mal`)

Cílem je vytvořit síť `192.168.100.0/24` bez jakéhokoli směrování (`<forward>`) do internetu nebo lokální LAN.

1. Uložte definici sítě do souboru `malware-net.xml`:
   ```xml
   <network>
     <name>malware-net</name>
     <bridge name="virbr-mal" stp="on" delay="0"/>
     <ip address="192.168.100.1" netmask="255.255.255.0">
       <dhcp>
         <range start="192.168.100.50" end="192.168.100.100"/>
       </dhcp>
     </ip>
   </network>
   ```

2. Zaregistrujte a spusťte síť v `libvirt`:
   ```bash
   sudo virsh net-define malware-net.xml
   sudo virsh net-start malware-net
   sudo virsh net-autostart malware-net
   ```

3. Izolujte rozhraní `virbr-mal` ve `firewalld` (výchozí politika `DROP`, povolen pouze DHCP, lokální HTTP přenos vzorku a C2 testovací porty):
   ```bash
   sudo firewall-cmd --permanent --new-zone=malware-sandbox
   sudo firewall-cmd --permanent --zone=malware-sandbox --set-target=DROP
   sudo firewall-cmd --permanent --zone=malware-sandbox --add-service=dhcp
   sudo firewall-cmd --permanent --zone=malware-sandbox --add-service=dns
   sudo firewall-cmd --permanent --zone=malware-sandbox --add-port=4444/tcp
   sudo firewall-cmd --permanent --zone=malware-sandbox --add-port=8000/tcp
   sudo firewall-cmd --permanent --zone=malware-sandbox --add-interface=virbr-mal
   sudo firewall-cmd --reload
   ```

---

## 3. Příprava virtuálního stroje (`Alpine_3.24_1`) a referenčního snímku

1. Ve `virt-manager` vytvořte nový virtuální stroj (`Alpine_3.24_1`, 1 vCPU, 512 MB RAM, 8 GB disk `vda`, síť `Virtual network 'malware-net'`).
2. Spusťte instalaci z ISO obrazu (`root` bez hesla) a spusťte `setup-alpine`:
   * *Poznámka:* Obraz `alpine-virt` stahuje zavaděč `syslinux` ze sítě. Před krokem instalace na disk lze dočasně přepnout NIC na síť `default` (NAT), dokončit `setup-apkrepos -1` a `setup-disk -m sys /dev/vda`, stroj vypnout (`poweroff`), vrátit NIC zpět na `malware-net` a síť `default` opět vypnout (`sudo virsh net-destroy default`).
3. Po nastartování z disku ověřte přidělení IP adresy (`192.168.100.88`) a povolte službu `networking`:
   ```bash
   rc-update add networking default
   poweroff
   ```
4. Vytvořte čistý referenční snímek (`clean_base`) před jakýmkoli kontaktem s malwarem:
   ```bash
   sudo virsh snapshot-create-as Alpine_3.24_1 clean_base "Clean isolated Alpine state"
   ```

---

## 4. Statická analýza vzorku (bez spuštění)

1. Stáhněte vzorek Mirai (`SHA-256: f599eb757c966e510f84b6901c78876b020262f9c7512290bb32c3662cef044c`) z **MalwareBazaar** (`bazaar.abuse.ch`), rozbalte archiv (heslo `infected`) do pracovní složky bez práva `+x` (`chmod 644`) a zkontrolujte hlavičky:
   ```bash
   file sample.elf
   readelf -h -S sample.elf
   strings -n 8 sample.elf | grep -i upx
   ```
2. Otevřete soubor v **Ghidře** (`x86:LE:64:default:gcc`), spusťte výchozí analýzu a proveďte následující kroky:
   * **Nalezení `main` ve `stripped` binárce:** přejděte na vstupní bod `0x4021f0` (`entry`), kde volání `__libc_start_main` (`FUN_0040dfe0`) předává v registru `RDI` adresu uživatelské funkce `main` (`0x4018b0`).
   * **Analýza obfuskace:** v `main` sledujte volání `table_init` (`0x40b5d0`) a `obfuscate` (`0x40b560`). Z globální proměnné `DAT_004ef0f4` vyčtěte 32bitový XOR klíč `0x6D53D2C2` (efektivní 1bajtový klíč `0xC2 ^ 0xD2 ^ 0x53 ^ 0x6D = 0x2E`).
   * **Analýza C2 sítě:** otevřete `resolve_cnc_addr` (`0x40ac40`), kde je nastaven port `0xb288` (`TCP 34994`), rotace 4 domén a v `main` odeslání 19bajtového handshake (`00 00 00 01` + 8B token `c9 93 fb a4 bf 08 42 b3` + `06` + `"x86_64"`).

---

## 5. Dynamická analýza ve Wiresharku a emulace Mock C2

Protože vzorek obchází `/etc/resolv.conf` a posílá UDP DNS dotazy přímo na veřejné resolvery (`223.5.5.5`, `119.29.29.29`), nastavte na hostiteli lokální `DNAT` přesměrování:

```bash
sudo iptables -t nat -A PREROUTING -i virbr-mal -p udp --dport 53 -j DNAT --to-destination 192.168.100.1:53
sudo iptables -t nat -A PREROUTING -i virbr-mal -p tcp -m multiport --dports 34994,22 -j DNAT --to-destination 192.168.100.1:4444
```

1. Spusťte **Wireshark** na rozhraní `virbr-mal` s filtrem `dns or tcp.port == 34994 or tcp.port == 22`.
2. *(Volitelně)* Spusťte na hostiteli emulační `mock_c2.py` na `192.168.100.1:4444`.
3. Spusťte VM (`sudo virsh start Alpine_3.24_1`), nastavte výchozí bránu na rozhraní mostu (`ip route add default via 192.168.100.1`), přeneste vzorek přes dočasný `python3 -m http.server 8000 --bind 192.168.100.1` a spusťte jej:
   ```bash
   wget http://192.168.100.1:8000/sample.elf -O /tmp/bot
   chmod +x /tmp/bot
   /tmp/bot
   ps aux
   ```
4. Ověřte v `ps aux` maskování procesu jako `{kworker/0:1}` a ve Wiresharku zachycené DNS dotazy na všechny čtyři C2 domény (`mx7stat.duckdns.org`, `djii345fkkier.ccwu.cc`, `dfweiiidf.cc.cd`, `yougegpt.eu.org`).
5. Uložte `.pcap` záznam a vraťte VM do čistého stavu:
   ```bash
   sudo virsh destroy Alpine_3.24_1
   sudo virsh snapshot-revert Alpine_3.24_1 clean_base
   ```
